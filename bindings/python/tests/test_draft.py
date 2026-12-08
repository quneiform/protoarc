"""Black-box acceptance and regression tests for protoarc-py (E3.A5).

Written strictly against SPEC.md §4.1 & §4.4(1) and protoarc_c.h ABI v2.
"""

from __future__ import annotations

import ctypes
import hashlib
import os
from pathlib import Path
import struct
import sys
import unittest

import protoarc
from protoarc import (
    FieldPath,
    InexactPathError,
    MissingChunkError,
    PathStep,
    ProtoDraft,
    ProtoView,
    TreeDesc,
    draft,
    fork,
    open_view,
)


MIB = 1024 * 1024
KIB = 1024

# Canonical ProtoArc empty Message block (format v3, RedactionMode::None).
EMPTY_NODE_BODY = b"\x00\x00"
EMPTY_NODE_BLOCK = b"PA3M" + EMPTY_NODE_BODY
EMPTY_NODE_ROOT_HASH = hashlib.sha256(b"protoarc:v3:message" + EMPTY_NODE_BODY).digest()


# ---- CPython Py_buffer pointer identity helper -------------------------------


class _PyBuffer(ctypes.Structure):
    _fields_ = [
        ("buf", ctypes.c_void_p),
        ("obj", ctypes.py_object),
        ("len", ctypes.c_ssize_t),
        ("itemsize", ctypes.c_ssize_t),
        ("readonly", ctypes.c_int),
        ("ndim", ctypes.c_int),
        ("format", ctypes.c_char_p),
        ("shape", ctypes.POINTER(ctypes.c_ssize_t)),
        ("strides", ctypes.POINTER(ctypes.c_ssize_t)),
        ("suboffsets", ctypes.POINTER(ctypes.c_ssize_t)),
        ("internal", ctypes.c_void_p),
    ]


_PyObject_GetBuffer = ctypes.pythonapi.PyObject_GetBuffer
_PyObject_GetBuffer.argtypes = [ctypes.py_object, ctypes.POINTER(_PyBuffer), ctypes.c_int]
_PyObject_GetBuffer.restype = ctypes.c_int

_PyBuffer_Release = ctypes.pythonapi.PyBuffer_Release
_PyBuffer_Release.argtypes = [ctypes.POINTER(_PyBuffer)]
_PyBuffer_Release.restype = None


def buffer_ptr(obj: object) -> int:
    """Return the raw data pointer of any buffer-protocol object via PyObject_GetBuffer."""
    pb = _PyBuffer()
    rc = _PyObject_GetBuffer(obj, ctypes.byref(pb), 0)
    if rc != 0:
        raise RuntimeError(f"PyObject_GetBuffer failed with rc={rc}")
    try:
        return int(pb.buf or 0)
    finally:
        _PyBuffer_Release(ctypes.byref(pb))


# ---- Independent canonical "PAFD\x01" FieldDiff encoder ---------------------


def _encode_varint(v: int) -> bytes:
    if v < 0:
        raise ValueError(f"negative varint: {v}")
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def _encode_len_bytes(b: bytes) -> bytes:
    return _encode_varint(len(b)) + b


def _encode_diff_map_key(key: bool | int | str) -> bytes:
    if isinstance(key, bool):
        return b"\x01" + (b"\x01" if key else b"\x00")
    if isinstance(key, str):
        return b"\x04" + _encode_len_bytes(key.encode("utf-8"))
    if isinstance(key, int):
        return b"\x02" + struct.pack("<q", key)
    raise TypeError(f"unsupported map key: {key!r}")


def _encode_diff_step(field_number: int, *, index: int | None = None, key: object = None) -> bytes:
    out = bytearray(_encode_varint(field_number))
    if index is not None:
        out.append(1)  # SUB_INDEX
        out.extend(_encode_varint(index))
    elif key is not None:
        out.append(2)  # SUB_KEY
        out.extend(_encode_diff_map_key(key))
    else:
        out.append(0)  # SUB_NONE
    return bytes(out)


def _encode_diff_path(steps: list[bytes]) -> bytes:
    return _encode_varint(len(steps)) + b"".join(steps)


def _encode_diff_value(kind: str, val: object) -> bytes:
    if kind == "uint64":
        return b"\x05" + struct.pack("<Q", int(val))
    if kind == "bytes":
        return b"\x10" + _encode_len_bytes(bytes(val))
    if kind == "string":
        return b"\x11" + _encode_len_bytes(str(val).encode("utf-8"))
    if kind == "repeated":
        items = list(val)
        return b"\x16" + _encode_varint(len(items)) + b"".join(
            _encode_diff_value(k, v) for k, v in items
        )
    if kind == "map":
        entries = list(val)  # sorted strictly ascending by key
        out = bytearray(b"\x17" + _encode_varint(len(entries)))
        for k, (vk, vv) in entries:
            out.extend(_encode_diff_map_key(k))
            out.extend(_encode_diff_value(vk, vv))
        return bytes(out)
    if kind == "message":
        fields = list(val)  # sorted strictly ascending by field_number
        out = bytearray(b"\x15" + _encode_varint(len(fields)))
        for fnum, (vk, vv) in fields:
            out.extend(_encode_varint(fnum))
            out.extend(_encode_diff_value(vk, vv))
        out.extend(_encode_varint(0))  # unknown_count = 0
        return bytes(out)
    raise ValueError(f"unsupported kind: {kind}")


def encode_canonical_field_diff(edits: list[tuple[bytes, str, tuple[str, object] | None]]) -> bytes:
    """Encode canonical PAFD\\x01 bytes per crates/protoarc-tree/src/diff_codec.rs."""
    out = bytearray(b"PAFD\x01" + _encode_varint(len(edits)))
    for path_bytes, op, typed_val in edits:
        out.extend(path_bytes)
        if op == "remove":
            out.append(0)
        elif op == "set":
            assert typed_val is not None
            out.append(1)
            out.extend(_encode_diff_value(typed_val[0], typed_val[1]))
        else:
            raise ValueError(f"unknown op: {op}")
    return bytes(out)


# ---- Instrumented in-memory ChunkReader / ChunkStore -----------------------


class InstrumentedChunkStore:
    """In-memory block store keeping stable byte buffers and read/put counts."""

    def __init__(self) -> None:
        self._blocks: dict[bytes, bytes] = {}
        self.read_counts: dict[bytes, int] = {}
        self.put_counts: dict[bytes, int] = {}
        self.total_reads: int = 0
        self.total_puts: int = 0

    def seed_block(self, block_hash: bytes, data: bytes) -> None:
        self._blocks[bytes(block_hash)] = bytes(data)

    def reset_counters(self) -> None:
        self.read_counts.clear()
        self.put_counts.clear()
        self.total_reads = 0
        self.total_puts = 0

    def read_chunk(self, hash_bytes: bytes) -> bytes | None:
        key = bytes(hash_bytes)
        self.total_reads += 1
        self.read_counts[key] = self.read_counts.get(key, 0) + 1
        return self._blocks.get(key)

    def put_chunk(self, hash_bytes: bytes, data: bytes) -> int:
        key = bytes(hash_bytes)
        self.total_puts += 1
        self.put_counts[key] = self.put_counts.get(key, 0) + 1
        if key not in self._blocks:
            self._blocks[key] = bytes(data)
        return 0

    def block_bytes(self, hash_bytes: bytes) -> bytes:
        return self._blocks[bytes(hash_bytes)]

    def find_leaf_by_payload_len(self, payload_len: int) -> tuple[bytes, bytes, int]:
        """Find a PA3L ByteChunkLeaf block whose payload matches payload_len.

        Returns (block_hash, block_bytes, leaf_header_len).
        """
        header = b"PA3L" + _encode_varint(payload_len)
        expected_len = len(header) + payload_len
        matches = [
            (h, b, len(header))
            for h, b in self._blocks.items()
            if len(b) == expected_len and b.startswith(header)
        ]
        if len(matches) != 1:
            raise AssertionError(
                f"expected 1 PA3L leaf of payload_len={payload_len}, found {len(matches)}"
            )
        return matches[0]


def _make_deterministic_bytes(length: int, seed_mult: int = 2654435761) -> bytes:
    """Fast deterministic non-uniform byte payload."""
    # Generate 4-byte pattern blocks and slice to exact length for speed at 4 MiB.
    unit = bytearray()
    for i in range(1024):
        unit.append(((i * seed_mult) >> 24) & 0xFF)
    repeats, rem = divmod(length, len(unit))
    buf = bytearray(unit * repeats + unit[:rem])
    # Stamp distinct boundary markers at start, mid, and end.
    if length >= 16:
        buf[:8] = struct.pack("<Q", length)
        buf[-8:] = struct.pack("<Q", length ^ 0xA5A55A5A0F0FF0F0)
    return bytes(buf)


class CustomReaderError(Exception):
    pass


class CustomStoreError(Exception):
    pass


# ---- Acceptance Test Suite (E3.A5) -----------------------------------------


class TestProtoArcDraftE3A5(unittest.TestCase):
    F_SCALAR = 1
    F_STRING = 2
    F_LIST = 3
    F_BULK_BYTES = 4
    F_NESTED_MSG = 5
    F_MAP = 6
    F_EMPTY_BYTES = 7
    F_INLINE_BYTES = 8

    SUB_NOTE = 1
    SUB_64K = 2

    @classmethod
    def setUpClass(cls) -> None:
        cls.desc = TreeDesc(
            algorithm=1,
            redaction_mode=0,
            inline_bytes_threshold=256,
            chunk_size=8 * MIB,
            arity=4,
        ).encode()
        cls.payload_4m = _make_deterministic_bytes(4 * MIB)
        cls.payload_64k = _make_deterministic_bytes(64 * KIB, seed_mult=1140071481)
        cls.inline_bytes = b"inline-bytes-payload-under-256"
        cls.initial_str = "rust-\U0001f680"

    def _build_fixture(self) -> tuple[InstrumentedChunkStore, bytes]:
        store = InstrumentedChunkStore()
        store.seed_block(EMPTY_NODE_ROOT_HASH, EMPTY_NODE_BLOCK)

        init_diff = encode_canonical_field_diff(
            [
                (_encode_diff_path([_encode_diff_step(self.F_SCALAR)]), "set", ("uint64", 0)),
                (
                    _encode_diff_path([_encode_diff_step(self.F_STRING)]),
                    "set",
                    ("string", self.initial_str),
                ),
                (
                    _encode_diff_path([_encode_diff_step(self.F_LIST)]),
                    "set",
                    ("repeated", [("string", "start")]),
                ),
                (
                    _encode_diff_path([_encode_diff_step(self.F_BULK_BYTES)]),
                    "set",
                    ("bytes", self.payload_4m),
                ),
                (
                    _encode_diff_path([_encode_diff_step(self.F_NESTED_MSG)]),
                    "set",
                    (
                        "message",
                        [
                            (self.SUB_NOTE, ("string", "nested-fixture")),
                            (self.SUB_64K, ("bytes", self.payload_64k)),
                        ],
                    ),
                ),
                (
                    _encode_diff_path([_encode_diff_step(self.F_MAP)]),
                    "set",
                    ("map", [("alpha", ("uint64", 10)), ("beta", ("uint64", 20))]),
                ),
                (
                    _encode_diff_path([_encode_diff_step(self.F_EMPTY_BYTES)]),
                    "set",
                    ("bytes", b""),
                ),
                (
                    _encode_diff_path([_encode_diff_step(self.F_INLINE_BYTES)]),
                    "set",
                    ("bytes", self.inline_bytes),
                ),
            ]
        )
        root_hash = fork(store, EMPTY_NODE_ROOT_HASH, init_diff, self.desc)
        store.reset_counters()
        return store, root_hash

    def test_standalone_no_qune_coupling(self) -> None:
        for mod_name in list(sys.modules):
            self.assertFalse(
                mod_name == "qune" or mod_name.startswith(("qune.", "qune_")),
                f"unexpected Qune module loaded in standalone protoarc test: {mod_name}",
            )

        pkg_dir = Path(protoarc.__file__).resolve().parent
        py_files = sorted(pkg_dir.rglob("*.py"))
        self.assertGreater(len(py_files), 0, "expected Python files in protoarc package")
        forbidden_tokens = ("import qune", "from qune", "qune_abi", "qune_science")
        for path in py_files:
            src = path.read_text(encoding="utf-8")
            for tok in forbidden_tokens:
                self.assertNotIn(
                    tok,
                    src,
                    f"forbidden Qune reference {tok!r} found in {path}",
                )

    def test_zero_copy_readonly_memoryview_pointer_identity_and_edge_cases(self) -> None:
        store, root_hash = self._build_fixture()
        leaf_4m_hash, leaf_4m_bytes, leaf_4m_hdr_len = store.find_leaf_by_payload_len(4 * MIB)
        leaf_4m_chunk_ptr = buffer_ptr(leaf_4m_bytes)

        leaf_64k_hash, leaf_64k_bytes, leaf_64k_hdr_len = store.find_leaf_by_payload_len(64 * KIB)
        leaf_64k_chunk_ptr = buffer_ptr(leaf_64k_bytes)

        with open_view(root_hash, store, self.desc) as view:
            self.assertIsInstance(view, ProtoView)

            # 1. 4 MiB chunked bytes: read-only memoryview, pointer identity, 1 leaf read, 0 copies.
            reads_before = store.read_counts.get(leaf_4m_hash, 0)
            self.assertEqual(reads_before, 0)

            mv = view.get_bytes(FieldPath([PathStep.field(self.F_BULK_BYTES)]))
            self.assertIsInstance(mv, memoryview)
            self.assertTrue(mv.readonly)
            self.assertEqual(len(mv), 4 * MIB)
            self.assertEqual(store.read_counts.get(leaf_4m_hash, 0), 1)
            self.assertEqual(store.total_puts, 0)

            with self.assertRaises(TypeError):
                mv[0] = 0xAA  # type: ignore[index]

            mv_ptr = buffer_ptr(mv)
            self.assertEqual(mv_ptr, leaf_4m_chunk_ptr + leaf_4m_hdr_len)
            self.assertEqual(bytes(mv[:64]), self.payload_4m[:64])
            self.assertEqual(bytes(mv[-64:]), self.payload_4m[-64:])
            self.assertEqual(bytes(mv), self.payload_4m)

            # Second read lends the exact same pointer.
            mv_again = view.get_bytes(FieldPath([PathStep.field(self.F_BULK_BYTES)]))
            self.assertEqual(buffer_ptr(mv_again), mv_ptr)

            # 2. Nested 64 KiB sub-message field.
            nested_note = view.get_str(
                FieldPath([PathStep.field(self.F_NESTED_MSG), PathStep.field(self.SUB_NOTE)])
            )
            self.assertEqual(nested_note, "nested-fixture")

            mv_64k = view.get_bytes(
                FieldPath([PathStep.field(self.F_NESTED_MSG), PathStep.field(self.SUB_64K)])
            )
            self.assertIsInstance(mv_64k, memoryview)
            self.assertTrue(mv_64k.readonly)
            self.assertEqual(len(mv_64k), 64 * KIB)
            self.assertEqual(buffer_ptr(mv_64k), leaf_64k_chunk_ptr + leaf_64k_hdr_len)
            self.assertEqual(store.read_counts.get(leaf_64k_hash, 0), 1)
            self.assertEqual(bytes(mv_64k), self.payload_64k)

            # 3. Inline bytes field returns memoryview inside decoded node buffer (not a chunk leaf).
            reads_total_before_inline = store.total_reads
            mv_inline = view.get_bytes(FieldPath([PathStep.field(self.F_INLINE_BYTES)]))
            self.assertEqual(store.total_reads, reads_total_before_inline)
            self.assertIsInstance(mv_inline, memoryview)
            self.assertTrue(mv_inline.readonly)
            self.assertEqual(bytes(mv_inline), self.inline_bytes)
            inline_ptr = buffer_ptr(mv_inline)
            self.assertNotEqual(inline_ptr, 0)
            # Must not fall inside any stored block buffer.
            for b in store._blocks.values():
                b_ptr = buffer_ptr(b)
                self.assertFalse(b_ptr <= inline_ptr < b_ptr + len(b))

            # 4. 0-byte inline bytes returns empty read-only memoryview.
            mv_empty = view.get_bytes(FieldPath([PathStep.field(self.F_EMPTY_BYTES)]))
            self.assertIsInstance(mv_empty, memoryview)
            self.assertTrue(mv_empty.readonly)
            self.assertEqual(len(mv_empty), 0)
            self.assertEqual(bytes(mv_empty), b"")

            # 5. Scalar, UTF-8 string, repeated list, map reads.
            self.assertEqual(view.get_scalar(FieldPath([PathStep.field(self.F_SCALAR)])), 0)
            self.assertEqual(
                view.get_str(FieldPath([PathStep.field(self.F_STRING)])), self.initial_str
            )
            self.assertEqual(view.get_len(FieldPath([PathStep.field(self.F_LIST)])), 1)
            self.assertEqual(
                view.get_str(FieldPath([PathStep.index(self.F_LIST, 0)])), "start"
            )
            self.assertEqual(view.get_len(FieldPath([PathStep.field(self.F_MAP)])), 2)
            self.assertEqual(
                view.get_scalar(FieldPath([PathStep.key(self.F_MAP, "alpha")])), 10
            )
            self.assertEqual(
                view.get_scalar(FieldPath([PathStep.key(self.F_MAP, "beta")])), 20
            )

        # Saved memoryviews (chunked, inline, and 0-byte) raise ValueError after exit.
        for saved in (mv, mv_again, mv_64k, mv_inline, mv_empty):
            with self.assertRaises(ValueError):
                bytes(saved)
            with self.assertRaises(ValueError):
                len(saved)

    def test_draft_base_reads_canonical_field_diff_and_fork_chunk_reuse(self) -> None:
        store, root_hash = self._build_fixture()
        leaf_4m_hash, leaf_4m_bytes, leaf_4m_hdr_len = store.find_leaf_by_payload_len(4 * MIB)
        leaf_4m_chunk_ptr = buffer_ptr(leaf_4m_bytes)
        leaf_64k_hash, _, _ = store.find_leaf_by_payload_len(64 * KIB)

        with open_view(root_hash, store, self.desc) as base_view:
            expected_payload_hash = base_view.get_hash(FieldPath([PathStep.field(self.F_BULK_BYTES)]))
            self.assertEqual(len(expected_payload_hash), 32)

        with draft(root_hash, store, self.desc) as d:
            self.assertIsInstance(d, ProtoDraft)
            d.set_uint64(FieldPath([PathStep.field(self.F_SCALAR)]), 1)
            d.set_string(FieldPath([PathStep.field(self.F_STRING)]), "python-\U0001f40d")
            d.push(FieldPath([PathStep.field(self.F_LIST)]), "cpp")
            d.remove(FieldPath([PathStep.key(self.F_MAP, "alpha")]))
            d.set_uint64(FieldPath([PathStep.key(self.F_MAP, "gamma")]), 30)

            # ProtoDraft reads observe the pre-edit base view.
            self.assertEqual(d.get_scalar(FieldPath([PathStep.field(self.F_SCALAR)])), 0)
            self.assertEqual(
                d.get_str(FieldPath([PathStep.field(self.F_STRING)])), self.initial_str
            )
            self.assertEqual(d.get_len(FieldPath([PathStep.field(self.F_LIST)])), 1)
            self.assertEqual(
                d.get_scalar(FieldPath([PathStep.key(self.F_MAP, "alpha")])), 10
            )

            diff_bytes = d.finish_diff()

        expected_diff = encode_canonical_field_diff(
            [
                (_encode_diff_path([_encode_diff_step(self.F_SCALAR)]), "set", ("uint64", 1)),
                (
                    _encode_diff_path([_encode_diff_step(self.F_STRING)]),
                    "set",
                    ("string", "python-\U0001f40d"),
                ),
                (
                    _encode_diff_path([_encode_diff_step(self.F_LIST)]),
                    "set",
                    ("repeated", [("string", "start"), ("string", "cpp")]),
                ),
                (
                    _encode_diff_path([_encode_diff_step(self.F_MAP, key="alpha")]),
                    "remove",
                    None,
                ),
                (
                    _encode_diff_path([_encode_diff_step(self.F_MAP, key="gamma")]),
                    "set",
                    ("uint64", 30),
                ),
            ]
        )
        self.assertTrue(diff_bytes.startswith(b"PAFD\x01"))
        self.assertEqual(diff_bytes, expected_diff)

        # Fork reuses the 4 MiB and 64 KiB chunks with 0 reads and 0 puts on payload leaves.
        store.reset_counters()
        new_root = fork(store, root_hash, diff_bytes, self.desc)
        self.assertEqual(len(new_root), 32)
        self.assertNotEqual(new_root, root_hash)
        self.assertEqual(store.read_counts.get(leaf_4m_hash, 0), 0)
        self.assertEqual(store.put_counts.get(leaf_4m_hash, 0), 0)
        self.assertEqual(store.read_counts.get(leaf_64k_hash, 0), 0)
        self.assertEqual(store.put_counts.get(leaf_64k_hash, 0), 0)
        self.assertEqual(store.total_puts, 1)

        with open_view(new_root, store, self.desc) as view2:
            mv2 = view2.get_bytes(FieldPath([PathStep.field(self.F_BULK_BYTES)]))
            self.assertEqual(buffer_ptr(mv2), leaf_4m_chunk_ptr + leaf_4m_hdr_len)
            self.assertEqual(
                view2.get_hash(FieldPath([PathStep.field(self.F_BULK_BYTES)])),
                expected_payload_hash,
            )
            self.assertEqual(view2.get_scalar(FieldPath([PathStep.field(self.F_SCALAR)])), 1)
            self.assertEqual(
                view2.get_str(FieldPath([PathStep.field(self.F_STRING)])), "python-\U0001f40d"
            )
            self.assertEqual(view2.get_len(FieldPath([PathStep.field(self.F_LIST)])), 2)
            self.assertEqual(
                view2.get_str(FieldPath([PathStep.index(self.F_LIST, 1)])), "cpp"
            )
            self.assertEqual(view2.get_len(FieldPath([PathStep.field(self.F_MAP)])), 2)
            self.assertEqual(
                view2.get_scalar(FieldPath([PathStep.key(self.F_MAP, "beta")])), 20
            )
            self.assertEqual(
                view2.get_scalar(FieldPath([PathStep.key(self.F_MAP, "gamma")])), 30
            )

    def test_inexact_paths_raise_inexact_path_error(self) -> None:
        store, root_hash = self._build_fixture()
        inexact_paths = [
            FieldPath([PathStep.wildcard(self.F_LIST)]),
            FieldPath([PathStep.range(self.F_LIST, start=0, end=1)]),
            FieldPath([PathStep.range(self.F_LIST, start=-1, inclusive=True)]),
        ]

        with draft(root_hash, store, self.desc) as d:
            for p in inexact_paths:
                with self.assertRaises(InexactPathError):
                    d.get_len(p)
                with self.assertRaises(InexactPathError):
                    d.get_scalar(p)
                with self.assertRaises(InexactPathError):
                    d.get_bytes(p)
                with self.assertRaises(InexactPathError):
                    d.get_hash(p)
                with self.assertRaises(InexactPathError):
                    d.set_uint64(p, 1)
                with self.assertRaises(InexactPathError):
                    d.set_string(p, "x")
                with self.assertRaises(InexactPathError):
                    d.push(p, "x")
                with self.assertRaises(InexactPathError):
                    d.remove(p)

    def test_callback_exceptions_propagate_cleanly(self) -> None:
        store, root_hash = self._build_fixture()

        class FailingReader:
            def read_chunk(self, _hash_bytes: bytes) -> bytes | None:
                raise CustomReaderError("reader callback exploded")

        with self.assertRaises(CustomReaderError):
            with open_view(root_hash, FailingReader(), self.desc):
                pass

        # Exception on nested chunk read inside an already-open view.
        leaf_4m_hash, _, _ = store.find_leaf_by_payload_len(4 * MIB)

        class FailOnLeafReader:
            def read_chunk(self, hash_bytes: bytes) -> bytes | None:
                if bytes(hash_bytes) == leaf_4m_hash:
                    raise CustomReaderError("leaf read exploded")
                return store.read_chunk(hash_bytes)

        with open_view(root_hash, FailOnLeafReader(), self.desc) as v:
            with self.assertRaises(CustomReaderError):
                v.get_bytes(FieldPath([PathStep.field(self.F_BULK_BYTES)]))

        # Exception on put_chunk in fork() must propagate instead of masking.
        class FailingPutStore:
            def read_chunk(self, hash_bytes: bytes) -> bytes | None:
                return store.read_chunk(hash_bytes)

            def put_chunk(self, _hash_bytes: bytes, _data: bytes) -> int:
                raise CustomStoreError("put_chunk exploded")

        diff_bytes = encode_canonical_field_diff(
            [(_encode_diff_path([_encode_diff_step(self.F_SCALAR)]), "set", ("uint64", 9))]
        )
        with self.assertRaises(CustomStoreError):
            fork(FailingPutStore(), root_hash, diff_bytes, self.desc)

        # True missing chunk (returning None) still raises MissingChunkError.
        class EmptyReader:
            def read_chunk(self, _hash_bytes: bytes) -> bytes | None:
                return None

        with self.assertRaises(MissingChunkError):
            with open_view(root_hash, EmptyReader(), self.desc):
                pass

    def test_exception_exit_releases_memoryviews_and_post_exit_methods_raise_value_error(
        self,
    ) -> None:
        store, root_hash = self._build_fixture()

        # 1. Normal exit on open_view invalidates view methods.
        with open_view(root_hash, store, self.desc) as v_normal:
            mv_n = v_normal.get_bytes(FieldPath([PathStep.field(self.F_BULK_BYTES)]))
            self.assertEqual(len(mv_n), 4 * MIB)
        with self.assertRaises(ValueError):
            bytes(mv_n)
        for call in (
            lambda: v_normal.get_scalar(FieldPath([PathStep.field(self.F_SCALAR)])),
            lambda: v_normal.get_bytes(FieldPath([PathStep.field(self.F_BULK_BYTES)])),
            lambda: v_normal.get_str(FieldPath([PathStep.field(self.F_STRING)])),
            lambda: v_normal.get_len(FieldPath([PathStep.field(self.F_LIST)])),
            lambda: v_normal.get_hash(FieldPath([PathStep.field(self.F_BULK_BYTES)])),
        ):
            with self.assertRaises(ValueError):
                call()

        # 2. Exception exit (RuntimeError) on open_view releases all saved memoryviews and closes view.
        saved_views: list[memoryview] = []
        v_exc = None
        with self.assertRaisesRegex(RuntimeError, "intentional view abort"):
            with open_view(root_hash, store, self.desc) as v_exc:
                saved_views.append(
                    v_exc.get_bytes(FieldPath([PathStep.field(self.F_BULK_BYTES)]))
                )
                saved_views.append(
                    v_exc.get_bytes(FieldPath([PathStep.field(self.F_INLINE_BYTES)]))
                )
                saved_views.append(
                    v_exc.get_bytes(FieldPath([PathStep.field(self.F_EMPTY_BYTES)]))
                )
                raise RuntimeError("intentional view abort")

        self.assertEqual(len(saved_views), 3)
        for mv in saved_views:
            with self.assertRaises(ValueError):
                bytes(mv)
            with self.assertRaises(ValueError):
                len(mv)
        assert v_exc is not None
        with self.assertRaises(ValueError):
            v_exc.get_scalar(FieldPath([PathStep.field(self.F_SCALAR)]))

        # 3. Normal & exception exit on draft() release saved memoryviews and invalidate draft methods.
        with draft(root_hash, store, self.desc) as d_normal:
            mv_dn = d_normal.get_bytes(FieldPath([PathStep.field(self.F_BULK_BYTES)]))
            mv_de = d_normal.get_bytes(FieldPath([PathStep.field(self.F_EMPTY_BYTES)]))
            d_normal.set_uint64(FieldPath([PathStep.field(self.F_SCALAR)]), 2)
        for mv in (mv_dn, mv_de):
            with self.assertRaises(ValueError):
                bytes(mv)
        for call in (
            lambda: d_normal.get_scalar(FieldPath([PathStep.field(self.F_SCALAR)])),
            lambda: d_normal.set_uint64(FieldPath([PathStep.field(self.F_SCALAR)]), 3),
            lambda: d_normal.push(FieldPath([PathStep.field(self.F_LIST)]), "z"),
            lambda: d_normal.remove(FieldPath([PathStep.field(self.F_SCALAR)])),
            lambda: d_normal.finish_diff(),
        ):
            with self.assertRaises(ValueError):
                call()

        saved_draft_views: list[memoryview] = []
        d_exc = None
        with self.assertRaisesRegex(RuntimeError, "intentional draft abort"):
            with draft(root_hash, store, self.desc) as d_exc:
                saved_draft_views.append(
                    d_exc.get_bytes(FieldPath([PathStep.field(self.F_BULK_BYTES)]))
                )
                saved_draft_views.append(
                    d_exc.get_bytes(FieldPath([PathStep.field(self.F_INLINE_BYTES)]))
                )
                saved_draft_views.append(
                    d_exc.get_bytes(FieldPath([PathStep.field(self.F_EMPTY_BYTES)]))
                )
                d_exc.set_uint64(FieldPath([PathStep.field(self.F_SCALAR)]), 5)
                raise RuntimeError("intentional draft abort")

        self.assertEqual(len(saved_draft_views), 3)
        for mv in saved_draft_views:
            with self.assertRaises(ValueError):
                bytes(mv)
            with self.assertRaises(ValueError):
                len(mv)
        assert d_exc is not None
        with self.assertRaises(ValueError):
            d_exc.finish_diff()


if __name__ == "__main__":
    unittest.main()
