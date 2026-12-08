"""Low-level CFFI + CPython C-API bindings for libprotoarc_c (ABI v2)."""

from __future__ import annotations

import ctypes
import ctypes.util
import os
import sys
from pathlib import Path
from typing import NoReturn

import cffi

from .errors import PROTOARC_OK, exception_for_status

PROTOARC_C_ABI_VERSION = 2

PROTOARC_SUB_NONE = 0
PROTOARC_SUB_INDEX = 1
PROTOARC_SUB_KEY_BOOL = 2
PROTOARC_SUB_KEY_INT = 3
PROTOARC_SUB_KEY_UINT = 4
PROTOARC_SUB_KEY_STRING = 5
PROTOARC_SUB_WILDCARD = 6
PROTOARC_SUB_RANGE = 7

PROTOARC_VALUE_BOOL = 1
PROTOARC_VALUE_INT32 = 2
PROTOARC_VALUE_INT64 = 3
PROTOARC_VALUE_UINT32 = 4
PROTOARC_VALUE_UINT64 = 5
PROTOARC_VALUE_FLOAT = 6
PROTOARC_VALUE_DOUBLE = 7
PROTOARC_VALUE_ENUM = 8
PROTOARC_VALUE_BYTES = 16
PROTOARC_VALUE_STRING = 17

PROTOARC_DESC_MAX_LEN = 40
PROTOARC_ALGORITHM_SHA256 = 1
PROTOARC_REDACTION_NONE = 0
PROTOARC_REDACTION_PLAIN_HASH = 1
PROTOARC_LIST_THRESHOLD = 16
PROTOARC_LIST_CHUNK_SIZE = 16

PyBUF_READ = 0x100

ffi = cffi.FFI()
ffi.cdef(
    """
    uint32_t protoarc_abi_version(void);
    const char* protoarc_status_name(int32_t status);

    typedef struct ProtoarcSlice {
      const uint8_t* ptr;
      size_t len;
    } ProtoarcSlice;

    typedef struct ProtoarcChunkReader {
      void* ctx;
      ProtoarcSlice (*read_chunk)(void* ctx, const uint8_t hash[32]);
    } ProtoarcChunkReader;

    typedef struct ProtoarcAllocator {
      void* ctx;
      uint8_t* (*alloc)(void* ctx, size_t len);
    } ProtoarcAllocator;

    typedef struct ProtoarcPathStep {
      uint32_t field_number;
      uint32_t subscript;
      uint64_t index;
      int64_t key_int;
      const char* key_str;
      size_t key_str_len;
      int64_t range_start;
      int64_t range_end;
      uint8_t range_has_start;
      uint8_t range_has_end;
      uint8_t range_inclusive;
      uint8_t reserved[5];
    } ProtoarcPathStep;

    typedef struct ProtoarcPath {
      const ProtoarcPathStep* steps;
      size_t len;
    } ProtoarcPath;

    typedef struct ProtoarcValue {
      uint32_t kind;
      uint32_t reserved;
      int64_t i;
      uint64_t u;
      double f64;
      const uint8_t* ptr;
      size_t len;
    } ProtoarcValue;

    typedef struct ProtoarcChunkStore {
      void* ctx;
      ProtoarcSlice (*read_chunk)(void* ctx, const uint8_t hash[32]);
      int32_t (*put_chunk)(void* ctx, const uint8_t hash[32], const uint8_t* ptr, size_t len);
      const uint8_t* desc_ptr;
      size_t desc_len;
    } ProtoarcChunkStore;

    int32_t protoarc_desc_encode(uint8_t algorithm,
                                 uint8_t redaction_mode,
                                 uint64_t inline_bytes_threshold,
                                 uint64_t chunk_size,
                                 uint64_t arity,
                                 uint64_t list_threshold,
                                 uint64_t list_chunk_size,
                                 uint8_t* out,
                                 size_t out_cap,
                                 size_t* out_len);

    typedef struct ProtoarcView ProtoarcView;
    typedef struct ProtoarcDraft ProtoarcDraft;

    int32_t protoarc_view_open(const ProtoarcChunkReader* reader,
                               const uint8_t root_hash[32],
                               const uint8_t* desc_ptr,
                               size_t desc_len,
                               ProtoarcView** out_view);
    void protoarc_view_close(ProtoarcView* view);
    int32_t protoarc_view_get_bytes(ProtoarcView* view, ProtoarcPath path, ProtoarcSlice* out);
    int32_t protoarc_view_get_scalar(ProtoarcView* view, ProtoarcPath path, ProtoarcValue* out);
    int32_t protoarc_view_get_len(ProtoarcView* view, ProtoarcPath path, size_t* out);
    int32_t protoarc_view_get_hash(ProtoarcView* view, ProtoarcPath path, uint8_t out[32]);

    int32_t protoarc_draft_new(ProtoarcView* view, ProtoarcDraft** out_draft);
    void protoarc_draft_free(ProtoarcDraft* draft);
    int32_t protoarc_draft_set(ProtoarcDraft* draft, ProtoarcPath path, const ProtoarcValue* value);
    int32_t protoarc_draft_set_bool(ProtoarcDraft* draft, ProtoarcPath path, int value);
    int32_t protoarc_draft_set_int32(ProtoarcDraft* draft, ProtoarcPath path, int32_t value);
    int32_t protoarc_draft_set_int64(ProtoarcDraft* draft, ProtoarcPath path, int64_t value);
    int32_t protoarc_draft_set_uint32(ProtoarcDraft* draft, ProtoarcPath path, uint32_t value);
    int32_t protoarc_draft_set_uint64(ProtoarcDraft* draft, ProtoarcPath path, uint64_t value);
    int32_t protoarc_draft_set_float(ProtoarcDraft* draft, ProtoarcPath path, float value);
    int32_t protoarc_draft_set_double(ProtoarcDraft* draft, ProtoarcPath path, double value);
    int32_t protoarc_draft_set_enum(ProtoarcDraft* draft, ProtoarcPath path, int32_t value);
    int32_t protoarc_draft_set_bytes(ProtoarcDraft* draft,
                                     ProtoarcPath path,
                                     const uint8_t* ptr,
                                     size_t len);
    int32_t protoarc_draft_set_string(ProtoarcDraft* draft,
                                      ProtoarcPath path,
                                      const char* ptr,
                                      size_t len);
    int32_t protoarc_draft_push(ProtoarcDraft* draft, ProtoarcPath path, const ProtoarcValue* value);
    int32_t protoarc_draft_remove(ProtoarcDraft* draft, ProtoarcPath path);
    int32_t protoarc_draft_finish_diff(ProtoarcDraft* draft,
                                       const ProtoarcAllocator* alloc,
                                       ProtoarcSlice* out);

    int32_t protoarc_fork(const ProtoarcChunkStore* store,
                          const uint8_t root_hash[32],
                          ProtoarcSlice diff_bytes,
                          uint8_t new_root_out[32]);
    """
)


def _verify_c_layouts() -> None:
    ptr_size = ffi.sizeof("void*")
    assert ffi.offsetof("ProtoarcPathStep", "index") == 8
    assert ffi.offsetof("ProtoarcPathStep", "key_int") == 16
    assert ffi.offsetof("ProtoarcPathStep", "key_str") == 24
    assert ffi.offsetof("ProtoarcPathStep", "key_str_len") == 24 + ptr_size
    assert ffi.offsetof("ProtoarcPathStep", "range_start") == 24 + 2 * ptr_size
    assert ffi.offsetof("ProtoarcPathStep", "range_end") == 32 + 2 * ptr_size
    assert ffi.offsetof("ProtoarcPathStep", "range_has_start") == 40 + 2 * ptr_size
    assert ffi.offsetof("ProtoarcPathStep", "range_has_end") == 41 + 2 * ptr_size
    assert ffi.offsetof("ProtoarcPathStep", "range_inclusive") == 42 + 2 * ptr_size
    assert ffi.offsetof("ProtoarcPathStep", "reserved") == 43 + 2 * ptr_size
    assert ffi.sizeof("ProtoarcPathStep") == 48 + 2 * ptr_size


_verify_c_layouts()


def _platform_lib_name() -> str:
    if sys.platform == "darwin":
        return "libprotoarc_c.dylib"
    if sys.platform.startswith("win"):
        return "protoarc_c.dll"
    return "libprotoarc_c.so"


def _candidate_lib_paths() -> list[str]:
    lib_name = _platform_lib_name()
    candidates: list[Path] = []
    here = Path(__file__).resolve()

    # Co-located inside the wheel/package directory.
    candidates.append(here.parent / lib_name)

    # Explicit CARGO_TARGET_DIR if configured.
    cargo_target = os.environ.get("CARGO_TARGET_DIR")
    if cargo_target:
        ct = Path(cargo_target)
        candidates.append(ct / "release" / lib_name)
        candidates.append(ct / "debug" / lib_name)

    # Repo workspace target directories (e.g. <repo>/bindings/python/protoarc/_ffi.py).
    for parent in here.parents:
        target_dir = parent / "target"
        if target_dir.is_dir():
            candidates.append(target_dir / "release" / lib_name)
            candidates.append(target_dir / "debug" / lib_name)
            break

    seen: set[str] = set()
    ordered: list[str] = []
    for path in candidates:
        s = str(path)
        if s not in seen and path.is_file():
            seen.add(s)
            ordered.append(s)

    found = ctypes.util.find_library("protoarc_c")
    if found and found not in seen:
        ordered.append(found)
    if lib_name not in seen:
        ordered.append(lib_name)
    return ordered


def _load_library():
    override = os.environ.get("PROTOARC_C_LIB", "").strip()
    if override:
        lib = ffi.dlopen(override)
    else:
        errors: list[str] = []
        lib = None
        for candidate in _candidate_lib_paths():
            try:
                lib = ffi.dlopen(candidate)
                break
            except OSError as exc:
                errors.append(f"{candidate}: {exc}")
        if lib is None:
            joined = "; ".join(errors)
            raise OSError(
                f"Could not load protoarc-c library (set PROTOARC_C_LIB or build protoarc-c): {joined}"
            )

    abi = int(lib.protoarc_abi_version())
    if abi != PROTOARC_C_ABI_VERSION:
        raise RuntimeError(
            f"protoarc-c ABI mismatch: library reports {abi}, expected {PROTOARC_C_ABI_VERSION}"
        )
    return lib


lib = _load_library()

# Non-NULL dummy byte for zero-length contiguous buffers when C checks `!ptr.is_null()`.
EMPTY_C_BYTE = ffi.new("uint8_t[1]", [0])


def status_name(status: int) -> str:
    raw = lib.protoarc_status_name(status)
    return ffi.string(raw).decode("ascii", errors="replace")


def check_status(status: int, message: str = "") -> None:
    if status != PROTOARC_OK:
        raise exception_for_status(status, status_name(status), message)


def raise_pending_or_status(pending_exc: BaseException | None, status: int, message: str = "") -> None:
    if pending_exc is not None:
        raise pending_exc
    check_status(status, message)


def ensure_32_bytes(value: bytes | bytearray | memoryview, name: str = "hash") -> bytes:
    if isinstance(value, memoryview):
        raw = value.tobytes()
    elif isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    else:
        raise exception_for_status(-1, status_name(-1), f"{name} must be bytes-like")
    if len(raw) != 32:
        raise exception_for_status(-1, status_name(-1), f"{name} must be exactly 32 bytes, got {len(raw)}")
    return raw


# ---- CPython C-API: zero-copy read-only memoryviews & pointer identity ----------------
# Use a private PyDLL handle wrapping ctypes.pythonapi._handle so external callers
# mutating global ctypes.pythonapi.*.argtypes cannot clobber our struct pointer types.

_pyapi = ctypes.PyDLL(None, handle=ctypes.pythonapi._handle)

_PyMemoryView_FromMemory = _pyapi.PyMemoryView_FromMemory
_PyMemoryView_FromMemory.argtypes = [ctypes.c_void_p, ctypes.c_ssize_t, ctypes.c_int]
_PyMemoryView_FromMemory.restype = ctypes.py_object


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


_PyObject_GetBuffer = _pyapi.PyObject_GetBuffer
_PyObject_GetBuffer.argtypes = [ctypes.py_object, ctypes.POINTER(_PyBuffer), ctypes.c_int]
_PyObject_GetBuffer.restype = ctypes.c_int

_PyBuffer_Release = _pyapi.PyBuffer_Release
_PyBuffer_Release.argtypes = [ctypes.POINTER(_PyBuffer)]
_PyBuffer_Release.restype = None


def readonly_memoryview_from_slice(ptr_val: int, length: int) -> memoryview:
    """Wrap a C byte range as a read-only memoryview; 0-length uses memoryview(b"")."""
    if length == 0:
        return memoryview(b"")
    if not ptr_val:
        raise ValueError("cannot create memoryview from NULL pointer with non-zero length")
    return _PyMemoryView_FromMemory(ptr_val, length, PyBUF_READ)


def buffer_ptr(obj: object) -> int:
    """Return the exact base address of a buffer-protocol object via PyObject_GetBuffer."""
    pb = _PyBuffer()
    rc = _PyObject_GetBuffer(obj, ctypes.byref(pb), 0)
    if rc != 0:
        raise BufferError(f"PyObject_GetBuffer failed with {rc}")
    try:
        return 0 if pb.buf is None else int(pb.buf)
    finally:
        _PyBuffer_Release(ctypes.byref(pb))


def raise_closed(kind: str) -> NoReturn:
    raise ValueError(f"{kind} is closed")
