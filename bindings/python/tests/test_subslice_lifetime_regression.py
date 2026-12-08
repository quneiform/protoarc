"""Regression tests for derived memoryview sub-slice lifetime safety in protoarc-py."""

from __future__ import annotations

import gc
import hashlib
import unittest

from protoarc import FieldPath, MemChunkStore, PathStep, TreeDesc, draft, fork, open_view

EMPTY_NODE_BODY = b"\x00\x00"
EMPTY_NODE_BLOCK = b"PA3M" + EMPTY_NODE_BODY
EMPTY_NODE_ROOT_HASH = hashlib.sha256(b"protoarc:v3:message" + EMPTY_NODE_BODY).digest()
DESC = TreeDesc(
    algorithm=1,
    redaction_mode=0,
    inline_bytes_threshold=256,
    chunk_size=8 * 1024 * 1024,
    arity=4,
).encode()


class TestDerivedMemoryviewLifetimeRegression(unittest.TestCase):
    def test_subslice_and_alias_do_not_read_freed_memory_after_exit(self) -> None:
        inline_secret = b"SECRET_INLINE_DATA_1234567890"
        chunk_payload = b"X" * 1024
        store = MemChunkStore({EMPTY_NODE_ROOT_HASH: EMPTY_NODE_BLOCK})
        with draft(EMPTY_NODE_ROOT_HASH, store, DESC) as d:
            d.set_bytes(FieldPath([PathStep.field(1)]), inline_secret)
            d.set_bytes(FieldPath([PathStep.field(2)]), chunk_payload)
            diff = d.finish_diff()
        root = fork(store, EMPTY_NODE_ROOT_HASH, diff, DESC)

        sub_inline = None
        sub_chunk = None
        dup_inline = None
        exit_refused = False
        try:
            with open_view(
                root,
                lambda h: bytearray(store.blocks[h]) if h in store.blocks else None,
                DESC,
            ) as view:
                mv_in = view.get_bytes(FieldPath([PathStep.field(1)]))
                mv_ch = view.get_bytes(FieldPath([PathStep.field(2)]))
                sub_inline = mv_in[0:18]
                sub_chunk = mv_ch[0:16]
                dup_inline = memoryview(mv_in)
        except BufferError:
            exit_refused = True

        gc.collect()
        _churn = [bytearray(len(inline_secret)) for _ in range(1000)]
        _churn2 = [bytearray(2048) for _ in range(1000)]

        try:
            if not exit_refused:
                for label, derived, expected in (
                    ("sub_inline", sub_inline, inline_secret[:18]),
                    ("dup_inline", dup_inline, inline_secret),
                    ("sub_chunk", sub_chunk, chunk_payload[:16]),
                ):
                    assert derived is not None
                    try:
                        observed = bytes(derived)
                    except ValueError:
                        # Cleanly invalidated after context exit is acceptable.
                        continue
                    self.assertEqual(
                        observed,
                        expected,
                        f"{label} read freed/corrupted memory after ProtoView exit",
                    )
        finally:
            for dview in (sub_inline, sub_chunk, dup_inline):
                if dview is not None:
                    try:
                        dview.release()
                    except ValueError:
                        pass


if __name__ == "__main__":
    unittest.main()
