"""Layer 2: fork() applies canonical FieldDiff bytes to a stored ProtoArc tree."""

from __future__ import annotations

from ._ffi import EMPTY_C_BYTE, ensure_32_bytes, ffi, lib, raise_pending_or_status
from .desc import TreeDesc, coerce_descriptor
from .store import _CallbackContext, make_read_chunk_callback


def _resolve_store_callables(store: object):
    read_fn = getattr(store, "read_chunk", None)
    put_fn = getattr(store, "put_chunk", None)
    if not callable(read_fn) or not callable(put_fn):
        raise TypeError("store must provide callable .read_chunk(hash) and .put_chunk(hash, data) methods")
    return read_fn, put_fn


def fork(
    store: object,
    root_hash: bytes | bytearray | memoryview,
    diff_bytes: bytes | bytearray | memoryview,
    descriptor: bytes | bytearray | memoryview | TreeDesc,
) -> bytes:
    """Apply canonical ``diff_bytes`` to ``root_hash`` in ``store`` and return the new 32-byte root hash."""
    root_raw = ensure_32_bytes(root_hash, "root_hash")
    desc_raw = coerce_descriptor(descriptor)

    if isinstance(diff_bytes, memoryview):
        diff_raw = diff_bytes if diff_bytes.c_contiguous else bytes(diff_bytes)
    elif isinstance(diff_bytes, (bytes, bytearray)):
        diff_raw = diff_bytes
    else:
        raise TypeError(f"diff_bytes must be bytes-like, got {type(diff_bytes).__name__}")

    read_fn, put_fn = _resolve_store_callables(store)
    ctx = _CallbackContext()
    read_cb = make_read_chunk_callback(read_fn, ctx)

    @ffi.callback("int32_t(void*, const uint8_t*, const uint8_t*, size_t)")
    def _put_cb(_c_ctx, hash_ptr, ptr, length):
        try:
            if ctx.pending_exc is not None:
                return -1
            chunk_hash = bytes(ffi.buffer(hash_ptr, 32))
            block_bytes = b"" if length == 0 else bytes(ffi.buffer(ptr, int(length)))
            rc = put_fn(chunk_hash, block_bytes)
            if rc is None or rc is True:
                return 0
            if rc is False:
                return 1
            if isinstance(rc, int):
                return int(rc)
            return 1
        except BaseException as exc:
            if ctx.pending_exc is None:
                ctx.pending_exc = exc
            return -1

    desc_len = len(desc_raw)
    desc_buf = EMPTY_C_BYTE if desc_len == 0 else ffi.from_buffer("const uint8_t[]", desc_raw)

    diff_len = len(diff_raw)
    diff_buf = EMPTY_C_BYTE if diff_len == 0 else ffi.from_buffer("const uint8_t[]", diff_raw)
    c_diff = ffi.new("ProtoarcSlice*", {"ptr": diff_buf, "len": diff_len})[0]

    c_store = ffi.new(
        "ProtoarcChunkStore*",
        {
            "ctx": ffi.NULL,
            "read_chunk": read_cb,
            "put_chunk": _put_cb,
            "desc_ptr": desc_buf,
            "desc_len": desc_len,
        },
    )
    root_buf = ffi.from_buffer("const uint8_t[32]", root_raw)
    new_root_out = ffi.new("uint8_t[32]")

    try:
        status = lib.protoarc_fork(c_store, root_buf, c_diff, new_root_out)
        raise_pending_or_status(ctx.take_exc(), status, "protoarc_fork")
        return bytes(ffi.buffer(new_root_out, 32))
    finally:
        ctx.clear()
