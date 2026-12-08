"""Read-only ProtoView and open_view() context manager."""

from __future__ import annotations

import gc
from typing import TYPE_CHECKING

from ._ffi import (
    PROTOARC_VALUE_BOOL,
    PROTOARC_VALUE_DOUBLE,
    PROTOARC_VALUE_ENUM,
    PROTOARC_VALUE_FLOAT,
    PROTOARC_VALUE_INT32,
    PROTOARC_VALUE_INT64,
    PROTOARC_VALUE_UINT32,
    PROTOARC_VALUE_UINT64,
    ensure_32_bytes,
    ffi,
    lib,
    raise_closed,
    raise_pending_or_status,
    readonly_memoryview_from_slice,
)
from .desc import TreeDesc, coerce_descriptor
from .path import PathLike, build_c_path
from .store import _CallbackContext, prepare_chunk_reader

if TYPE_CHECKING:
    from .draft import ProtoDraft


class ProtoView:
    """Read-only zero-copy view over a dehydrated ProtoArc tree.

    Track every lent ``memoryview`` and release them deterministically on ``close()``
    or ``__exit__`` (normal and exceptional exit).
    """

    def __init__(
        self,
        handle: object,
        ctx: _CallbackContext,
    ) -> None:
        self._handle = handle
        self._ctx = ctx
        self._views: list[tuple[memoryview, list[object]]] = []
        self._drafts: list[ProtoDraft] = []
        self._closed = False
        self._released = False

    def _require_open(self) -> None:
        if self._closed or self._handle is None or self._handle == ffi.NULL:
            raise_closed("view")

    def _register_draft(self, d: ProtoDraft) -> None:
        self._drafts.append(d)

    def _unregister_draft(self, d: ProtoDraft) -> None:
        try:
            self._drafts.remove(d)
        except ValueError:
            pass

    def get_bytes(self, path: PathLike) -> memoryview:
        """Return a read-only zero-copy ``memoryview`` for the ``bytes`` or ``string`` field at ``path``.

        Chunked values point straight into the chunk lent by the reader. Inline values
        point into the view's decoded node buffer. Zero-byte values return an empty
        ``memoryview`` that is still invalidated when the view closes.
        """
        self._require_open()
        c_path, _c_steps, _pinned = build_c_path(path)
        out_slice = ffi.new("ProtoarcSlice*")
        status = lib.protoarc_view_get_bytes(self._handle, c_path, out_slice)
        raise_pending_or_status(self._ctx.take_exc(), status, "protoarc_view_get_bytes")

        ptr_val = 0 if out_slice.ptr == ffi.NULL else int(ffi.cast("uintptr_t", out_slice.ptr))
        mv = readonly_memoryview_from_slice(ptr_val, int(out_slice.len))
        mbufs = [r for r in gc.get_referents(mv) if type(r).__name__ == "managedbuffer"]
        self._views.append((mv, mbufs))
        return mv

    def get_str(self, path: PathLike) -> str:
        """Decode the UTF-8 ``string`` (or ``bytes``) value at ``path`` into a ``str``."""
        self._require_open()
        c_path, _c_steps, _pinned = build_c_path(path)
        out_slice = ffi.new("ProtoarcSlice*")
        status = lib.protoarc_view_get_bytes(self._handle, c_path, out_slice)
        raise_pending_or_status(self._ctx.take_exc(), status, "protoarc_view_get_bytes")

        length = int(out_slice.len)
        if length == 0:
            return ""
        return bytes(ffi.buffer(out_slice.ptr, length)).decode("utf-8")

    def get_scalar(self, path: PathLike) -> bool | int | float:
        """Read the scalar value at ``path`` as ``bool``, ``int``, or ``float``."""
        self._require_open()
        c_path, _c_steps, _pinned = build_c_path(path)
        out_val = ffi.new("ProtoarcValue*")
        status = lib.protoarc_view_get_scalar(self._handle, c_path, out_val)
        raise_pending_or_status(self._ctx.take_exc(), status, "protoarc_view_get_scalar")

        kind = int(out_val.kind)
        if kind == PROTOARC_VALUE_BOOL:
            return bool(out_val.u)
        if kind in (PROTOARC_VALUE_INT32, PROTOARC_VALUE_INT64, PROTOARC_VALUE_ENUM):
            return int(out_val.i)
        if kind in (PROTOARC_VALUE_UINT32, PROTOARC_VALUE_UINT64):
            return int(out_val.u)
        if kind in (PROTOARC_VALUE_FLOAT, PROTOARC_VALUE_DOUBLE):
            return float(out_val.f64)
        raise ValueError(f"unexpected scalar kind: {kind}")

    def get_len(self, path: PathLike) -> int:
        """Return the byte length (for bytes/string) or element count (for list/map) at ``path``."""
        self._require_open()
        c_path, _c_steps, _pinned = build_c_path(path)
        out_len = ffi.new("size_t*")
        status = lib.protoarc_view_get_len(self._handle, c_path, out_len)
        raise_pending_or_status(self._ctx.take_exc(), status, "protoarc_view_get_len")
        return int(out_len[0])

    def get_hash(self, path: PathLike) -> bytes:
        """Return the 32-byte structural hash of the bytes, string, message, or list collection at ``path``."""
        self._require_open()
        c_path, _c_steps, _pinned = build_c_path(path)
        out_hash = ffi.new("uint8_t[32]")
        status = lib.protoarc_view_get_hash(self._handle, c_path, out_hash)
        raise_pending_or_status(self._ctx.take_exc(), status, "protoarc_view_get_hash")
        return bytes(ffi.buffer(out_hash, 32))

    def draft(self) -> ProtoDraft:
        """Open a ``ProtoDraft`` borrowing this view."""
        from .draft import ProtoDraft

        self._require_open()
        out_draft = ffi.new("ProtoarcDraft**")
        status = lib.protoarc_draft_new(self._handle, out_draft)
        raise_pending_or_status(self._ctx.take_exc(), status, "protoarc_draft_new")
        d = ProtoDraft(out_draft[0], self, owns_view=False)
        self._register_draft(d)
        return d

    def _release_views(self) -> BufferError | None:
        buffer_err: BufferError | None = None
        remaining: list[tuple[memoryview, list[object]]] = []
        for mv, mbufs in reversed(self._views):
            failed = False
            for mbuf in mbufs:
                for ref in gc.get_referrers(mbuf):
                    if isinstance(ref, memoryview):
                        try:
                            ref.release()
                        except ValueError:
                            pass
                        except BufferError as exc:
                            if buffer_err is None:
                                buffer_err = exc
                            failed = True
            try:
                mv.release()
            except ValueError:
                pass
            except BufferError as exc:
                if buffer_err is None:
                    buffer_err = exc
                failed = True
            if failed:
                remaining.append((mv, mbufs))
        remaining.reverse()
        self._views = remaining
        return buffer_err

    def _close_impl(self) -> BufferError | None:
        self._closed = True
        if self._released:
            return None
        # 1. Release all tracked memoryviews and their derived sibling memoryviews first.
        buffer_err = self._release_views()
        if buffer_err is not None:
            # An external buffer export still pins backing memory; do NOT free C handles or
            # clear pinned buffers while exported so UAF/SIGSEGV cannot occur.
            return buffer_err
        self._released = True
        try:
            # 2. Free any child drafts in reverse order before closing the view.
            for d in reversed(list(self._drafts)):
                try:
                    d._close_without_unregister(raise_on_buffer_error=False)
                except BaseException:
                    pass
            self._drafts.clear()
        finally:
            try:
                if self._handle is not None and self._handle != ffi.NULL:
                    lib.protoarc_view_close(self._handle)
            finally:
                self._handle = ffi.NULL
                self._ctx.clear()
        return None

    def close(self) -> None:
        """Release all tracked memoryviews, free any borrowed drafts, close C view, and unpin buffers."""
        buffer_err = self._close_impl()
        if buffer_err is not None:
            raise buffer_err

    def __enter__(self) -> ProtoView:
        self._require_open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        buffer_err = self._close_impl()
        if buffer_err is not None and exc_type is None:
            raise buffer_err
        return False

    def __del__(self) -> None:
        if getattr(self, "_released", True) is False:
            try:
                self._close_impl()
            except BaseException:
                pass


def open_view(
    root_hash: bytes | bytearray | memoryview,
    chunk_reader: object,
    descriptor: bytes | bytearray | memoryview | TreeDesc,
) -> ProtoView:
    """Open a read-only ``ProtoView`` context manager over ``root_hash``."""
    root_bytes = ensure_32_bytes(root_hash, "root_hash")
    desc_bytes = coerce_descriptor(descriptor)
    c_reader, ctx = prepare_chunk_reader(chunk_reader)

    out_view = ffi.new("ProtoarcView**")
    root_buf = ffi.from_buffer("const uint8_t[32]", root_bytes)
    if len(desc_bytes) == 0:
        desc_buf = ffi.NULL
    else:
        desc_buf = ffi.from_buffer("const uint8_t[]", desc_bytes)

    try:
        status = lib.protoarc_view_open(c_reader, root_buf, desc_buf, len(desc_bytes), out_view)
        raise_pending_or_status(ctx.take_exc(), status, "protoarc_view_open")
    except BaseException:
        ctx.clear()
        raise

    return ProtoView(out_view[0], ctx)
