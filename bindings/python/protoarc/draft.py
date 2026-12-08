"""ProtoDraft and draft() context manager for recording canonical FieldDiffs."""

from __future__ import annotations

from enum import IntEnum
from typing import Union

from ._ffi import (
    PROTOARC_VALUE_BOOL,
    PROTOARC_VALUE_BYTES,
    PROTOARC_VALUE_DOUBLE,
    PROTOARC_VALUE_ENUM,
    PROTOARC_VALUE_FLOAT,
    PROTOARC_VALUE_INT32,
    PROTOARC_VALUE_INT64,
    PROTOARC_VALUE_STRING,
    PROTOARC_VALUE_UINT32,
    PROTOARC_VALUE_UINT64,
    check_status,
    ffi,
    lib,
    raise_closed,
    raise_pending_or_status,
    status_name,
)
from .errors import PROTOARC_ERR_INVALID_ARG, exception_for_status
from .desc import TreeDesc
from .path import PathLike, build_c_path
from .view import ProtoView, open_view


class ValueKind(IntEnum):
    BOOL = PROTOARC_VALUE_BOOL
    INT32 = PROTOARC_VALUE_INT32
    INT64 = PROTOARC_VALUE_INT64
    UINT32 = PROTOARC_VALUE_UINT32
    UINT64 = PROTOARC_VALUE_UINT64
    FLOAT = PROTOARC_VALUE_FLOAT
    DOUBLE = PROTOARC_VALUE_DOUBLE
    ENUM = PROTOARC_VALUE_ENUM
    BYTES = PROTOARC_VALUE_BYTES
    STRING = PROTOARC_VALUE_STRING


_KIND_ALIASES: dict[str, int] = {
    "bool": PROTOARC_VALUE_BOOL,
    "int32": PROTOARC_VALUE_INT32,
    "int64": PROTOARC_VALUE_INT64,
    "uint32": PROTOARC_VALUE_UINT32,
    "uint64": PROTOARC_VALUE_UINT64,
    "float": PROTOARC_VALUE_FLOAT,
    "double": PROTOARC_VALUE_DOUBLE,
    "enum": PROTOARC_VALUE_ENUM,
    "bytes": PROTOARC_VALUE_BYTES,
    "string": PROTOARC_VALUE_STRING,
    "str": PROTOARC_VALUE_STRING,
}

ScalarOrBytesValue = Union[bool, int, float, bytes, bytearray, memoryview, str]


def _resolve_kind(value: ScalarOrBytesValue, kind: int | str | None) -> int:
    if kind is not None:
        if isinstance(kind, str):
            resolved = _KIND_ALIASES.get(kind.lower())
            if resolved is None:
                raise exception_for_status(
                    PROTOARC_ERR_INVALID_ARG,
                    status_name(PROTOARC_ERR_INVALID_ARG),
                    f"unknown value kind {kind!r}",
                )
            return resolved
        return int(kind)

    if isinstance(value, bool):
        return PROTOARC_VALUE_BOOL
    if isinstance(value, int):
        if value >= (1 << 63):
            return PROTOARC_VALUE_UINT64
        return PROTOARC_VALUE_INT64
    if isinstance(value, float):
        return PROTOARC_VALUE_DOUBLE
    if isinstance(value, str):
        return PROTOARC_VALUE_STRING
    if isinstance(value, (bytes, bytearray, memoryview)):
        return PROTOARC_VALUE_BYTES
    raise TypeError(f"unsupported value type: {type(value).__name__}")


def _check_int_range(value: int, low: int, high: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} value must be int, got {type(value).__name__}")
    if value < low or value > high:
        raise exception_for_status(
            PROTOARC_ERR_INVALID_ARG,
            status_name(PROTOARC_ERR_INVALID_ARG),
            f"{label} value {value} out of range [{low}, {high}]",
        )
    return value


def _build_c_value(value: ScalarOrBytesValue, kind: int | str | None = None) -> tuple[object, list[object]]:
    resolved_kind = _resolve_kind(value, kind)
    c_val = ffi.new("ProtoarcValue*")
    c_val.kind = resolved_kind
    c_val.reserved = 0
    pinned: list[object] = []

    if resolved_kind == PROTOARC_VALUE_BOOL:
        c_val.u = 1 if value else 0
    elif resolved_kind == PROTOARC_VALUE_INT32:
        c_val.i = _check_int_range(value, -(1 << 31), (1 << 31) - 1, "int32")  # type: ignore[arg-type]
    elif resolved_kind == PROTOARC_VALUE_INT64:
        c_val.i = _check_int_range(value, -(1 << 63), (1 << 63) - 1, "int64")  # type: ignore[arg-type]
    elif resolved_kind == PROTOARC_VALUE_UINT32:
        c_val.u = _check_int_range(value, 0, (1 << 32) - 1, "uint32")  # type: ignore[arg-type]
    elif resolved_kind == PROTOARC_VALUE_UINT64:
        c_val.u = _check_int_range(value, 0, (1 << 64) - 1, "uint64")  # type: ignore[arg-type]
    elif resolved_kind == PROTOARC_VALUE_FLOAT:
        c_val.f64 = float(value)  # type: ignore[arg-type]
    elif resolved_kind == PROTOARC_VALUE_DOUBLE:
        c_val.f64 = float(value)  # type: ignore[arg-type]
    elif resolved_kind == PROTOARC_VALUE_ENUM:
        c_val.i = _check_int_range(value, -(1 << 31), (1 << 31) - 1, "enum")  # type: ignore[arg-type]
    elif resolved_kind == PROTOARC_VALUE_BYTES:
        if isinstance(value, memoryview):
            raw = value if value.c_contiguous else bytes(value)
        elif isinstance(value, (bytes, bytearray)):
            raw = value
        else:
            raise TypeError(f"bytes value expected bytes-like, got {type(value).__name__}")
        length = len(raw)
        c_val.len = length
        if length == 0:
            c_val.ptr = ffi.NULL
        else:
            buf = ffi.from_buffer("const uint8_t[]", raw)
            pinned.extend([raw, buf])
            c_val.ptr = buf
    elif resolved_kind == PROTOARC_VALUE_STRING:
        if isinstance(value, str):
            raw_s = value.encode("utf-8")
        elif isinstance(value, (bytes, bytearray)):
            raw_s = bytes(value)
        elif isinstance(value, memoryview):
            raw_s = value.tobytes()
        else:
            raise TypeError(f"string value expected str, got {type(value).__name__}")
        length = len(raw_s)
        c_val.len = length
        if length == 0:
            c_val.ptr = ffi.NULL
        else:
            buf = ffi.from_buffer("const uint8_t[]", raw_s)
            pinned.extend([raw_s, buf])
            c_val.ptr = buf
    else:
        raise exception_for_status(
            PROTOARC_ERR_INVALID_ARG,
            status_name(PROTOARC_ERR_INVALID_ARG),
            f"unsupported value kind: {resolved_kind}",
        )

    return c_val, pinned


class ProtoDraft:
    """Draft over a ``ProtoView`` that records edits and emits canonical ``FieldDiff`` bytes.

    Note: Read methods (``get_bytes``, ``get_str``, ``get_scalar``, ``get_len``,
    ``get_hash``) delegate to the underlying ``ProtoView`` and therefore observe the
    **pre-edit base tree** (matching ``protoarc_c.h``).
    """

    def __init__(self, handle: object, view: ProtoView, *, owns_view: bool = True) -> None:
        self._handle = handle
        self._view = view
        self._owns_view = owns_view
        self._closed = False
        self._released = False

    def _require_open(self) -> None:
        if self._closed or self._handle is None or self._handle == ffi.NULL:
            raise_closed("draft")

    # ---- Read methods (delegate to underlying pre-edit base ProtoView) ----

    def get_bytes(self, path: PathLike) -> memoryview:
        """Read bytes/string from the **pre-edit base** ``ProtoView`` as a read-only ``memoryview``."""
        self._require_open()
        return self._view.get_bytes(path)

    def get_str(self, path: PathLike) -> str:
        """Read UTF-8 string from the **pre-edit base** ``ProtoView``."""
        self._require_open()
        return self._view.get_str(path)

    def get_scalar(self, path: PathLike) -> bool | int | float:
        """Read scalar from the **pre-edit base** ``ProtoView``."""
        self._require_open()
        return self._view.get_scalar(path)

    def get_len(self, path: PathLike) -> int:
        """Read length/count from the **pre-edit base** ``ProtoView``."""
        self._require_open()
        return self._view.get_len(path)

    def get_hash(self, path: PathLike) -> bytes:
        """Read structural hash from the **pre-edit base** ``ProtoView``."""
        self._require_open()
        return self._view.get_hash(path)

    # ---- Edit methods ----

    def set(self, path: PathLike, value: ScalarOrBytesValue, *, kind: int | str | None = None) -> ProtoDraft:
        """Set ``path`` to ``value`` (optionally specifying an explicit ``ValueKind``)."""
        self._require_open()
        c_path, _c_steps, _p1 = build_c_path(path)
        c_val, _p2 = _build_c_value(value, kind)
        status = lib.protoarc_draft_set(self._handle, c_path, c_val)
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_set")
        return self

    def set_bool(self, path: PathLike, value: bool) -> ProtoDraft:
        self._require_open()
        c_path, _c_steps, _p1 = build_c_path(path)
        status = lib.protoarc_draft_set_bool(self._handle, c_path, 1 if value else 0)
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_set_bool")
        return self

    def set_int32(self, path: PathLike, value: int) -> ProtoDraft:
        self._require_open()
        v = _check_int_range(value, -(1 << 31), (1 << 31) - 1, "int32")
        c_path, _c_steps, _p1 = build_c_path(path)
        status = lib.protoarc_draft_set_int32(self._handle, c_path, v)
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_set_int32")
        return self

    def set_int64(self, path: PathLike, value: int) -> ProtoDraft:
        self._require_open()
        v = _check_int_range(value, -(1 << 63), (1 << 63) - 1, "int64")
        c_path, _c_steps, _p1 = build_c_path(path)
        status = lib.protoarc_draft_set_int64(self._handle, c_path, v)
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_set_int64")
        return self

    def set_uint32(self, path: PathLike, value: int) -> ProtoDraft:
        self._require_open()
        v = _check_int_range(value, 0, (1 << 32) - 1, "uint32")
        c_path, _c_steps, _p1 = build_c_path(path)
        status = lib.protoarc_draft_set_uint32(self._handle, c_path, v)
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_set_uint32")
        return self

    def set_uint64(self, path: PathLike, value: int) -> ProtoDraft:
        self._require_open()
        v = _check_int_range(value, 0, (1 << 64) - 1, "uint64")
        c_path, _c_steps, _p1 = build_c_path(path)
        status = lib.protoarc_draft_set_uint64(self._handle, c_path, v)
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_set_uint64")
        return self

    def set_float(self, path: PathLike, value: float) -> ProtoDraft:
        self._require_open()
        c_path, _c_steps, _p1 = build_c_path(path)
        status = lib.protoarc_draft_set_float(self._handle, c_path, float(value))
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_set_float")
        return self

    def set_double(self, path: PathLike, value: float) -> ProtoDraft:
        self._require_open()
        c_path, _c_steps, _p1 = build_c_path(path)
        status = lib.protoarc_draft_set_double(self._handle, c_path, float(value))
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_set_double")
        return self

    def set_enum(self, path: PathLike, value: int) -> ProtoDraft:
        self._require_open()
        v = _check_int_range(value, -(1 << 31), (1 << 31) - 1, "enum")
        c_path, _c_steps, _p1 = build_c_path(path)
        status = lib.protoarc_draft_set_enum(self._handle, c_path, v)
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_set_enum")
        return self

    def set_bytes(self, path: PathLike, data: bytes | bytearray | memoryview) -> ProtoDraft:
        self._require_open()
        if isinstance(data, memoryview):
            raw = data if data.c_contiguous else bytes(data)
        elif isinstance(data, (bytes, bytearray)):
            raw = data
        else:
            raise TypeError(f"data must be bytes-like, got {type(data).__name__}")
        c_path, _c_steps, _p1 = build_c_path(path)
        length = len(raw)
        if length == 0:
            buf = ffi.NULL
            pinned = None
        else:
            buf = ffi.from_buffer("const uint8_t[]", raw)
            pinned = (raw, buf)
        status = lib.protoarc_draft_set_bytes(self._handle, c_path, buf, length)
        del pinned
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_set_bytes")
        return self

    def set_string(self, path: PathLike, text: str) -> ProtoDraft:
        self._require_open()
        if not isinstance(text, str):
            raise TypeError(f"text must be str, got {type(text).__name__}")
        raw = text.encode("utf-8")
        c_path, _c_steps, _p1 = build_c_path(path)
        length = len(raw)
        if length == 0:
            buf = ffi.NULL
            pinned = None
        else:
            buf = ffi.from_buffer("const char[]", raw)
            pinned = (raw, buf)
        status = lib.protoarc_draft_set_string(self._handle, c_path, buf, length)
        del pinned
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_set_string")
        return self

    def push(self, path: PathLike, value: ScalarOrBytesValue, kind: int | str | None = None) -> ProtoDraft:
        """Append ``value`` to the repeated field at ``path``."""
        self._require_open()
        c_path, _c_steps, _p1 = build_c_path(path)
        c_val, _p2 = _build_c_value(value, kind)
        status = lib.protoarc_draft_push(self._handle, c_path, c_val)
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_push")
        return self

    def remove(self, path: PathLike) -> ProtoDraft:
        """Remove the field, list element, or map entry at ``path``."""
        self._require_open()
        c_path, _c_steps, _p1 = build_c_path(path)
        status = lib.protoarc_draft_remove(self._handle, c_path)
        raise_pending_or_status(self._view._ctx.take_exc(), status, "protoarc_draft_remove")
        return self

    def finish_diff(self) -> bytes:
        """Encode the draft's canonical ``FieldDiff`` (``PAFD\\x01...``) as ``bytes``."""
        self._require_open()
        alloc_buf = None
        alloc_exc: BaseException | None = None

        @ffi.callback("uint8_t*(void*, size_t)")
        def _alloc_cb(_ctx, length):
            nonlocal alloc_buf, alloc_exc
            try:
                alloc_buf = ffi.new("uint8_t[]", int(length))
                return alloc_buf
            except BaseException as exc:
                alloc_exc = exc
                return ffi.NULL

        c_alloc = ffi.new("ProtoarcAllocator*", {"ctx": ffi.NULL, "alloc": _alloc_cb})
        out_slice = ffi.new("ProtoarcSlice*")
        status = lib.protoarc_draft_finish_diff(self._handle, c_alloc, out_slice)

        pending = self._view._ctx.take_exc()
        if pending is not None:
            raise pending
        if alloc_exc is not None:
            raise alloc_exc
        check_status(status, "protoarc_draft_finish_diff")
        return bytes(ffi.buffer(out_slice.ptr, int(out_slice.len)))

    def _close_without_unregister(self, *, raise_on_buffer_error: bool = True) -> BufferError | None:
        self._closed = True
        if self._released:
            return None
        if self._owns_view:
            self._view._closed = True
            buffer_err = self._view._release_views()
            if buffer_err is not None:
                # An external buffer export still pins backing memory; do NOT free
                # ProtoDraft, ProtoView, or pinned buffers while exported.
                if raise_on_buffer_error:
                    raise buffer_err
                return buffer_err
        self._released = True
        err: BufferError | None = None
        try:
            if self._handle is not None and self._handle != ffi.NULL:
                lib.protoarc_draft_free(self._handle)
        finally:
            self._handle = ffi.NULL
            if self._owns_view:
                err = self._view._close_impl()
        if err is not None and raise_on_buffer_error:
            raise err
        return err

    def close(self) -> None:
        """Deterministically release views, free the C draft, and close the owned view if any."""
        if self._released:
            self._closed = True
            return
        try:
            self._close_without_unregister(raise_on_buffer_error=True)
        finally:
            if self._released and not self._owns_view:
                self._view._unregister_draft(self)

    def __enter__(self) -> ProtoDraft:
        self._require_open()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> bool:
        if self._released:
            self._closed = True
            return False
        buffer_err = None
        try:
            buffer_err = self._close_without_unregister(raise_on_buffer_error=False)
        finally:
            if self._released and not self._owns_view:
                self._view._unregister_draft(self)
        if buffer_err is not None and exc_type is None:
            raise buffer_err
        return False

    def __del__(self) -> None:
        if getattr(self, "_released", True) is False:
            try:
                self._close_without_unregister(raise_on_buffer_error=False)
            except BaseException:
                pass


def draft(
    root_hash: bytes | bytearray | memoryview,
    chunk_reader: object,
    descriptor: bytes | bytearray | memoryview | TreeDesc,
) -> ProtoDraft:
    """Open a ``ProtoDraft`` context manager over ``root_hash``."""
    view = open_view(root_hash, chunk_reader, descriptor)
    out_draft = ffi.new("ProtoarcDraft**")
    try:
        status = lib.protoarc_draft_new(view._handle, out_draft)
        raise_pending_or_status(view._ctx.take_exc(), status, "protoarc_draft_new")
    except BaseException:
        view.close()
        raise
    return ProtoDraft(out_draft[0], view, owns_view=True)
