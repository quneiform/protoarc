"""ChunkReader and ChunkStore adapters supporting Python buffers, (ptr, len) tuples, and C pointers."""

from __future__ import annotations

import ctypes
from typing import Callable, Mapping, Optional, Protocol, Tuple, Union

from ._ffi import EMPTY_C_BYTE, buffer_ptr, ffi
from .errors import PROTOARC_ERR_INVALID_ARG, exception_for_status
from ._ffi import status_name

ChunkResult = Union[bytes, bytearray, memoryview, Tuple[int, int], None]
ReadChunkCallable = Callable[[bytes], ChunkResult]
PutChunkCallable = Callable[[bytes, bytes], Optional[Union[int, bool]]]


class ChunkReaderProtocol(Protocol):
    def read_chunk(self, chunk_hash: bytes) -> ChunkResult: ...


class ChunkStoreProtocol(ChunkReaderProtocol, Protocol):
    def put_chunk(self, chunk_hash: bytes, data: bytes) -> Optional[Union[int, bool]]: ...


class ChunkReader:
    """Chunk reader wrapping a Python callable/object or a direct C ProtoarcChunkReader*."""

    def __init__(
        self,
        read_chunk: ReadChunkCallable | ChunkReaderProtocol | None = None,
        *,
        c_ptr: object = None,
    ) -> None:
        if read_chunk is not None and c_ptr is not None:
            raise ValueError("specify either read_chunk or c_ptr, not both")
        if read_chunk is None and c_ptr is None:
            raise ValueError("ChunkReader requires read_chunk or c_ptr")
        self._read_fn: ReadChunkCallable | None = None
        if read_chunk is not None:
            if callable(read_chunk):
                self._read_fn = read_chunk
            elif hasattr(read_chunk, "read_chunk") and callable(read_chunk.read_chunk):
                self._read_fn = read_chunk.read_chunk
            else:
                raise TypeError("read_chunk must be callable or have a callable .read_chunk method")
        self.c_ptr = c_ptr

    @classmethod
    def from_c_ptr(cls, ptr: object) -> ChunkReader:
        """Wrap an existing C ProtoarcChunkReader* (int address, ctypes pointer, or cffi cdata)."""
        return cls(c_ptr=ptr)

    @classmethod
    def from_mapping(cls, blocks: Mapping[bytes, bytes | bytearray | memoryview]) -> ChunkReader:
        return cls(blocks.get)

    def read_chunk(self, chunk_hash: bytes) -> ChunkResult:
        if self._read_fn is None:
            raise RuntimeError("C-backed ChunkReader cannot be invoked directly from Python")
        return self._read_fn(chunk_hash)


class ChunkStore:
    """Chunk store wrapping read_chunk and put_chunk callables (or a dict-backed store)."""

    def __init__(
        self,
        read_chunk: ReadChunkCallable,
        put_chunk: PutChunkCallable,
    ) -> None:
        if not callable(read_chunk):
            raise TypeError("read_chunk must be callable")
        if not callable(put_chunk):
            raise TypeError("put_chunk must be callable")
        self._read_fn = read_chunk
        self._put_fn = put_chunk

    @classmethod
    def from_dict(cls, blocks: dict[bytes, bytes] | None = None) -> MemChunkStore:
        return MemChunkStore(blocks)

    def read_chunk(self, chunk_hash: bytes) -> ChunkResult:
        return self._read_fn(chunk_hash)

    def put_chunk(self, chunk_hash: bytes, data: bytes) -> Optional[Union[int, bool]]:
        return self._put_fn(chunk_hash, data)


class MemChunkStore(ChunkStore):
    """Simple in-memory dict-backed ChunkStore."""

    def __init__(self, initial: Mapping[bytes, bytes | bytearray | memoryview] | None = None) -> None:
        self.blocks: dict[bytes, bytes] = {}
        if initial is not None:
            for k, v in initial.items():
                self.blocks[bytes(k)] = bytes(v)
        super().__init__(self._read, self._put)

    def _read(self, chunk_hash: bytes) -> bytes | None:
        return self.blocks.get(chunk_hash)

    def _put(self, chunk_hash: bytes, data: bytes) -> int:
        if chunk_hash not in self.blocks:
            self.blocks[chunk_hash] = data
        return 0


class _CallbackContext:
    """Holds pinned Python chunk buffers and pending callback exceptions across FFI."""

    __slots__ = ("pinned", "pending_exc", "_keepalive")

    def __init__(self) -> None:
        self.pinned: dict[tuple[int, int], tuple[object, memoryview]] = {}
        self.pending_exc: BaseException | None = None
        self._keepalive: list[object] = []

    def take_exc(self) -> BaseException | None:
        exc = self.pending_exc
        self.pending_exc = None
        return exc

    def clear(self) -> None:
        self.pinned.clear()
        self._keepalive.clear()
        self.pending_exc = None


def _extract_c_reader_ptr(obj: object):
    """Return a cffi `const ProtoarcChunkReader*` if `obj` is a direct C pointer/struct, else None."""
    if isinstance(obj, ChunkReader):
        if obj.c_ptr is None:
            return None
        obj = obj.c_ptr

    if isinstance(obj, int) and not isinstance(obj, bool):
        if obj == 0:
            raise exception_for_status(
                PROTOARC_ERR_INVALID_ARG,
                status_name(PROTOARC_ERR_INVALID_ARG),
                "NULL ProtoarcChunkReader pointer",
            )
        return ffi.cast("const ProtoarcChunkReader*", obj)

    if isinstance(obj, ctypes.c_void_p):
        if not obj.value:
            raise exception_for_status(
                PROTOARC_ERR_INVALID_ARG,
                status_name(PROTOARC_ERR_INVALID_ARG),
                "NULL ProtoarcChunkReader pointer",
            )
        return ffi.cast("const ProtoarcChunkReader*", obj.value)

    if isinstance(obj, ctypes.Structure):
        return ffi.cast("const ProtoarcChunkReader*", ctypes.addressof(obj))

    if isinstance(obj, ctypes._Pointer):
        addr = ctypes.cast(obj, ctypes.c_void_p).value
        if not addr:
            raise exception_for_status(
                PROTOARC_ERR_INVALID_ARG,
                status_name(PROTOARC_ERR_INVALID_ARG),
                "NULL ProtoarcChunkReader pointer",
            )
        return ffi.cast("const ProtoarcChunkReader*", addr)

    if isinstance(obj, ffi.CData):
        tp = ffi.typeof(obj)
        if tp.kind == "pointer":
            if obj == ffi.NULL:
                raise exception_for_status(
                    PROTOARC_ERR_INVALID_ARG,
                    status_name(PROTOARC_ERR_INVALID_ARG),
                    "NULL ProtoarcChunkReader pointer",
                )
            return ffi.cast("const ProtoarcChunkReader*", obj)
        if tp.kind == "struct" and tp.cname == "ProtoarcChunkReader":
            return ffi.addressof(obj)

    return None


def _resolve_read_callable(reader: object) -> ReadChunkCallable:
    if isinstance(reader, ChunkReader):
        if reader._read_fn is None:
            raise TypeError("expected Python-callable ChunkReader")
        return reader._read_fn
    if callable(reader):
        return reader
    if hasattr(reader, "read_chunk") and callable(reader.read_chunk):
        return reader.read_chunk
    raise TypeError(
        "chunk_reader must be a callable, an object with .read_chunk, ChunkReader, or a C ProtoarcChunkReader*"
    )


def make_read_chunk_callback(read_fn: ReadChunkCallable, ctx: _CallbackContext):
    """Create a cffi read_chunk callback pinning Python buffers and capturing exceptions."""

    @ffi.callback("ProtoarcSlice(void*, const uint8_t*)")
    def _read_cb(_c_ctx, hash_ptr):
        try:
            if ctx.pending_exc is not None:
                return (ffi.NULL, 0)
            chunk_hash = bytes(ffi.buffer(hash_ptr, 32))
            result = read_fn(chunk_hash)
            if result is None:
                return (ffi.NULL, 0)
            if isinstance(result, tuple) and len(result) == 2:
                ptr_val, length = result
                if ptr_val is None or ptr_val == 0:
                    return (ffi.NULL, 0)
                length_int = int(length)
                if length_int < 0:
                    raise ValueError(f"negative chunk length {length_int}")
                return (ffi.cast("const uint8_t*", int(ptr_val)), length_int)

            mv = memoryview(result)
            if not mv.c_contiguous:
                pinned_obj: object = bytes(mv)
                mv = memoryview(pinned_obj)
            else:
                pinned_obj = result
            length_int = len(mv)
            if length_int == 0:
                return (EMPTY_C_BYTE, 0)
            addr = buffer_ptr(mv)
            key = (addr, length_int)
            if key not in ctx.pinned:
                ctx.pinned[key] = (pinned_obj, mv)
            return (ffi.cast("const uint8_t*", addr), length_int)
        except BaseException as exc:
            if ctx.pending_exc is None:
                ctx.pending_exc = exc
            return (ffi.NULL, 0)

    return _read_cb


def prepare_chunk_reader(chunk_reader: object) -> tuple[object, _CallbackContext]:
    """Return (c_reader_ptr, _CallbackContext) for protoarc_view_open."""
    ctx = _CallbackContext()
    c_ptr = _extract_c_reader_ptr(chunk_reader)
    if c_ptr is not None:
        # Keep original object alive if it owns the underlying C struct memory.
        ctx._keepalive.append(chunk_reader)
        return c_ptr, ctx

    read_fn = _resolve_read_callable(chunk_reader)
    cb = make_read_chunk_callback(read_fn, ctx)
    c_reader = ffi.new("ProtoarcChunkReader*", {"ctx": ffi.NULL, "read_chunk": cb})
    ctx._keepalive.extend([chunk_reader, cb, c_reader])
    return c_reader, ctx
