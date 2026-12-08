"""Standalone zero-copy Python bindings for protoarc-c (ABI v2)."""

from __future__ import annotations

from ._ffi import (
    PROTOARC_ALGORITHM_SHA256,
    PROTOARC_C_ABI_VERSION,
    PROTOARC_DESC_MAX_LEN,
    PROTOARC_LIST_CHUNK_SIZE,
    PROTOARC_LIST_THRESHOLD,
    PROTOARC_REDACTION_NONE,
    PROTOARC_REDACTION_PLAIN_HASH,
    buffer_ptr,
    lib,
    status_name,
)
from .desc import Algorithm, RedactionMode, TreeDesc
from .draft import ProtoDraft, ValueKind, draft
from .errors import (
    AllocError,
    BadDescError,
    BadDiffError,
    CorruptError,
    EditRefusedError,
    InexactPathError,
    InternalError,
    InvalidArgError,
    MissingChunkError,
    NotContiguousError,
    NotFoundError,
    ProtoarcError,
    StoreError,
    WrongKindError,
)
from .fork import fork
from .path import FieldPath, PathStep
from .store import ChunkReader, ChunkStore, MemChunkStore
from .view import ProtoView, open_view


def abi_version() -> int:
    """Return the loaded protoarc-c ABI version."""
    return int(lib.protoarc_abi_version())


__all__ = [
    "PROTOARC_C_ABI_VERSION",
    "PROTOARC_DESC_MAX_LEN",
    "PROTOARC_ALGORITHM_SHA256",
    "PROTOARC_REDACTION_NONE",
    "PROTOARC_REDACTION_PLAIN_HASH",
    "PROTOARC_LIST_THRESHOLD",
    "PROTOARC_LIST_CHUNK_SIZE",
    "Algorithm",
    "RedactionMode",
    "TreeDesc",
    "PathStep",
    "FieldPath",
    "ChunkReader",
    "ChunkStore",
    "MemChunkStore",
    "ProtoView",
    "ProtoDraft",
    "ValueKind",
    "open_view",
    "draft",
    "fork",
    "abi_version",
    "status_name",
    "buffer_ptr",
    "ProtoarcError",
    "InvalidArgError",
    "MissingChunkError",
    "CorruptError",
    "NotFoundError",
    "WrongKindError",
    "NotContiguousError",
    "AllocError",
    "StoreError",
    "BadDiffError",
    "BadDescError",
    "EditRefusedError",
    "InexactPathError",
    "InternalError",
]
