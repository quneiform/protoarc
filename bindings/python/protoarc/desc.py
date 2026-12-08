"""Tree descriptor encoding (TreeDesc v2 / PATD\\x02)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum

from ._ffi import (
    PROTOARC_ALGORITHM_SHA256,
    PROTOARC_DESC_MAX_LEN,
    PROTOARC_LIST_CHUNK_SIZE,
    PROTOARC_LIST_THRESHOLD,
    PROTOARC_REDACTION_NONE,
    PROTOARC_REDACTION_PLAIN_HASH,
    check_status,
    ffi,
    lib,
)


class Algorithm(IntEnum):
    SHA256 = PROTOARC_ALGORITHM_SHA256


class RedactionMode(IntEnum):
    NONE = PROTOARC_REDACTION_NONE
    PLAIN_HASH = PROTOARC_REDACTION_PLAIN_HASH


@dataclass(frozen=True)
class TreeDesc:
    """Configuration descriptor passed alongside root hashes to protoarc views and forks."""

    algorithm: int = PROTOARC_ALGORITHM_SHA256
    redaction_mode: int = PROTOARC_REDACTION_NONE
    inline_bytes_threshold: int = 256
    chunk_size: int = 8 * 1024 * 1024
    arity: int = 4
    list_threshold: int = PROTOARC_LIST_THRESHOLD
    list_chunk_size: int = PROTOARC_LIST_CHUNK_SIZE

    def encode(self) -> bytes:
        out = ffi.new("uint8_t[]", PROTOARC_DESC_MAX_LEN)
        out_len = ffi.new("size_t*")
        status = lib.protoarc_desc_encode(
            int(self.algorithm),
            int(self.redaction_mode),
            int(self.inline_bytes_threshold),
            int(self.chunk_size),
            int(self.arity),
            int(self.list_threshold),
            int(self.list_chunk_size),
            out,
            PROTOARC_DESC_MAX_LEN,
            out_len,
        )
        check_status(status, "protoarc_desc_encode")
        return bytes(ffi.buffer(out, out_len[0]))


def coerce_descriptor(descriptor: bytes | bytearray | memoryview | TreeDesc) -> bytes:
    if isinstance(descriptor, TreeDesc):
        return descriptor.encode()
    if isinstance(descriptor, memoryview):
        return descriptor.tobytes()
    if isinstance(descriptor, (bytes, bytearray)):
        return bytes(descriptor)
    raise TypeError(f"descriptor must be bytes-like or TreeDesc, got {type(descriptor).__name__}")
