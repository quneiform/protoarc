"""Exception hierarchy and status code mapping for protoarc-c."""

from __future__ import annotations

from typing import Type

PROTOARC_OK = 0
PROTOARC_ERR_INVALID_ARG = -1
PROTOARC_ERR_MISSING_CHUNK = -2
PROTOARC_ERR_CORRUPT = -3
PROTOARC_ERR_NOT_FOUND = -4
PROTOARC_ERR_WRONG_KIND = -5
PROTOARC_ERR_NOT_CONTIGUOUS = -6
PROTOARC_ERR_ALLOC = -7
PROTOARC_ERR_STORE = -8
PROTOARC_ERR_BAD_DIFF = -9
PROTOARC_ERR_BAD_DESC = -10
PROTOARC_ERR_EDIT_REFUSED = -11
PROTOARC_ERR_INEXACT_PATH = -12
PROTOARC_ERR_INTERNAL = -99


class ProtoarcError(Exception):
    """Base error raised when a protoarc-c call returns a negative status."""

    def __init__(self, status: int, status_name: str, message: str = "") -> None:
        self.status = status
        self.status_name = status_name
        detail = f"{status_name} ({status})"
        if message:
            detail = f"{detail}: {message}"
        super().__init__(detail)


class InvalidArgError(ProtoarcError, ValueError):
    """PROTOARC_ERR_INVALID_ARG (-1)."""


class MissingChunkError(ProtoarcError):
    """PROTOARC_ERR_MISSING_CHUNK (-2)."""


class CorruptError(ProtoarcError):
    """PROTOARC_ERR_CORRUPT (-3)."""


class NotFoundError(ProtoarcError):
    """PROTOARC_ERR_NOT_FOUND (-4)."""


class WrongKindError(ProtoarcError):
    """PROTOARC_ERR_WRONG_KIND (-5)."""


class NotContiguousError(ProtoarcError):
    """PROTOARC_ERR_NOT_CONTIGUOUS (-6)."""


class AllocError(ProtoarcError):
    """PROTOARC_ERR_ALLOC (-7)."""


class StoreError(ProtoarcError):
    """PROTOARC_ERR_STORE (-8)."""


class BadDiffError(ProtoarcError):
    """PROTOARC_ERR_BAD_DIFF (-9)."""


class BadDescError(ProtoarcError):
    """PROTOARC_ERR_BAD_DESC (-10)."""


class EditRefusedError(ProtoarcError):
    """PROTOARC_ERR_EDIT_REFUSED (-11)."""


class InexactPathError(ProtoarcError):
    """PROTOARC_ERR_INEXACT_PATH (-12)."""


class InternalError(ProtoarcError, RuntimeError):
    """PROTOARC_ERR_INTERNAL (-99)."""


_STATUS_MAP: dict[int, Type[ProtoarcError]] = {
    PROTOARC_ERR_INVALID_ARG: InvalidArgError,
    PROTOARC_ERR_MISSING_CHUNK: MissingChunkError,
    PROTOARC_ERR_CORRUPT: CorruptError,
    PROTOARC_ERR_NOT_FOUND: NotFoundError,
    PROTOARC_ERR_WRONG_KIND: WrongKindError,
    PROTOARC_ERR_NOT_CONTIGUOUS: NotContiguousError,
    PROTOARC_ERR_ALLOC: AllocError,
    PROTOARC_ERR_STORE: StoreError,
    PROTOARC_ERR_BAD_DIFF: BadDiffError,
    PROTOARC_ERR_BAD_DESC: BadDescError,
    PROTOARC_ERR_EDIT_REFUSED: EditRefusedError,
    PROTOARC_ERR_INEXACT_PATH: InexactPathError,
    PROTOARC_ERR_INTERNAL: InternalError,
}


def exception_for_status(status: int, status_name: str, message: str = "") -> ProtoarcError:
    cls = _STATUS_MAP.get(status, ProtoarcError)
    return cls(status, status_name, message)
