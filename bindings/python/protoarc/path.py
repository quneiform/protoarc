"""Field path and step constructors matching ProtoarcPathStep (ABI v2)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Sequence, Union

from ._ffi import (
    PROTOARC_SUB_INDEX,
    PROTOARC_SUB_KEY_BOOL,
    PROTOARC_SUB_KEY_INT,
    PROTOARC_SUB_KEY_STRING,
    PROTOARC_SUB_KEY_UINT,
    PROTOARC_SUB_NONE,
    PROTOARC_SUB_RANGE,
    PROTOARC_SUB_WILDCARD,
    check_status,
    ffi,
    status_name,
)
from .errors import InvalidArgError, PROTOARC_ERR_INVALID_ARG


@dataclass(frozen=True)
class PathStep:
    """One step of a ProtoArc field path."""

    field_number: int
    subscript: int = PROTOARC_SUB_NONE
    _index: int = 0
    _key_int: int = 0
    _key_str: bytes | None = None
    _range_start: int = 0
    _range_end: int = 0
    _range_has_start: int = 0
    _range_has_end: int = 0
    _range_inclusive: int = 0

    @classmethod
    def field(cls, field_number: int) -> PathStep:
        return cls(field_number=int(field_number), subscript=PROTOARC_SUB_NONE)

    @classmethod
    def index(cls, field_number: int, idx: int) -> PathStep:
        if idx < 0:
            raise InvalidArgError(
                PROTOARC_ERR_INVALID_ARG,
                status_name(PROTOARC_ERR_INVALID_ARG),
                f"index must be non-negative, got {idx}",
            )
        return cls(field_number=int(field_number), subscript=PROTOARC_SUB_INDEX, _index=int(idx))

    @classmethod
    def key(
        cls,
        field_number: int,
        k: bool | int | str,
        *,
        unsigned: bool | None = None,
    ) -> PathStep:
        if isinstance(k, bool):
            return cls(
                field_number=int(field_number),
                subscript=PROTOARC_SUB_KEY_BOOL,
                _index=1 if k else 0,
            )
        if isinstance(k, int):
            if unsigned is True or (unsigned is None and k >= (1 << 63)):
                if k < 0 or k >= (1 << 64):
                    raise InvalidArgError(
                        PROTOARC_ERR_INVALID_ARG,
                        status_name(PROTOARC_ERR_INVALID_ARG),
                        f"uint64 map key out of range: {k}",
                    )
                return cls(
                    field_number=int(field_number),
                    subscript=PROTOARC_SUB_KEY_UINT,
                    _index=int(k),
                )
            if k < -(1 << 63) or k >= (1 << 63):
                raise InvalidArgError(
                    PROTOARC_ERR_INVALID_ARG,
                    status_name(PROTOARC_ERR_INVALID_ARG),
                    f"int64 map key out of range: {k}",
                )
            return cls(
                field_number=int(field_number),
                subscript=PROTOARC_SUB_KEY_INT,
                _key_int=int(k),
            )
        if isinstance(k, str):
            return cls(
                field_number=int(field_number),
                subscript=PROTOARC_SUB_KEY_STRING,
                _key_str=k.encode("utf-8"),
            )
        raise TypeError(f"unsupported map key type: {type(k).__name__}")

    @classmethod
    def key_bool(cls, field_number: int, k: bool) -> PathStep:
        return cls.key(field_number, bool(k))

    @classmethod
    def key_int(cls, field_number: int, k: int) -> PathStep:
        return cls.key(field_number, int(k), unsigned=False)

    @classmethod
    def key_uint(cls, field_number: int, k: int) -> PathStep:
        return cls.key(field_number, int(k), unsigned=True)

    @classmethod
    def key_str(cls, field_number: int, k: str) -> PathStep:
        if not isinstance(k, str):
            raise TypeError(f"map key must be str, got {type(k).__name__}")
        return cls.key(field_number, k)

    @classmethod
    def wildcard(cls, field_number: int) -> PathStep:
        return cls(field_number=int(field_number), subscript=PROTOARC_SUB_WILDCARD)

    @classmethod
    def range(
        cls,
        field_number: int,
        start: int | None = None,
        end: int | None = None,
        inclusive: bool = False,
    ) -> PathStep:
        return cls(
            field_number=int(field_number),
            subscript=PROTOARC_SUB_RANGE,
            _range_start=0 if start is None else int(start),
            _range_end=0 if end is None else int(end),
            _range_has_start=1 if start is not None else 0,
            _range_has_end=1 if end is not None else 0,
            _range_inclusive=1 if inclusive else 0,
        )


class FieldPath:
    """Sequence of PathSteps."""

    __slots__ = ("steps",)

    def __init__(self, steps: Sequence[PathStep | int]) -> None:
        normalized: list[PathStep] = []
        for step in steps:
            if isinstance(step, PathStep):
                normalized.append(step)
            elif isinstance(step, int) and not isinstance(step, bool):
                normalized.append(PathStep.field(step))
            else:
                raise TypeError(f"invalid path step: {step!r}")
        self.steps: tuple[PathStep, ...] = tuple(normalized)

    @classmethod
    def fields(cls, numbers: Iterable[int]) -> FieldPath:
        return cls([PathStep.field(n) for n in numbers])

    def __len__(self) -> int:
        return len(self.steps)

    def __repr__(self) -> str:
        return f"FieldPath({list(self.steps)!r})"


PathLike = Union[FieldPath, PathStep, int, Sequence[Union[PathStep, int]]]


def build_c_path(path: PathLike) -> tuple[object, object, list[object]]:
    """Build (ProtoarcPath value, steps cdata array, pinned buffer objects) for a C call."""
    if isinstance(path, FieldPath):
        steps = path.steps
    elif isinstance(path, PathStep):
        steps = (path,)
    elif isinstance(path, int) and not isinstance(path, bool):
        steps = (PathStep.field(path),)
    elif isinstance(path, Sequence) and not isinstance(path, (str, bytes, bytearray)):
        steps = FieldPath(path).steps
    else:
        raise TypeError(f"invalid path: {path!r}")

    if not steps:
        check_status(PROTOARC_ERR_INVALID_ARG, "path must not be empty")

    c_steps = ffi.new("ProtoarcPathStep[]", len(steps))
    pinned: list[object] = []
    for idx, step in enumerate(steps):
        cs = c_steps[idx]
        cs.field_number = step.field_number
        cs.subscript = step.subscript
        cs.index = step._index
        cs.key_int = step._key_int
        if step._key_str is not None:
            if len(step._key_str) == 0:
                cs.key_str = ffi.NULL
                cs.key_str_len = 0
            else:
                buf = ffi.from_buffer("const char[]", step._key_str)
                pinned.append((step._key_str, buf))
                cs.key_str = buf
                cs.key_str_len = len(step._key_str)
        else:
            cs.key_str = ffi.NULL
            cs.key_str_len = 0
        cs.range_start = step._range_start
        cs.range_end = step._range_end
        cs.range_has_start = step._range_has_start
        cs.range_has_end = step._range_has_end
        cs.range_inclusive = step._range_inclusive
        # cs.reserved is zero-initialized by ffi.new

    c_path = ffi.new("ProtoarcPath*", {"steps": c_steps, "len": len(steps)})[0]
    return c_path, c_steps, pinned
