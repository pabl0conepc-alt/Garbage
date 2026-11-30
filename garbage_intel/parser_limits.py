"""Allocation-aware bounds for byte-oriented parsers.

The helpers in this module are pure Python, synchronous and side-effect free.
They let a parser validate declared sizes *before* decoding a string, growing
a list, converting a number or passing a buffer to native code. Each check
accepts an explicit :class:`Limits` instance so callers can opt into tighter
bounds without changing the signature of an existing parser.

Nothing here executes input, extracts archives to disk or reads from the
network. A :class:`Budget` is only a counter: it never allocates the data it
accounts for.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import BinaryIO

DEFAULT_CHUNK_BYTES = 64 * 1024

_LIMIT_NAMES = (
    "max_depth",
    "max_items",
    "max_string_bytes",
    "max_number_digits",
    "max_expansion_bytes",
)


class LimitExceeded(ValueError):
    """A parser would exceed one of its configured bounds.

    ``kind`` is one of ``depth``, ``items``, ``string``, ``number`` or
    ``expansion``; ``value`` is the observed size/count and ``limit`` the
    configured maximum. Both are kept as attributes so callers can turn the
    error into a structural note instead of failing the whole analysis.
    """

    def __init__(self, kind: str, value: int, limit: int) -> None:
        self.kind = kind
        self.value = value
        self.limit = limit
        super().__init__(f"{kind} limit exceeded: {value} > {limit}")


@dataclass(frozen=True, slots=True)
class Limits:
    """Independent bounds for the dimensions a parser has to control.

    Depth and item count are deliberately separate: a shallow archive with a
    million members and a thousand-deep path are different failure modes and
    need different ceilings. Defaults are permissive enough for existing
    file-intel limits (4 MiB input, 500 listed archive entries, 1 MiB preview).
    """

    max_depth: int = 64
    max_items: int = 100_000
    max_string_bytes: int = 8 * 1024 * 1024
    max_number_digits: int = 10_000
    max_expansion_bytes: int = 64 * 1024 * 1024

    def __post_init__(self) -> None:
        for name in _LIMIT_NAMES:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")


@dataclass(slots=True)
class Budget:
    """Cumulative byte budget shared by every read in one parsing operation.

    Expansion is charged once per produced byte, so several small gzip
    members cannot evade the limit by resetting a per-member counter. Use
    :meth:`consume` when bytes were produced by another API (for example a
    decompressor) and :func:`read_bounded` when reading from a stream.
    """

    limits: Limits = field(default_factory=Limits)
    expanded_bytes: int = 0

    @property
    def remaining(self) -> int:
        """Bytes still available before the cumulative ceiling is reached."""

        return max(0, self.limits.max_expansion_bytes - self.expanded_bytes)

    def consume(self, size: int) -> None:
        """Charge ``size`` produced bytes, failing before they are retained."""

        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise ValueError("size must be a non-negative integer")
        total = self.expanded_bytes + size
        if total > self.limits.max_expansion_bytes:
            raise LimitExceeded("expansion", total, self.limits.max_expansion_bytes)
        self.expanded_bytes = total


def _resolve(limits: Limits | None) -> Limits:
    return limits if limits is not None else Limits()


def check_depth(depth: int, limits: Limits | None = None) -> None:
    """Reject a nesting level above ``limits.max_depth``.

    Call with the zero-based depth of the container about to be entered.
    """

    if isinstance(depth, bool) or not isinstance(depth, int) or depth < 0:
        raise ValueError("depth must be a non-negative integer")
    bound = _resolve(limits).max_depth
    if depth > bound:
        raise LimitExceeded("depth", depth, bound)


def check_item(count: int, limits: Limits | None = None) -> None:
    """Reject item number ``count`` above ``limits.max_items``.

    Call before appending an item (so the first item has ``count == 1``), or
    with the declared length of an array before reserving space for it.
    """

    if isinstance(count, bool) or not isinstance(count, int) or count < 0:
        raise ValueError("count must be a non-negative integer")
    bound = _resolve(limits).max_items
    if count > bound:
        raise LimitExceeded("items", count, bound)


def _utf8_size(value: str) -> int:
    """Exact UTF-8 byte length without encoding (and copying) the string."""

    size = 0
    for character in value:
        code = ord(character)
        if code < 0x80:
            size += 1
        elif code < 0x800:
            size += 2
        elif code < 0x10000:
            size += 3
        else:
            size += 4
    return size


def check_string(value: str | bytes | bytearray | memoryview, limits: Limits | None = None) -> int:
    """Validate a string's byte size before it is decoded or copied.

    ``str`` input is measured as UTF-8 without allocating an encoded copy.
    Returns the measured byte count so callers can charge it to a budget.
    """

    if isinstance(value, str):
        size = _utf8_size(value)
    elif isinstance(value, (bytes, bytearray)):
        size = len(value)
    elif isinstance(value, memoryview):
        size = value.nbytes
    else:
        raise TypeError("value must be str or a bytes-like object")
    bound = _resolve(limits).max_string_bytes
    if size > bound:
        raise LimitExceeded("string", size, bound)
    return size


def _int_digits(value: int) -> int:
    """Decimal digit count for an int, without converting huge values to str."""

    magnitude = abs(value)
    if magnitude == 0:
        return 1
    digits = 0
    chunk = 10**18
    # Each peeled chunk contributes exactly 18 digits; the final, most
    # significant chunk is always < chunk and contributes its own length.
    # The previous implementation dropped that final length and undercounted
    # every value >= 10**18, letting huge ints bypass max_number_digits.
    while magnitude >= chunk:
        magnitude, _ = divmod(magnitude, chunk)
        digits += 18
    return digits + len(str(magnitude))


def check_number(value: int | str | bytes | bytearray, limits: Limits | None = None) -> int:
    """Validate digit count before converting a numeric token to native int.

    For ``str``/bytes-like input only ASCII decimal digits are counted; sign,
    decimal points and exponent markers are ignored. Returns the digit count.
    """

    if isinstance(value, int):
        digits = _int_digits(value)
    elif isinstance(value, (bytes, bytearray)):
        digits = sum(1 for character in value if 48 <= character <= 57)
    elif isinstance(value, str):
        digits = sum(1 for character in value if 48 <= ord(character) <= 57)
    else:
        raise TypeError("value must be an int or a numeric string")
    bound = _resolve(limits).max_number_digits
    if digits > bound:
        raise LimitExceeded("number", digits, bound)
    return digits


def read_bounded(stream: BinaryIO, budget: Budget, chunk_size: int = DEFAULT_CHUNK_BYTES) -> bytes:
    """Read from a binary stream without exceeding ``budget``'s expansion cap.

    Bytes are charged as they are produced, in bounded chunks, and the stream
    is never asked for more than the remaining allowance. When the allowance
    is exhausted the stream is probed with a single byte: an empty read ends
    normally, while any extra byte raises :class:`LimitExceeded`.
    """

    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer")
    parts: list[bytes] = []
    while True:
        allowance = budget.remaining
        if allowance == 0:
            if stream.read(1):
                raise LimitExceeded(
                    "expansion",
                    budget.expanded_bytes + 1,
                    budget.limits.max_expansion_bytes,
                )
            break
        chunk = stream.read(min(chunk_size, allowance))
        if not chunk:
            break
        budget.consume(len(chunk))
        parts.append(bytes(chunk))
    return b"".join(parts)
