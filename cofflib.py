"""Offline link selection planning for Microsoft COFF static libraries.

A Microsoft ``.lib`` is a Unix ``ar`` archive whose first members are two
"linker members" (symbol directories): the first one stores integers
big-endian, the second one little-endian.  Both describe the same
symbol-to-member relation and must agree.  An optional "longnames" member
(``//``) holds long member names referenced numerically from member headers.

This module verifies the structural integrity of archives and the agreement
of both symbol directories, then replays a deterministic, memory-bounded
version of the classic static-library link rule:

* libraries are searched in the given priority order;
* the first library whose directory declares a needed symbol wins, and within
  that library the physically earliest declaring member is chosen;
* every member is selected at most once;
* all strong external definitions of a selected member become available and
  its still-undefined external references are appended to the demand queue in
  symbol-table order;
* demands without any candidate remain unresolved and may be satisfied later
  by newly selected members.

Only AMD64 classical COFF objects are accepted.  Import objects, weak
externals, common symbols and COMDAT sections are rejected as format errors.
Symbol names are matched on their raw bytes.

The module keeps no global mutable state, so a failed call never compromises
later calls in the same process.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import struct
import sys
from array import array
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

__all__ = [
    "ArchiveFormatError",
    "ArchiveMember",
    "LinkPlan",
    "MemberSelection",
    "SymbolNeed",
    "plan_link",
    "verify_archive",
]

# ---------------------------------------------------------------------------
# Format constants
# ---------------------------------------------------------------------------

ARCHIVE_MAGIC = b"!<arch>\n"
ARCHIVE_MAGIC_SIZE = 8
AR_HEADER_SIZE = 60
AR_HEADER_END = b"`\n"

LINKER_MEMBER_NAME = b"/"
LONGNAMES_MEMBER_NAME = b"//"

_BIG = ">"
_LITTLE = "<"

# COFF
IMAGE_FILE_MACHINE_UNKNOWN = 0x0000
IMAGE_FILE_MACHINE_AMD64 = 0x8664
COFF_HEADER_SIZE = 20
COFF_SECTION_HEADER_SIZE = 40
COFF_SYMBOL_SIZE = 18
IMAGE_SCN_LNK_COMDAT = 0x00001000
IMAGE_SYM_CLASS_EXTERNAL = 2
IMAGE_SYM_CLASS_WEAK_EXTERNAL = 105

# Hash table tuning.  A load factor of 0.7 keeps linear-probe chains short
# while bounding memory at roughly 4 bytes * (count / 0.7) for the slot table.
_MAX_LOAD_FACTOR = 0.7
_EMPTY = -1

_HASH_MASK64 = (1 << 64) - 1


def _name_hash(name: bytes) -> int:
    """64-bit, process-stable hash of a raw symbol name."""
    return hash(name) & _HASH_MASK64

_READ_CHUNK = 1 << 20  # 1 MiB streaming buffer


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class ArchiveFormatError(Exception):
    """Raised when an archive or a selected COFF object is malformed.

    The error always identifies the offending library path and, when
    applicable, the member header offset and/or the absolute file offset.
    """

    def __init__(
        self,
        library: str,
        message: str,
        *,
        member_offset: Optional[int] = None,
        member_name: Optional[str] = None,
        file_offset: Optional[int] = None,
    ) -> None:
        self.library = library
        self.message = message
        self.member_offset = member_offset
        self.member_name = member_name
        self.file_offset = file_offset
        super().__init__(self._render())

    def _render(self) -> str:
        bits = [self.library, self.message]
        where = []
        if self.member_name is not None:
            where.append("member %r" % self.member_name)
        if self.member_offset is not None:
            where.append("member header offset %d" % self.member_offset)
        if self.file_offset is not None:
            where.append("file offset %d" % self.file_offset)
        if where:
            bits.append(" (" + ", ".join(where) + ")")
        return ": ".join(bits)


# ---------------------------------------------------------------------------
# Public result objects
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ArchiveMember:
    """A regular archive member, identified by library and header offset."""

    library: str
    header_offset: int
    name: str
    raw_name: bytes

    def to_dict(self) -> Dict[str, object]:
        return {
            "library": self.library,
            "header_offset": self.header_offset,
            "name": self.name,
            "raw_name": self.raw_name.decode("utf-8", "surrogateescape"),
        }


@dataclass
class SymbolNeed:
    """One occurrence of an external symbol demand."""

    symbol: bytes
    occurrence: int
    provider: Optional[ArchiveMember] = None
    conflicts: Tuple[ArchiveMember, ...] = ()

    @property
    def is_resolved(self) -> bool:
        return self.provider is not None

    def to_dict(self) -> Dict[str, object]:
        return {
            "symbol": self.symbol.decode("utf-8", "surrogateescape"),
            "occurrence": self.occurrence,
            "provider": None if self.provider is None else self.provider.to_dict(),
            "conflicts": [m.to_dict() for m in self.conflicts],
        }


@dataclass
class MemberSelection:
    """One selected object member and the symbols it contributes."""

    order: int
    member: ArchiveMember
    triggered_by: bytes
    defines: Tuple[bytes, ...]
    references: Tuple[bytes, ...]

    def to_dict(self) -> Dict[str, object]:
        return {
            "order": self.order,
            "member": self.member.to_dict(),
            "triggered_by": self.triggered_by.decode("utf-8", "surrogateescape"),
            "defines": [
                s.decode("utf-8", "surrogateescape") for s in self.defines
            ],
            "references": [
                s.decode("utf-8", "surrogateescape") for s in self.references
            ],
        }


@dataclass
class LinkPlan:
    libraries: Tuple[str, ...]
    entry_symbols: Tuple[bytes, ...]
    selections: List[MemberSelection] = field(default_factory=list)
    needs: List[SymbolNeed] = field(default_factory=list)
    unresolved: List[bytes] = field(default_factory=list)

    @property
    def selected_members(self) -> Tuple[ArchiveMember, ...]:
        return tuple(s.member for s in self.selections)

    def to_dict(self) -> Dict[str, object]:
        return {
            "libraries": list(self.libraries),
            "entry_symbols": [
                s.decode("utf-8", "surrogateescape") for s in self.entry_symbols
            ],
            "selections": [s.to_dict() for s in self.selections],
            "needs": [n.to_dict() for n in self.needs],
            "unresolved": [
                s.decode("utf-8", "surrogateescape") for s in self.unresolved
            ],
        }


# ---------------------------------------------------------------------------
# Low-level buffered reader over a file descriptor
# ---------------------------------------------------------------------------


class _StreamReader:
    """Buffered sequential reader confined to one archive member's data."""

    def __init__(self, fd: int, base: int, size: int) -> None:
        self._fd = fd
        self._base = base
        self._end = base + size
        self._pos = base
        self._buf = b""
        self._buf_pos = base

    @property
    def relative_pos(self) -> int:
        return self._pos - self._base

    def remaining(self) -> int:
        return self._end - self._pos

    def refill(self) -> int:
        """Load the next chunk, returning the number of new bytes."""
        if self._pos >= self._end:
            self._buf = b""
            return 0
        want = min(_READ_CHUNK, self._end - self._pos)
        self._buf = os.pread(self._fd, want, self._pos)
        got = len(self._buf)
        self._buf_pos = self._pos
        return got

    def consume(self, n: int) -> None:
        self._pos += n


def _read_cstring(fd: int, absolute: int, hard_end: int) -> bytes:
    """Read a NUL-terminated byte string via bounded pread calls.

    The read is bounded solely by ``hard_end`` (the member boundary); symbol
    names have no independent length cap.  Returns an empty bytes object when
    no NUL terminator exists before the boundary.
    """
    if absolute >= hard_end:
        return b""
    pieces: List[bytes] = []
    pos = absolute
    while pos < hard_end:
        want = min(1 << 16, hard_end - pos)
        chunk = os.pread(fd, want, pos)
        if not chunk:
            break
        nul = chunk.find(b"\x00")
        if nul >= 0:
            pieces.append(chunk[:nul])
            return b"".join(pieces)
        pieces.append(chunk)
        pos += len(chunk)
    return b""  # no terminator within bounds


def _read_longname(fd: int, absolute: int, hard_end: int) -> bytes:
    """Read one longnames member entry.

    Microsoft terminates entries with NUL; GNU ar uses ``/\\n`` and the final
    entry may end exactly at the member boundary.
    """
    if absolute >= hard_end:
        return b""
    remaining = hard_end - absolute
    blob = os.pread(fd, remaining, absolute)
    if len(blob) != remaining:
        return b""
    nul = blob.find(b"\x00")
    if nul >= 0:
        return blob[:nul]
    newline = blob.find(b"\n")
    if newline >= 0:
        return blob[:newline]
    return blob  # final GNU-style entry ending at the member boundary


# ---------------------------------------------------------------------------
# Archive structure
# ---------------------------------------------------------------------------


@dataclass
class _RawMember:
    header_offset: int
    data_offset: int
    size: int
    name_field: bytes
    kind: str  # "linker" | "longnames" | "regular"
    name: str = ""
    raw_name: bytes = b""
    regular_index: int = -1


def _scan_archive(fd: int, path: str, file_size: int) -> List[_RawMember]:
    if file_size < ARCHIVE_MAGIC_SIZE:
        raise ArchiveFormatError(
            path, "file too small for an archive", file_offset=0
        )
    magic = os.pread(fd, ARCHIVE_MAGIC_SIZE, 0)
    if magic != ARCHIVE_MAGIC:
        raise ArchiveFormatError(
            path,
            "bad archive magic %r (expected %r)" % (magic, ARCHIVE_MAGIC),
            file_offset=0,
        )

    members: List[_RawMember] = []
    offset = ARCHIVE_MAGIC_SIZE
    longnames_member: Optional[_RawMember] = None
    regulars_started = False

    while offset < file_size:
        header_at = offset
        if file_size - offset < AR_HEADER_SIZE:
            raise ArchiveFormatError(
                path,
                "truncated member header: need %d bytes, have %d"
                % (AR_HEADER_SIZE, file_size - offset),
                file_offset=offset,
            )
        header = os.pread(fd, AR_HEADER_SIZE, offset)
        if len(header) != AR_HEADER_SIZE:
            raise ArchiveFormatError(
                path, "truncated member header", file_offset=offset
            )
        name_field = header[0:16]
        size_field = header[48:58]
        if header[58:60] != AR_HEADER_END:
            raise ArchiveFormatError(
                path,
                "invalid member header end marker %r" % header[58:60],
                member_offset=header_at,
                file_offset=header_at + 58,
            )
        try:
            size = int(size_field.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            raise ArchiveFormatError(
                path,
                "non-numeric member size field %r" % size_field,
                member_offset=header_at,
                file_offset=header_at + 48,
            )
        if size < 0:
            raise ArchiveFormatError(
                path, "negative member size", member_offset=header_at
            )
        data_offset = header_at + AR_HEADER_SIZE
        if data_offset + size > file_size:
            raise ArchiveFormatError(
                path,
                "member content truncated: declared %d bytes, %d available"
                % (size, file_size - data_offset),
                member_offset=header_at,
                file_offset=data_offset,
            )

        raw_name = name_field.rstrip(b" ")
        nul_pos = raw_name.find(b"\x00")
        if nul_pos >= 0:
            raw_name = raw_name[:nul_pos]
        if raw_name == LINKER_MEMBER_NAME:
            if regulars_started or longnames_member is not None:
                raise ArchiveFormatError(
                    path,
                    "linker member appears after longnames/regular members",
                    member_offset=header_at,
                )
            kind = "linker"
        elif raw_name == LONGNAMES_MEMBER_NAME:
            if regulars_started:
                raise ArchiveFormatError(
                    path,
                    "longnames member appears after regular members",
                    member_offset=header_at,
                )
            if longnames_member is not None:
                raise ArchiveFormatError(
                    path,
                    "duplicate longnames member",
                    member_offset=header_at,
                )
            kind = "longnames"
        else:
            kind = "regular"
            regulars_started = True

        member = _RawMember(
            header_offset=header_at,
            data_offset=data_offset,
            size=size,
            name_field=name_field,
            kind=kind,
        )
        members.append(member)
        if kind == "longnames":
            longnames_member = member

        next_offset = data_offset + size
        if size & 1:
            if next_offset >= file_size:
                raise ArchiveFormatError(
                    path,
                    "missing archive padding byte after odd-sized member",
                    member_offset=header_at,
                    file_offset=next_offset,
                )
            pad = os.pread(fd, 1, next_offset)
            if pad != b"\n":
                raise ArchiveFormatError(
                    path,
                    "invalid archive padding byte %r" % pad,
                    member_offset=header_at,
                    file_offset=next_offset,
                )
            next_offset += 1
        offset = next_offset

    if len(members) < 2 or members[0].kind != "linker" or members[1].kind != "linker":
        raise ArchiveFormatError(
            path,
            "archive must start with two linker members, found member kinds: %s"
            % [m.kind for m in members[:2]],
            file_offset=ARCHIVE_MAGIC_SIZE,
        )

    # Resolve regular member names (and validate longname references).
    regular_index = 0
    for member in members:
        if member.kind != "regular":
            continue
        member.raw_name, member.name = _resolve_member_name(
            fd, path, member, longnames_member
        )
        member.regular_index = regular_index
        regular_index += 1

    return members


def _trim_short_name(field: bytes) -> bytes:
    """Extract the name from a 16-byte ar member name field.

    Microsoft pads with NUL, GNU/SysV with spaces and a trailing ``/``.
    """
    name = field.rstrip(b" ")
    nul = name.find(b"\x00")
    if nul >= 0:
        name = name[:nul]
    if name.endswith(b"/"):
        name = name[:-1]
    return name


def _resolve_member_name(
    fd: int,
    path: str,
    member: _RawMember,
    longnames: Optional[_RawMember],
) -> Tuple[bytes, str]:
    raw = _trim_short_name(member.name_field)
    if raw.startswith(b"/") and raw[1:2].isdigit():
        if longnames is None:
            raise ArchiveFormatError(
                path,
                "member uses longname reference but archive has no longnames "
                "member",
                member_offset=member.header_offset,
            )
        try:
            longname_offset = int(raw[1:].decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            raise ArchiveFormatError(
                path,
                "invalid longname reference %r" % raw,
                member_offset=member.header_offset,
            )
        if longname_offset < 0 or longname_offset >= longnames.size:
            raise ArchiveFormatError(
                path,
                "longname reference %d is outside the longnames member of "
                "size %d" % (longname_offset, longnames.size),
                member_offset=member.header_offset,
                file_offset=longnames.data_offset + longname_offset,
            )
        name_bytes = _read_longname(
            fd,
            longnames.data_offset + longname_offset,
            longnames.data_offset + longnames.size,
        )
        if not name_bytes:
            raise ArchiveFormatError(
                path,
                "longname reference %d is not terminated within the "
                "longnames member" % longname_offset,
                member_offset=member.header_offset,
                file_offset=longnames.data_offset + longname_offset,
            )
        if name_bytes.endswith(b"/"):
            name_bytes = name_bytes[:-1]
        if not name_bytes:
            raise ArchiveFormatError(
                path,
                "empty long name at offset %d" % longname_offset,
                member_offset=member.header_offset,
            )
    else:
        name_bytes = raw
        if not name_bytes:
            raise ArchiveFormatError(
                path,
                "empty member name",
                member_offset=member.header_offset,
            )
    readable = name_bytes.decode("utf-8", "replace")
    return name_bytes, readable


# ---------------------------------------------------------------------------
# Linker member parsing and dual-directory index
# ---------------------------------------------------------------------------


def _hash_capacity(count: int) -> int:
    cap = 256
    needed = int(math.ceil(count / _MAX_LOAD_FACTOR))
    while cap < needed:
        cap <<= 1
    return cap


class _LibraryIndex:
    """Compact, memory-bounded view of one parsed archive."""

    def __init__(self, path: str, fd: int, members: List[_RawMember]) -> None:
        self.path = path
        self.fd = fd
        self.members = members
        self.regulars = [m for m in members if m.kind == "regular"]
        self._header_to_regular = {
            m.header_offset: m.regular_index for m in self.regulars
        }

        linker1, linker2 = members[0], members[1]

        # First linker member: build the persistent compact index.
        (
            count,
            member_header_offsets,
            name_offsets,
            hashes,
            slots,
            head,
            nxt,
        ) = self._build_primary_index(linker1)
        self.symbol_count = count
        self._member_offsets = member_header_offsets
        self._name_offsets = name_offsets
        self._hashes = hashes
        self._slots = slots
        self._mask = len(slots) - 1
        self._head = head
        self._nxt = nxt
        self._linker1 = linker1

        # Second linker member: streamed and compared for full agreement.
        self._verify_secondary_index(linker2, count)

    # -- primary -----------------------------------------------------------

    def _build_primary_index(
        self, linker: _RawMember
    ) -> Tuple[
        int, array, array, array, array, array, array
    ]:
        count, offsets = self._read_linker_header(linker, _BIG)
        capacity = _hash_capacity(count)
        slots = array("i", [_EMPTY]) * capacity
        hashes = array("Q", [0]) * count
        name_offsets = array("I", [0]) * count
        head = array("i", [_EMPTY]) * len(self.regulars)
        nxt = array("i", [_EMPTY]) * count

        reader = _StreamReader(self.fd, linker.data_offset, linker.size)
        # Skip count and offsets already consumed.
        reader.consume(4 + 4 * count)
        mask = capacity - 1

        for entry_index in range(count):
            name_start = reader.relative_pos
            name = self._read_linker_name(reader, linker, name_start)
            if not name:
                raise ArchiveFormatError(
                    self.path,
                    "linker member symbol %d has an empty name" % entry_index,
                    member_offset=linker.header_offset,
                    file_offset=linker.data_offset + name_start,
                )
            header_offset = offsets[entry_index]
            regular_index = self._header_to_regular.get(header_offset)
            if regular_index is None:
                raise ArchiveFormatError(
                    self.path,
                    "linker member symbol %r points at offset %d which is not "
                    "a regular member" % (name, header_offset),
                    member_offset=linker.header_offset,
                    file_offset=linker.data_offset + 4 + 4 * entry_index,
                )
            name_hash = _name_hash(name)
            hashes[entry_index] = name_hash
            name_offsets[entry_index] = name_start
            nxt[entry_index] = head[regular_index]
            head[regular_index] = entry_index

            slot = name_hash & mask
            while slots[slot] != _EMPTY:
                slot = (slot + 1) & mask
            slots[slot] = entry_index

        if reader.remaining() != 0:
            raise ArchiveFormatError(
                self.path,
                "linker member has %d trailing bytes after %d symbol names"
                % (reader.remaining(), count),
                member_offset=linker.header_offset,
                file_offset=reader._pos,
            )
        return count, offsets, name_offsets, hashes, slots, head, nxt

    def _read_linker_header(
        self, linker: _RawMember, endian: str
    ) -> Tuple[int, array]:
        if linker.size < 4:
            raise ArchiveFormatError(
                self.path,
                "linker member too small for a symbol count",
                member_offset=linker.header_offset,
                file_offset=linker.data_offset,
            )
        count_bytes = os.pread(self.fd, 4, linker.data_offset)
        if len(count_bytes) != 4:
            raise ArchiveFormatError(
                self.path,
                "truncated linker member symbol count",
                member_offset=linker.header_offset,
                file_offset=linker.data_offset,
            )
        count = struct.unpack(endian + "I", count_bytes)[0]
        offsets_block_size = 4 * count
        # Guard against absurd counts before multiplying.  An empty member
        # leaves linker.size - 4 negative, which still correctly rejects any
        # nonzero count; zero counts require exactly a 4-byte member.
        if offsets_block_size > max(0, linker.size - 4):
            raise ArchiveFormatError(
                self.path,
                "linker member declares %d symbols but only holds %d bytes"
                % (count, linker.size),
                member_offset=linker.header_offset,
                file_offset=linker.data_offset,
            )
        raw = os.pread(
            self.fd, offsets_block_size, linker.data_offset + 4
        )
        if len(raw) != offsets_block_size:
            raise ArchiveFormatError(
                self.path,
                "truncated linker member offset table",
                member_offset=linker.header_offset,
                file_offset=linker.data_offset + 4,
            )
        offsets = array("I")
        offsets.frombytes(raw)
        if sys.byteorder != ("big" if endian == _BIG else "little"):
            offsets.byteswap()
        for i, header_offset in enumerate(offsets):
            if header_offset == 0 or header_offset not in self._header_to_regular:
                raise ArchiveFormatError(
                    self.path,
                    "linker member offset %d (symbol index %d) does not point "
                    "at a regular member header" % (header_offset, i),
                    member_offset=linker.header_offset,
                    file_offset=linker.data_offset + 4 + 4 * i,
                )
        return count, offsets

    def _read_linker_name(
        self,
        reader: _StreamReader,
        linker: _RawMember,
        name_start: int,
    ) -> bytes:
        # Stream through the buffered chunks until the NUL terminator.
        pieces: List[bytes] = []
        while True:
            local = reader._pos - reader._buf_pos
            if local >= len(reader._buf):
                if reader.refill() == 0:
                    raise ArchiveFormatError(
                        self.path,
                        "unterminated symbol name starting at offset %d; "
                        "linker member truncated" % name_start,
                        member_offset=linker.header_offset,
                        file_offset=linker.data_offset + name_start,
                    )
                local = 0
            buf = reader._buf
            nul = buf.find(b"\x00", local)
            if nul >= 0:
                pieces.append(bytes(buf[local:nul]))
                reader.consume(nul - local + 1)
                return b"".join(pieces)
            pieces.append(bytes(buf[local:]))
            reader.consume(len(buf) - local)

    # -- secondary verification --------------------------------------------

    def _verify_secondary_index(
        self, linker2: _RawMember, primary_count: int
    ) -> None:
        count2, offsets2 = self._read_linker_header(linker2, _LITTLE)
        if count2 != primary_count:
            raise ArchiveFormatError(
                self.path,
                "linker member symbol count mismatch: %d vs %d"
                % (primary_count, count2),
                member_offset=linker2.header_offset,
                file_offset=linker2.data_offset,
            )
        matched = bytearray(count2)
        reader = _StreamReader(self.fd, linker2.data_offset, linker2.size)
        reader.consume(4 + 4 * count2)
        for entry_index in range(count2):
            name_start = reader.relative_pos
            name = self._read_linker_name(reader, linker2, name_start)
            if not name:
                raise ArchiveFormatError(
                    self.path,
                    "second linker member symbol %d has an empty name"
                    % entry_index,
                    member_offset=linker2.header_offset,
                    file_offset=linker2.data_offset + name_start,
                )
            self._match_secondary_entry(
                name, offsets2[entry_index], matched, linker2, entry_index
            )
        if reader.remaining() != 0:
            raise ArchiveFormatError(
                self.path,
                "second linker member has %d trailing bytes after %d symbol "
                "names" % (reader.remaining(), count2),
                member_offset=linker2.header_offset,
                file_offset=reader._pos,
            )
        unmatched = matched.find(0)
        if unmatched >= 0:
            raise ArchiveFormatError(
                self.path,
                "linker member directories disagree: primary symbol index %d "
                "has no matching secondary entry" % unmatched,
                member_offset=linker2.header_offset,
            )

    def _match_secondary_entry(
        self,
        name: bytes,
        header_offset: int,
        matched: bytearray,
        linker2: _RawMember,
        entry_index: int,
    ) -> None:
        name_hash = _name_hash(name)
        slot = name_hash & self._mask
        while True:
            primary = self._slots[slot]
            if primary == _EMPTY:
                raise ArchiveFormatError(
                    self.path,
                    "linker member directories disagree: secondary symbol %r "
                    "is absent from the first linker member" % name,
                    member_offset=linker2.header_offset,
                    file_offset=linker2.data_offset,
                )
            if (
                not matched[primary]
                and self._hashes[primary] == name_hash
                and self._member_offsets[primary] == header_offset
                and self._primary_name(primary) == name
            ):
                matched[primary] = 1
                return
            slot = (slot + 1) & self._mask

    def _primary_name(self, entry_index: int) -> bytes:
        linker = self._linker1
        absolute = linker.data_offset + self._name_offsets[entry_index]
        return _read_cstring(
            self.fd, absolute, linker.data_offset + linker.size
        )

    # -- queries used by the planner ---------------------------------------

    def lookup_regular_indexes(self, symbol: bytes) -> List[int]:
        """Return physical-order regular member indexes declaring symbol."""
        name_hash = _name_hash(symbol)
        slot = name_hash & self._mask
        found: List[int] = []
        seen = set()
        while True:
            entry_index = self._slots[slot]
            if entry_index == _EMPTY:
                break
            if self._hashes[entry_index] == name_hash:
                candidate = self._primary_name(entry_index)
                if candidate == symbol:
                    header_offset = self._member_offsets[entry_index]
                    regular_index = self._header_to_regular[header_offset]
                    if regular_index not in seen:
                        seen.add(regular_index)
                        found.append(regular_index)
            slot = (slot + 1) & self._mask
        found.sort()
        return found

    def declared_symbols(self, regular_index: int) -> List[bytes]:
        names: List[bytes] = []
        entry_index = self._head[regular_index]
        while entry_index != _EMPTY:
            names.append(self._primary_name(entry_index))
            entry_index = self._nxt[entry_index]
        return names

    def member_object(self, regular_index: int) -> _RawMember:
        return self.regulars[regular_index]


# ---------------------------------------------------------------------------
# COFF object parsing (selected members only)
# ---------------------------------------------------------------------------


@dataclass
class _ObjectSymbols:
    defines: List[bytes]
    references: List[bytes]


def _parse_coff_object(
    fd: int, path: str, member: _RawMember
) -> _ObjectSymbols:
    data = os.pread(fd, member.size, member.data_offset)
    if len(data) != member.size:
        raise ArchiveFormatError(
            path,
            "truncated object member content",
            member_offset=member.header_offset,
            file_offset=member.data_offset,
        )
    if member.size < COFF_HEADER_SIZE:
        raise ArchiveFormatError(
            path,
            "object member smaller than the COFF header",
            member_offset=member.header_offset,
            file_offset=member.data_offset,
        )
    machine, n_sections, _ts, symtab, _nsyms_raw, opt_size, _chars = (
        struct.unpack_from("<HHIIIHH", data, 0)
    )
    n_symbols = _nsyms_raw
    if machine == IMAGE_FILE_MACHINE_UNKNOWN:
        # A zero machine type identifies an import object (or a non-object
        # payload), which is explicitly outside the supported object model.
        raise ArchiveFormatError(
            path,
            "member has machine type IMAGE_FILE_MACHINE_UNKNOWN (0x0000); "
            "import objects are not accepted, only AMD64 classical COFF "
            "objects",
            member_offset=member.header_offset,
            file_offset=member.data_offset,
        )
    if machine != IMAGE_FILE_MACHINE_AMD64:
        raise ArchiveFormatError(
            path,
            "unsupported machine 0x%04x: only AMD64 (0x%04x) classical COFF "
            "objects are accepted" % (machine, IMAGE_FILE_MACHINE_AMD64),
            member_offset=member.header_offset,
            file_offset=member.data_offset,
        )
    if opt_size != 0:
        raise ArchiveFormatError(
            path,
            "object member carries an optional header, which is not valid "
            "for a classical COFF object",
            member_offset=member.header_offset,
            file_offset=member.data_offset + 16,
        )

    section_table = COFF_HEADER_SIZE
    section_end = section_table + COFF_SECTION_HEADER_SIZE * n_sections
    if section_end > member.size:
        raise ArchiveFormatError(
            path,
            "section table is truncated: %d sections need %d bytes, member "
            "has %d" % (n_sections, section_end, member.size),
            member_offset=member.header_offset,
            file_offset=member.data_offset + section_table,
        )
    comdat_sections = set()
    for i in range(n_sections):
        characteristics = struct.unpack_from(
            "<I", data, section_table + i * COFF_SECTION_HEADER_SIZE + 36
        )[0]
        if characteristics & IMAGE_SCN_LNK_COMDAT:
            comdat_sections.add(i + 1)

    symbol_end = symtab + COFF_SYMBOL_SIZE * n_symbols
    if symtab < section_end or symbol_end > member.size:
        raise ArchiveFormatError(
            path,
            "symbol table is truncated or overlaps the section table: "
            "offset=%d count=%d member_size=%d"
            % (symtab, n_symbols, member.size),
            member_offset=member.header_offset,
            file_offset=member.data_offset + symtab,
        )

    # String table immediately follows the symbol table.
    string_table_present = symbol_end + 4 <= member.size
    if string_table_present:
        string_table_size = struct.unpack_from("<I", data, symbol_end)[0]
        if string_table_size < 4:
            raise ArchiveFormatError(
                path,
                "string table size field %d is smaller than 4"
                % string_table_size,
                member_offset=member.header_offset,
                file_offset=member.data_offset + symbol_end,
            )
        if symbol_end + string_table_size > member.size:
            raise ArchiveFormatError(
                path,
                "string table truncated: needs %d bytes from offset %d, "
                "member has %d"
                % (string_table_size, symbol_end, member.size),
                member_offset=member.header_offset,
                file_offset=member.data_offset + symbol_end,
            )
    else:
        if symbol_end != member.size:
            raise ArchiveFormatError(
                path,
                "string table truncated: less than 4 bytes follow the "
                "symbol table",
                member_offset=member.header_offset,
                file_offset=member.data_offset + symbol_end,
            )
        string_table_size = 4

    def symbol_name(record_offset: int) -> bytes:
        first = data[record_offset : record_offset + 4]
        if first != b"\x00\x00\x00\x00":
            short = data[record_offset : record_offset + 8]
            nul = short.find(b"\x00")
            return short if nul < 0 else short[:nul]
        long_offset = struct.unpack_from(
            "<I", data, record_offset + 4
        )[0]
        if long_offset < 4 or long_offset >= string_table_size:
            raise ArchiveFormatError(
                path,
                "long symbol name offset %d is outside the string table of "
                "size %d" % (long_offset, string_table_size),
                member_offset=member.header_offset,
                file_offset=member.data_offset + symbol_end + long_offset,
            )
        start = symbol_end + long_offset
        end = data.find(b"\x00", start, symbol_end + string_table_size)
        if end < 0:
            raise ArchiveFormatError(
                path,
                "long symbol name at string table offset %d is not "
                "NUL-terminated" % long_offset,
                member_offset=member.header_offset,
                file_offset=member.data_offset + start,
            )
        return data[start:end]

    defines: List[bytes] = []
    references: List[bytes] = []
    index = 0
    while index < n_symbols:
        record_offset = symtab + index * COFF_SYMBOL_SIZE
        if record_offset + COFF_SYMBOL_SIZE > symbol_end:
            raise ArchiveFormatError(
                path,
                "symbol record %d is truncated" % index,
                member_offset=member.header_offset,
                file_offset=member.data_offset + record_offset,
            )
        section_number = struct.unpack_from(
            "<h", data, record_offset + 12
        )[0]
        storage_class = data[record_offset + 16]
        aux_count = data[record_offset + 17]
        if index + aux_count >= n_symbols:
            raise ArchiveFormatError(
                path,
                "symbol %d declares %d auxiliary records but only %d records "
                "remain" % (index, aux_count, n_symbols - index - 1),
                member_offset=member.header_offset,
                file_offset=member.data_offset + record_offset + 17,
            )
        if storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL:
            raise ArchiveFormatError(
                path,
                "weak external symbols are not supported",
                member_offset=member.header_offset,
                file_offset=member.data_offset + record_offset,
            )
        if storage_class == IMAGE_SYM_CLASS_EXTERNAL:
            name = symbol_name(record_offset)
            if not name:
                raise ArchiveFormatError(
                    path,
                    "external symbol %d has an empty name" % index,
                    member_offset=member.header_offset,
                    file_offset=member.data_offset + record_offset,
                )
            if section_number > 0:
                if section_number in comdat_sections:
                    raise ArchiveFormatError(
                        path,
                        "COMDAT sections are not supported (symbol %r is "
                        "defined in COMDAT section %d)"
                        % (name, section_number),
                        member_offset=member.header_offset,
                        file_offset=member.data_offset + record_offset,
                    )
                if section_number > n_sections:
                    raise ArchiveFormatError(
                        path,
                        "symbol %r references section number %d but the "
                        "object only has %d sections"
                        % (name, section_number, n_sections),
                        member_offset=member.header_offset,
                        file_offset=member.data_offset + record_offset + 12,
                    )
                defines.append(name)
            elif section_number == 0:
                value = struct.unpack_from(
                    "<I", data, record_offset + 8
                )[0]
                if value != 0:
                    raise ArchiveFormatError(
                        path,
                        "common symbols (undefined external %r with nonzero "
                        "value) are not supported" % name,
                        member_offset=member.header_offset,
                        file_offset=member.data_offset + record_offset + 8,
                    )
                references.append(name)
            else:
                # Negative section numbers are special (IMAGE_SYM_DEBUG=-2,
                # IMAGE_SYM_ABSOLUTE=-1); an external there cannot be a
                # normal strong definition and is outside the supported
                # classical object model.
                raise ArchiveFormatError(
                    path,
                    "external symbol %r uses special section number %d, "
                    "which is not supported in a classical COFF object"
                    % (name, section_number),
                    member_offset=member.header_offset,
                    file_offset=member.data_offset + record_offset + 12,
                )
        index += 1 + aux_count

    return _ObjectSymbols(defines=defines, references=references)


# ---------------------------------------------------------------------------
# Planning
# ---------------------------------------------------------------------------


def _as_bytes(symbol: object) -> bytes:
    if isinstance(symbol, bytes):
        return symbol
    if isinstance(symbol, str):
        return symbol.encode("utf-8")
    raise TypeError("symbol names must be bytes or str, got %r" % type(symbol))


@dataclass
class _QueuedNeed:
    symbol: bytes
    occurrence: int


def _member_view(path: str, raw: _RawMember) -> ArchiveMember:
    return ArchiveMember(
        library=path,
        header_offset=raw.header_offset,
        name=raw.name,
        raw_name=raw.raw_name,
    )


def plan_link(
    lib_paths: Sequence[str],
    entry_symbols: Sequence[object],
) -> LinkPlan:
    """Build an offline link selection plan.

    :param lib_paths: ``.lib`` paths ordered by search priority.
    :param entry_symbols: external entry symbol names in demand order;
        ``bytes`` are matched raw, ``str`` are encoded as UTF-8.
    :raises ArchiveFormatError: if any archive structure, either symbol
        directory or a selected object violates the supported format.
    """
    if not lib_paths:
        raise ValueError("at least one library path is required")
    entry_bytes = tuple(_as_bytes(s) for s in entry_symbols)

    indexes: List[_LibraryIndex] = []
    try:
        for path in lib_paths:
            fd = os.open(path, os.O_RDONLY)
            try:
                file_size = os.fstat(fd).st_size
                members = _scan_archive(fd, path, file_size)
                indexes.append(_LibraryIndex(path, fd, members))
            except BaseException:
                os.close(fd)
                raise

        # First selected definer per symbol, and every selected definer.
        defined: Dict[bytes, ArchiveMember] = {}
        all_definers: Dict[bytes, List[ArchiveMember]] = {}
        selected: set = set()

        # Demands that currently have no selectable candidate.  They are
        # retried (in FIFO order) after every new selection, because a later
        # member may introduce the missing definition.
        waiting: deque = deque()
        made_progress = True

        queue: deque = deque(
            _QueuedNeed(sym, i) for i, sym in enumerate(entry_bytes)
        )
        total_occurrences = len(entry_bytes)
        queued_order: List[_QueuedNeed] = list(queue)
        selections: List[MemberSelection] = []

        def _park(need: "_QueuedNeed") -> None:
            """Move an unfulfillable need to the waiting queue."""
            waiting.append(need)

        while queue or (waiting and made_progress):
            if not queue:
                # Re-try the whole waiting set after a productive round.
                queue, waiting = waiting, deque()
                made_progress = False
            need = queue.popleft()
            symbol = need.symbol
            if symbol in defined:
                continue

            chosen_library: Optional[_LibraryIndex] = None
            chosen_raw: Optional[_RawMember] = None
            for library in indexes:
                regular_indexes = library.lookup_regular_indexes(symbol)
                for regular_index in regular_indexes:
                    candidate = library.member_object(regular_index)
                    if (
                        library.path,
                        candidate.header_offset,
                    ) not in selected:
                        chosen_library = library
                        chosen_raw = candidate
                        break
                if chosen_raw is not None:
                    break
            if chosen_raw is None:
                # No selectable member for now; later selections may define
                # the symbol (or an already-selected member was the only
                # candidate, in which case it stays unresolved).
                _park(need)
                continue

            identity = (chosen_library.path, chosen_raw.header_offset)
            selected.add(identity)
            made_progress = True

            try:
                objects = _parse_coff_object(
                    chosen_library.fd, chosen_library.path, chosen_raw
                )
            except ArchiveFormatError as exc:
                # Re-raise with the readable member name attached so the
                # rendered message carries the full context.
                raise ArchiveFormatError(
                    chosen_library.path,
                    exc.message,
                    member_offset=exc.member_offset,
                    member_name=chosen_raw.name,
                    file_offset=exc.file_offset,
                ) from exc

            # The object's strong definitions must match both directories
            # (the two directories were proven equal at load time).  A symbol
            # may be listed more than once for the same member, so the
            # comparison uses set semantics.
            declared = set(
                chosen_library.declared_symbols(chosen_raw.regular_index)
            )
            object_defines = set(objects.defines)
            if declared != object_defines:
                raise ArchiveFormatError(
                    chosen_library.path,
                    "object member %r definitions disagree with the linker "
                    "member declarations: directory=%r object=%r"
                    % (
                        chosen_raw.name,
                        sorted(declared),
                        sorted(object_defines),
                    ),
                    member_offset=chosen_raw.header_offset,
                )

            member_view = _member_view(chosen_library.path, chosen_raw)
            selection = MemberSelection(
                order=len(selections),
                member=member_view,
                triggered_by=symbol,
                defines=tuple(objects.defines),
                references=tuple(objects.references),
            )
            selections.append(selection)

            for defined_symbol in objects.defines:
                if defined_symbol not in defined:
                    defined[defined_symbol] = member_view
                    all_definers[defined_symbol] = [member_view]
                else:
                    if member_view not in all_definers[defined_symbol]:
                        all_definers[defined_symbol].append(member_view)

            # Append still-undefined references in symbol-table order.
            for reference in objects.references:
                if reference not in defined:
                    queued = _QueuedNeed(reference, total_occurrences)
                    total_occurrences += 1
                    queue.append(queued)
                    queued_order.append(queued)

        # Resolve the full need history, recording conflicts on each need.
        needs_report: List[SymbolNeed] = []
        unresolved: List[bytes] = []
        seen_unresolved = set()
        for queued in queued_order:
            provider = defined.get(queued.symbol)
            definers = all_definers.get(queued.symbol, ())
            conflicts = tuple(m for m in definers[1:]) if len(definers) > 1 else ()
            needs_report.append(
                SymbolNeed(
                    symbol=queued.symbol,
                    occurrence=queued.occurrence,
                    provider=provider,
                    conflicts=conflicts,
                )
            )
            if provider is None and queued.symbol not in seen_unresolved:
                seen_unresolved.add(queued.symbol)
                unresolved.append(queued.symbol)

        return LinkPlan(
            libraries=tuple(lib_paths),
            entry_symbols=entry_bytes,
            selections=selections,
            needs=needs_report,
            unresolved=unresolved,
        )
    finally:
        for library in indexes:
            os.close(library.fd)


def verify_archive(path: str) -> Dict[str, object]:
    """Validate one archive and both linker members without planning.

    :returns: a small summary dictionary.
    """
    fd = os.open(path, os.O_RDONLY)
    try:
        file_size = os.fstat(fd).st_size
        members = _scan_archive(fd, path, file_size)
        index = _LibraryIndex(path, fd, members)
        return {
            "library": path,
            "file_size": file_size,
            "regular_members": len(index.regulars),
            "symbol_relations": index.symbol_count,
            "members": [
                {
                    "header_offset": m.header_offset,
                    "name": m.name,
                    "size": m.size,
                }
                for m in index.regulars
            ],
        }
    finally:
        os.close(fd)


# ---------------------------------------------------------------------------
# Minimal CLI
# ---------------------------------------------------------------------------


def _main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Microsoft COFF static library verifier and link "
        "selection planner"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    verify_parser = sub.add_parser("verify", help="verify archive directories")
    verify_parser.add_argument("libraries", nargs="+")

    plan_parser = sub.add_parser("plan", help="emit a link selection plan")
    plan_parser.add_argument(
        "libraries", nargs="+", help="libraries in search priority order"
    )
    plan_parser.add_argument(
        "--symbol",
        action="append",
        default=[],
        help="entry symbol (repeatable, order preserved)",
    )

    args = parser.parse_args(argv)
    try:
        if args.command == "verify":
            result = [verify_archive(path) for path in args.libraries]
        else:
            result = plan_link(args.libraries, args.symbol).to_dict()
    except ArchiveFormatError as exc:
        print("error: %s" % exc, file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
