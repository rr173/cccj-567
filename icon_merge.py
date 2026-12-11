"""Icon resource merging for Windows x86 PE32 resource DLLs.

This module combines selected ``RT_GROUP_ICON`` resources (and every
``RT_ICON`` image they reference) from one or more source resource DLLs into a
single, standalone PE32 resource DLL.  The output contains only the selected
groups and the images they need; identical image bytes are shared between
groups so the result stays small enough for tight installation-media budgets.

The public entry point is :func:`merge_icon_groups`.  A selection is a
:class:`IconGroupSelection` (or a plain ``dict`` / 4-tuple) carrying:

* ``source``          -- path of the source DLL,
* ``source_group_id`` -- numeric source ``RT_GROUP_ICON`` id,
* ``language``        -- Windows language id (LCID) of the exact group,
* ``target_group_id`` -- numeric ``RT_GROUP_ICON`` id in the output.

Example
-------
>>> from icon_merge import IconGroupSelection, merge_icon_groups
>>> selections = [
...     IconGroupSelection("a.dll", 7, 0x0409, 100),
...     IconGroupSelection("b.dll", 3, 0x0409, 101),
... ]
>>> result = merge_icon_groups("merged_icons.dll", selections)
>>> print(result.file_size)

Failures raise :class:`IconMergeError` whose ``code`` attribute is a stable,
machine-readable reason (see :class:`IconMergeErrorCode`) and whose context
attributes locate the source file, selection index, group, language and icon.
A failed merge never creates or modifies the target file: the output is built
in memory and published atomically with ``os.replace``.

The implementation is self-contained (Python standard library only) and
follows the resource-directory conventions used by ``pefile`` and by the
resource-only DLL fixtures in this repository: directory-entry offsets are
relative to the resource root, while ``IMAGE_RESOURCE_DATA_ENTRY.OffsetToData``
is an absolute RVA.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import struct
import sys
import tempfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple, Union

__all__ = [
    "MAX_SELECTIONS",
    "RT_ICON",
    "RT_GROUP_ICON",
    "IconMergeErrorCode",
    "IconMergeError",
    "IconGroupSelection",
    "IconSelection",
    "IconGroupOption",
    "IconGroupRequest",
    "IconMergeException",
    "IconMergeResult",
    "GroupOutputInfo",
    "IconImage",
    "IconGroupInfo",
    "IconMerger",
    "merge_icon_groups",
    "merge_icon_resources",
    "combine_icon_groups",
    "merge_icons",
    "merge_icon_group",
    "build_icon_dll",
    "merge",
    "combine",
    "read_icon_group",
    "run_cli",
]

MAX_SELECTIONS = 32

RT_ICON = 3
RT_GROUP_ICON = 14

DIR_ENTRY_HIGH_BIT = 0x80000000
RES_TYPE_NAME_LIMIT = 0xFFFF

# PE layout constants used when assembling the output DLL.
OUT_IMAGE_BASE = 0x10000000
OUT_SECTION_ALIGN = 0x1000
OUT_FILE_ALIGN = 0x200
OUT_HEADERS_SIZE = 0x200
OUT_E_LFANEW = 0x80
OUT_RSRC_RVA = 0x1000
OUT_RSRC_RAW = 0x200
OUT_OPT_HEADER_SIZE = 0xE0


class IconMergeErrorCode(str, Enum):
    """Stable reason codes for :class:`IconMergeError`."""

    BAD_PE_MAGIC = "bad_pe_magic"
    SOURCE_UNREADABLE = "source_unreadable"
    BAD_PE_HEADER = "bad_pe_header"
    UNSUPPORTED_PE_KIND = "unsupported_pe_kind"
    RESOURCE_DIRECTORY_TRUNCATED = "resource_directory_truncated"
    GROUP_NOT_FOUND = "group_not_found"
    GROUP_TABLE_TRUNCATED = "group_table_truncated"
    ICON_NOT_FOUND = "icon_not_found"
    ICON_DATA_OUT_OF_RANGE = "icon_data_out_of_range"
    DIB_TRUNCATED = "dib_truncated"
    DIB_INVALID = "dib_invalid"
    GROUP_LENGTH_MISMATCH = "group_length_mismatch"
    DUPLICATE_TARGET = "duplicate_target"
    TOO_MANY_SELECTIONS = "too_many_selections"
    INVALID_SELECTION = "invalid_selection"
    INVALID_TARGET = "invalid_target"
    OUTPUT_WRITE_FAILED = "output_write_failed"
    OUTPUT_VERIFY_FAILED = "output_verify_failed"


# Backwards/forgiving aliases for callers that prefer plain string constants.
ERR_BAD_PE_MAGIC = IconMergeErrorCode.BAD_PE_MAGIC.value
ERR_SOURCE_UNREADABLE = IconMergeErrorCode.SOURCE_UNREADABLE.value
ERR_BAD_PE_HEADER = IconMergeErrorCode.BAD_PE_HEADER.value
ERR_UNSUPPORTED_PE_KIND = IconMergeErrorCode.UNSUPPORTED_PE_KIND.value
ERR_RD_TRUNCATED = IconMergeErrorCode.RESOURCE_DIRECTORY_TRUNCATED.value
ERR_GROUP_NOT_FOUND = IconMergeErrorCode.GROUP_NOT_FOUND.value
ERR_GROUP_TABLE_TRUNCATED = IconMergeErrorCode.GROUP_TABLE_TRUNCATED.value
ERR_ICON_NOT_FOUND = IconMergeErrorCode.ICON_NOT_FOUND.value
ERR_ICON_OUT_OF_RANGE = IconMergeErrorCode.ICON_DATA_OUT_OF_RANGE.value
ERR_DIB_TRUNCATED = IconMergeErrorCode.DIB_TRUNCATED.value
ERR_DIB_INVALID = IconMergeErrorCode.DIB_INVALID.value
ERR_LENGTH_MISMATCH = IconMergeErrorCode.GROUP_LENGTH_MISMATCH.value
ERR_DUPLICATE_TARGET = IconMergeErrorCode.DUPLICATE_TARGET.value
ERR_TOO_MANY = IconMergeErrorCode.TOO_MANY_SELECTIONS.value
ERR_INVALID_SELECTION = IconMergeErrorCode.INVALID_SELECTION.value
ERR_INVALID_TARGET = IconMergeErrorCode.INVALID_TARGET.value
ERR_OUTPUT_WRITE = IconMergeErrorCode.OUTPUT_WRITE_FAILED.value
ERR_OUTPUT_VERIFY = IconMergeErrorCode.OUTPUT_VERIFY_FAILED.value


class IconMergeError(Exception):
    """Any failure while validating sources or publishing the merged DLL.

    ``code`` is one of :class:`IconMergeErrorCode` values (as a plain string
    when the enum is compared with ``==``).  The context attributes are all
    optional and describe the exact selection / resource coordinate where the
    failure was detected.
    """

    def __init__(
        self,
        code: Union[str, IconMergeErrorCode],
        message: Optional[str] = None,
        *,
        source_path: Optional[Union[str, os.PathLike]] = None,
        selection_index: Optional[int] = None,
        source_group_id: Optional[int] = None,
        language: Optional[int] = None,
        icon_id: Optional[int] = None,
        location: Optional[str] = None,
        extra: Optional[Mapping[str, Any]] = None,
    ) -> None:
        self.code = code.value if isinstance(code, IconMergeErrorCode) else str(code)
        self.reason = self.code
        self.source_path = str(source_path) if source_path is not None else None
        self.selection_index = selection_index
        self.source_group_id = source_group_id
        self.language = language
        self.icon_id = icon_id
        self.location = location
        self.extra: Dict[str, Any] = dict(extra or {})

        if message is None:
            message = self.code
        self.message = message
        super().__init__(self._format_message())

    def _context_prefix(self) -> str:
        parts: List[str] = []
        if self.selection_index is not None:
            parts.append(f"selection #{self.selection_index}")
        if self.source_path is not None:
            parts.append(f"source={self.source_path}")
        if self.source_group_id is not None:
            parts.append(f"source_group_id={self.source_group_id}")
        if self.language is not None:
            parts.append(f"language=0x{self.language:04X}({self.language})")
        if self.icon_id is not None:
            parts.append(f"icon_id={self.icon_id}")
        if self.location:
            parts.append(f"location={self.location}")
        return " ".join(parts)

    def _format_message(self) -> str:
        prefix = self._context_prefix()
        if prefix:
            return f"[icon-merge:{self.code}] {self.message} ({prefix})"
        return f"[icon-merge:{self.code}] {self.message}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "message": self.message,
            "source_path": self.source_path,
            "selection_index": self.selection_index,
            "source_group_id": self.source_group_id,
            "language": self.language,
            "icon_id": self.icon_id,
            "location": self.location,
            "extra": self.extra,
        }


# ---------------------------------------------------------------------------
# Selection model
# ---------------------------------------------------------------------------


_SOURCE_KEYS = ("source", "source_path", "source_dll", "dll", "path", "src")
_GROUP_KEYS = (
    "source_group_id", "group_id", "src_group_id", "source_group", "group", "src_group",
)
_LANG_KEYS = ("language", "language_id", "lang", "lcid", "language_code", "locale")
_TARGET_KEYS = (
    "target_group_id", "target_id", "target_group", "dst_group_id", "dst_group", "target",
)


def _as_resource_id(value: Any, field_name: str, *, selection_index: Optional[int] = None) -> int:
    """Coerce a numeric resource id / LCID to a 0..0xFFFF integer."""
    if isinstance(value, bool):
        raise IconMergeError(
            ERR_INVALID_SELECTION,
            f"{field_name} must be an integer resource number, got bool {value!r}",
            selection_index=selection_index,
        )
    if isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.strip().lstrip("+").isdigit():
        number = int(value.strip())
    else:
        raise IconMergeError(
            ERR_INVALID_SELECTION,
            f"{field_name} must be a numeric resource id, got {value!r}",
            selection_index=selection_index,
        )
    if not 0 <= number <= 0xFFFF:
        raise IconMergeError(
            ERR_INVALID_SELECTION,
            f"{field_name}={number} is outside the 16-bit resource-id range 0..65535",
            selection_index=selection_index,
        )
    return number


@dataclass(frozen=True)
class IconGroupSelection:
    """One icon-group delivery request.

    Attributes:
        source: path to the source x86 PE32 resource DLL.
        source_group_id: numeric id of the source ``RT_GROUP_ICON``.
        language: Windows language id (LCID) of the exact source group and
            of every ``RT_ICON`` it references.
        target_group_id: numeric ``RT_GROUP_ICON`` id to use in the output.
    """

    source: Union[str, os.PathLike]
    source_group_id: int
    language: int
    target_group_id: int

    def __post_init__(self) -> None:
        if self.source is None or str(self.source) == "":
            raise IconMergeError(ERR_INVALID_SELECTION, "selection.source must be a non-empty path")
        # frozen dataclass: normalize validated ids through object.__setattr__.
        object.__setattr__(
            self, "source_group_id",
            _as_resource_id(self.source_group_id, "source_group_id"),
        )
        object.__setattr__(self, "language", _as_resource_id(self.language, "language"))
        object.__setattr__(
            self, "target_group_id",
            _as_resource_id(self.target_group_id, "target_group_id"),
        )

    @classmethod
    def coerce(cls, item: Any, index: Optional[int] = None) -> "IconGroupSelection":
        """Build a selection from an :class:`IconGroupSelection`, mapping, or 4-tuple."""
        if isinstance(item, IconGroupSelection):
            return item
        if isinstance(item, Mapping):
            def pick(keys: Sequence[str]) -> Any:
                for key in keys:
                    if key in item and item[key] is not None:
                        return item[key]
                return None

            source = pick(_SOURCE_KEYS)
            group_id = pick(_GROUP_KEYS)
            language = pick(_LANG_KEYS)
            target_id = pick(_TARGET_KEYS)
            missing = [
                name for name, val in (
                    ("source", source), ("source_group_id", group_id),
                    ("language", language), ("target_group_id", target_id),
                ) if val is None
            ]
            if missing:
                raise IconMergeError(
                    ERR_INVALID_SELECTION,
                    f"selection {index} is missing fields: {', '.join(missing)}",
                    selection_index=index,
                )
            return cls(source, group_id, language, target_id)  # type: ignore[arg-type]
        if isinstance(item, (tuple, list)):
            if len(item) != 4:
                raise IconMergeError(
                    ERR_INVALID_SELECTION,
                    f"selection {index} as a sequence must have exactly 4 items "
                    "(source, source_group_id, language, target_group_id), got {len(item)}",
                    selection_index=index,
                )
            source, group_id, language, target_id = item
            return cls(source, group_id, language, target_id)

        # Duck-typed selection object (any class/namedtuple-like with the
        # conventional attribute names).
        def pick_attr(keys: Sequence[str]) -> Any:
            for key in keys:
                if hasattr(item, key):
                    value = getattr(item, key)
                    if value is not None:
                        return value
            return None

        source = pick_attr(_SOURCE_KEYS)
        group_id = pick_attr(_GROUP_KEYS)
        language = pick_attr(_LANG_KEYS)
        target_id = pick_attr(_TARGET_KEYS)
        if source is not None and group_id is not None and language is not None and target_id is not None:
            return cls(source, group_id, language, target_id)

        raise IconMergeError(
            ERR_INVALID_SELECTION,
            f"selection {index} has unsupported type {type(item).__name__}: "
            "expected IconGroupSelection, mapping, a 4-tuple, or an object with "
            "source/group/language/target attributes",
            selection_index=index,
        )

    def key(self) -> Tuple[int, int]:
        """The unique output coordinate ``(target_group_id, language)``."""
        return (self.target_group_id, self.language)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source": str(self.source),
            "source_group_id": self.source_group_id,
            "language": self.language,
            "target_group_id": self.target_group_id,
        }


#: Short alias used by callers that prefer the shorter name.
IconSelection = IconGroupSelection
#: Alternative request/option naming aliases for one selection.
IconGroupOption = IconGroupSelection
IconGroupRequest = IconGroupSelection
#: Exception alias for callers that prefer the "Exception" suffix.
IconMergeException = IconMergeError


@dataclass(frozen=True)
class GroupOutputInfo:
    """Summary of one language variant written to the output DLL."""

    target_group_id: int
    language: int
    source_path: str
    source_group_id: int
    image_count: int
    output_icon_ids: Tuple[int, ...]
    image_sizes: Tuple[int, ...]


@dataclass(frozen=True)
class IconImage:
    """One parsed image of an icon group (raw ``RT_ICON`` bytes preserved)."""

    icon_id: int
    data: bytes
    width: int
    height: int
    bit_count: int
    bytes_in_res: int
    planes: int = 1


@dataclass(frozen=True)
class IconGroupInfo:
    """A source group read back independently of the merge operation."""

    source_path: str
    group_id: int
    language: int
    raw_group: bytes
    images: Tuple[IconImage, ...]


@dataclass
class IconMergeResult:
    """Result of a successful :func:`merge_icon_groups` call."""

    output_path: str
    selection_count: int
    target_group_count: int
    language_variant_count: int
    group_resource_count: int
    icon_resource_count: int
    unique_image_bytes: int
    file_size: int
    sha256: str
    groups: Tuple[GroupOutputInfo, ...] = field(default_factory=tuple)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "output_path": self.output_path,
            "selection_count": self.selection_count,
            "target_group_count": self.target_group_count,
            "language_variant_count": self.language_variant_count,
            "group_resource_count": self.group_resource_count,
            "icon_resource_count": self.icon_resource_count,
            "unique_image_bytes": self.unique_image_bytes,
            "file_size": self.file_size,
            "sha256": self.sha256,
            "groups": [
                {
                    "target_group_id": g.target_group_id,
                    "language": g.language,
                    "source_path": g.source_path,
                    "source_group_id": g.source_group_id,
                    "image_count": g.image_count,
                    "output_icon_ids": list(g.output_icon_ids),
                    "image_sizes": list(g.image_sizes),
                }
                for g in self.groups
            ],
        }


def _u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


# ---------------------------------------------------------------------------
# Source PE parsing and validation
# ---------------------------------------------------------------------------


@dataclass
class _Section:
    name: bytes
    virtual_size: int
    virtual_address: int
    raw_size: int
    raw_pointer: int


@dataclass
class _GroupEntry:
    index: int
    width: int          # decoded pixels (0 in the table means 256)
    height: int
    color_count: int
    reserved: int
    planes: int
    bit_count: int
    bytes_in_res: int
    icon_id: int

    @property
    def pixel_width(self) -> int:
        return 256 if self.width == 0 else self.width

    @property
    def pixel_height(self) -> int:
        return 256 if self.height == 0 else self.height


@dataclass
class _PreparedImage:
    entry: _GroupEntry
    raw: bytes
    resource_size: int


@dataclass
class _PreparedGroup:
    selection: IconGroupSelection
    index: int
    group_raw: bytes
    entries: Tuple[_GroupEntry, ...]
    images: Tuple[_PreparedImage, ...]


class _SourcePE:
    """Strict, bounds-checked reader for one source resource DLL."""

    def __init__(
        self,
        selection: Optional[IconGroupSelection] = None,
        index: int = 0,
        *,
        data: Optional[bytes] = None,
        path_label: Optional[str] = None,
    ) -> None:
        self.selection = selection
        self.index = index
        if data is not None:
            self.data = bytes(data)
            self.path = Path(path_label or "<in-memory-pe>")
        else:
            assert selection is not None
            self.path = Path(selection.source)
            try:
                self.data = self.path.read_bytes()
            except OSError as exc:
                raise IconMergeError(
                    ERR_SOURCE_UNREADABLE,
                    f"cannot read source DLL: {exc}",
                    source_path=self.path,
                    selection_index=index,
                ) from exc
        self.sections: List[_Section] = []
        self.resource_rva = 0
        self.resource_size = 0
        self._parse_headers()

    def _base_kwargs(self, **overrides: Any) -> Dict[str, Any]:
        kwargs: Dict[str, Any] = {
            "source_path": str(self.path),
            "selection_index": self.index,
        }
        if self.selection is not None:
            kwargs.update({
                "source_group_id": self.selection.source_group_id,
                "language": self.selection.language,
            })
        kwargs.update(overrides)
        return kwargs

    def _error(self, code: str, message: str, **kwargs: Any) -> IconMergeError:
        return IconMergeError(code, message, **self._base_kwargs(**kwargs))

    def _parse_headers(self) -> None:
        data = self.data
        if len(data) < 0x40 or data[0:2] != b"MZ":
            raise self._error(
                ERR_BAD_PE_MAGIC,
                f"not a PE file: DOS signature is {data[0:2]!r} (expected b'MZ') "
                f"in {self.path.name}",
            )
        e_lfanew = _u32(data, 0x3C)
        if e_lfanew <= 0 or e_lfanew + 4 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            raise self._error(
                ERR_BAD_PE_MAGIC,
                f"PE signature missing or corrupt at e_lfanew={e_lfanew:#x} "
                f"(bytes={data[e_lfanew:e_lfanew + 4]!r})",
                location=f"e_lfanew @0x3C -> {e_lfanew:#x}",
            )
        coff = e_lfanew + 4
        if coff + 20 > len(data):
            raise self._error(ERR_BAD_PE_HEADER, "COFF file header is truncated")
        machine = _u16(data, coff)
        number_of_sections = _u16(data, coff + 2)
        size_of_optional_header = _u16(data, coff + 16)
        opt = coff + 20
        if size_of_optional_header < 0xE0 or opt + size_of_optional_header > len(data):
            raise self._error(
                ERR_BAD_PE_HEADER,
                f"optional header is truncated or too small "
                f"(SizeOfOptionalHeader={size_of_optional_header:#x})",
                location=f"optional header @file offset {opt:#x}",
            )
        optional_magic = _u16(data, opt)
        if optional_magic != 0x010B:
            raise self._error(
                ERR_BAD_PE_MAGIC,
                f"unsupported optional header magic {optional_magic:#06x}; "
                "expected 0x010B (PE32)",
                location=f"OptionalHeader.Magic @file offset {opt:#x}",
                extra={"machine": machine, "optional_magic": optional_magic},
            )
        section_table = opt + size_of_optional_header
        if section_table + 40 * number_of_sections > len(data):
            raise self._error(
                ERR_BAD_PE_HEADER,
                f"section table truncated: {number_of_sections} sections need "
                f"{40 * number_of_sections} bytes at {section_table:#x}",
            )
        for i in range(number_of_sections):
            sh = section_table + 40 * i
            name = bytes(data[sh:sh + 8])
            virtual_size = _u32(data, sh + 8)
            virtual_address = _u32(data, sh + 12)
            raw_size = _u32(data, sh + 16)
            raw_pointer = _u32(data, sh + 20)
            self.sections.append(
                _Section(name, virtual_size, virtual_address, raw_size, raw_pointer)
            )
        # Data directory[2] = IMAGE_DIRECTORY_ENTRY_RESOURCE.  PE32 data
        # directories start at optional-header offset 96; each entry is 8 bytes.
        res_dir_off = opt + 96 + 2 * 8
        if res_dir_off + 8 > len(data):
            raise self._error(ERR_BAD_PE_HEADER, "resource data directory entry is truncated")
        self.resource_rva = _u32(data, res_dir_off)
        self.resource_size = _u32(data, res_dir_off + 4)
        if self.resource_rva == 0:
            group_hint = (
                self.selection.source_group_id if self.selection is not None else "?"
            )
            lang_hint = self.selection.language if self.selection is not None else 0
            raise self._error(
                ERR_GROUP_NOT_FOUND,
                f"DLL has no resource directory, so RT_GROUP_ICON "
                f"id={group_hint} language=0x{lang_hint:04X} "
                "cannot be selected",
                icon_id=None,
                location="IMAGE_DIRECTORY_ENTRY_RESOURCE.VirtualAddress=0",
            )

    def rva_to_offset(self, rva: int, code: str = ERR_RD_TRUNCATED) -> Tuple[int, Optional[_Section]]:
        """Translate an RVA to a file offset, honoring section raw extents."""
        for section in self.sections:
            extent = max(section.virtual_size, section.raw_size)
            if section.virtual_address <= rva < section.virtual_address + extent:
                return section.raw_pointer + (rva - section.virtual_address), section
        # pefile-style fallback for headers / overlay layouts where the RVA is
        # not covered by a section header.
        if 0 <= rva < len(self.data):
            return rva, None
        raise self._error(
            code,
            f"RVA {rva:#x} is not covered by any section of {self.path.name}",
            location=f"RVA {rva:#x}",
        )

    def read_at_rva(
        self,
        rva: int,
        size: int,
        code: str,
        location: str,
        *,
        icon_id: Optional[int] = None,
    ) -> bytes:
        if size < 0:
            raise self._error(code, f"negative read size {size} for {location}", location=location)
        offset, section = self.rva_to_offset(rva, code)
        if offset < 0 or offset + size > len(self.data):
            raise self._error(
                code,
                f"{location} needs {size} byte(s) at RVA {rva:#x} "
                f"(file offset {offset:#x}), but the file is only {len(self.data)} bytes",
                location=location,
                icon_id=icon_id,
                extra={"rva": rva, "offset": offset, "requested": size, "file_size": len(self.data)},
            )
        if section is not None:
            raw_end = section.raw_pointer + section.raw_size
            if offset + size > raw_end:
                section_name = section.name.split(b"\x00", 1)[0].decode("ascii", "replace")
                raise self._error(
                    code,
                    f"{location} spans beyond section {section_name!r} "
                    f"raw data (raw range {section.raw_pointer:#x}..{raw_end:#x}); "
                    f"requested end {offset + size:#x}",
                    location=location,
                    icon_id=icon_id,
                    extra={"section": section_name},
                )
        return bytes(self.data[offset:offset + size])

    def read_directory(self, dir_rva: int, path_label: str) -> List[Tuple[int, int]]:
        """Read an IMAGE_RESOURCE_DIRECTORY and its entries."""
        header = self.read_at_rva(
            dir_rva, 16, ERR_RD_TRUNCATED,
            f"resource directory {path_label} header",
        )
        named = _u16(header, 12)
        ident = _u16(header, 14)
        count = named + ident
        entries: List[Tuple[int, int]] = []
        for i in range(count):
            entry_rva = dir_rva + 16 + 8 * i
            raw_entry = self.read_at_rva(
                entry_rva, 8, ERR_RD_TRUNCATED,
                f"resource directory {path_label} entry[{i}]",
            )
            name_field, offset_field = struct.unpack("<II", raw_entry)
            entries.append((name_field, offset_field))
        return entries

    @staticmethod
    def _find_numeric_entry(
        entries: Sequence[Tuple[int, int]], resource_id: int, label: str,
    ) -> Optional[Tuple[int, int]]:
        for name_field, offset_field in entries:
            if name_field & DIR_ENTRY_HIGH_BIT:
                continue  # name-based resource; this feature only uses numeric ids
            if name_field & 0xFFFF == resource_id:
                return name_field, offset_field
        return None

    def _directory_at(self, parent_offset_field: int, path_label: str) -> int:
        if not (parent_offset_field & DIR_ENTRY_HIGH_BIT):
            raise self._error(
                ERR_RD_TRUNCATED,
                f"{path_label} entry points to a data entry where a subdirectory was expected",
                location=path_label,
            )
        return self.resource_rva + (parent_offset_field & 0x7FFFFFFF)

    def find_data_leaf(
        self,
        rtype: int,
        resource_id: int,
        language: int,
        *,
        missing_code: str,
        missing_message: str,
        path_label: str,
        icon_id: Optional[int] = None,
    ) -> Tuple[int, int]:
        """Walk type -> id -> language and return ``(data_rva, size)``."""
        root_entries = self.read_directory(self.resource_rva, "root")
        type_entry = self._find_numeric_entry(root_entries, rtype, f"type {rtype}")
        if type_entry is None:
            raise self._error(
                missing_code, missing_message,
                icon_id=icon_id,
                location=f"RT type {rtype} -> id {resource_id} -> lang 0x{language:04X}",
            )
        type_dir_rva = self._directory_at(type_entry[1], f"RT type {rtype}")
        type_entries = self.read_directory(type_dir_rva, f"RT({rtype})")
        id_entry = self._find_numeric_entry(type_entries, resource_id, f"id {resource_id}")
        if id_entry is None:
            raise self._error(
                missing_code, missing_message,
                icon_id=icon_id,
                location=f"RT({rtype})/{resource_id} -> lang 0x{language:04X}",
            )
        id_dir_rva = self._directory_at(id_entry[1], f"RT({rtype})/{resource_id}")
        lang_entries = self.read_directory(
            id_dir_rva, f"RT({rtype})/{resource_id}"
        )
        lang_entry = self._find_numeric_entry(lang_entries, language, f"lang {language}")
        if lang_entry is None:
            other_langs = sorted(
                {f"0x{(n & 0xFFFF):04X}" for n, _ in lang_entries
                 if not (n & DIR_ENTRY_HIGH_BIT)}
            )
            raise self._error(
                missing_code,
                f"{missing_message} (available languages for this id: "
                f"{', '.join(other_langs) if other_langs else 'none'}; "
                "another language must not be substituted)",
                icon_id=icon_id,
                location=f"RT({rtype})/{resource_id}/lang 0x{language:04X}",
                extra={"available_languages": other_langs},
            )
        leaf_offset_field = lang_entry[1]
        if leaf_offset_field & DIR_ENTRY_HIGH_BIT:
            raise self._error(
                ERR_RD_TRUNCATED,
                f"language entry for RT({rtype})/{resource_id}/0x{language:04X} "
                "points to another directory instead of IMAGE_RESOURCE_DATA_ENTRY",
                icon_id=icon_id,
                location=f"RT({rtype})/{resource_id}/0x{language:04X}",
            )
        # Canonical convention (pefile / resource-only DLL fixtures): the
        # low-bit OffsetToData is relative to the resource root and addresses
        # the IMAGE_RESOURCE_DATA_ENTRY structure.
        data_entry_rva = self.resource_rva + (leaf_offset_field & 0x7FFFFFFF)
        de = self.read_at_rva(
            data_entry_rva, 16, ERR_RD_TRUNCATED,
            f"IMAGE_RESOURCE_DATA_ENTRY for RT({rtype})/{resource_id}/0x{language:04X}",
            icon_id=icon_id,
        )
        data_rva, size, _codepage, _reserved = struct.unpack("<IIII", de)
        if size == 0:
            raise self._error(
                missing_code if rtype == RT_ICON else ERR_GROUP_TABLE_TRUNCATED,
                f"resource RT({rtype})/{resource_id}/0x{language:04X} has size 0",
                icon_id=icon_id,
                location=f"RT({rtype})/{resource_id}/0x{language:04X}",
            )
        return data_rva, size

    def collect_group(self) -> _PreparedGroup:
        sel = self.selection
        group_rva, group_size = self.find_data_leaf(
            RT_GROUP_ICON,
            sel.source_group_id,
            sel.language,
            missing_code=ERR_GROUP_NOT_FOUND,
            missing_message=(
                f"RT_GROUP_ICON id={sel.source_group_id} language=0x{sel.language:04X} "
                f"not found in {self.path.name}"
            ),
            path_label="group",
        )
        group_raw = self.read_at_rva(
            group_rva, group_size, ERR_GROUP_TABLE_TRUNCATED,
            f"RT_GROUP_ICON({sel.source_group_id})/0x{sel.language:04X} table data",
        )
        entries = _parse_group_table(group_raw, self)
        images: List[_PreparedImage] = []
        for entry in entries:
            icon_rva, icon_size = self.find_data_leaf(
                RT_ICON,
                entry.icon_id,
                sel.language,
                missing_code=ERR_ICON_NOT_FOUND,
                missing_message=(
                    f"group {sel.source_group_id} (language 0x{sel.language:04X}) "
                    f"references RT_ICON id={entry.icon_id} in {self.path.name}, "
                    "but no RT_ICON with that id exists in the same language"
                ),
                path_label="icon",
                icon_id=entry.icon_id,
            )
            icon_raw = self.read_at_rva(
                icon_rva, icon_size, ERR_ICON_OUT_OF_RANGE,
                f"RT_ICON({entry.icon_id})/0x{sel.language:04X} image bytes",
                icon_id=entry.icon_id,
            )
            if entry.bytes_in_res != icon_size:
                raise self._error(
                    ERR_LENGTH_MISMATCH,
                    f"group entry #{entry.index} (image order position {entry.index + 1}) "
                    f"declares dwBytesInRes={entry.bytes_in_res} for RT_ICON {entry.icon_id}, "
                    f"but the same-language resource has Size={icon_size}",
                    icon_id=entry.icon_id,
                    location=(
                        f"GRPICONDIRENTRY[{entry.index}] nID={entry.icon_id} "
                        f"RT_ICON({entry.icon_id})/0x{sel.language:04X}"
                    ),
                    extra={
                        "declared_bytes": entry.bytes_in_res,
                        "resource_size": icon_size,
                        "entry_index": entry.index,
                    },
                )
            _validate_icon_dib(icon_raw, entry, self)
            images.append(_PreparedImage(entry=entry, raw=icon_raw, resource_size=icon_size))
        return _PreparedGroup(
            selection=sel, index=self.index, group_raw=group_raw,
            entries=entries, images=tuple(images),
        )


def _parse_group_table(raw: bytes, reader: _SourcePE) -> Tuple[_GroupEntry, ...]:
    if len(raw) < 6:
        raise reader._error(  # noqa: SLF001 - same module
            ERR_GROUP_TABLE_TRUNCATED,
            f"RT_GROUP_ICON table is only {len(raw)} byte(s); the 6-byte "
            "GRPICONDIR header (idReserved/idType/idCount) is incomplete",
            location="GRPICONDIR header",
            extra={"available": len(raw)},
        )
    _reserved, group_type, count = struct.unpack_from("<HHH", raw, 0)
    needed = 6 + 14 * count
    if needed > len(raw):
        raise reader._error(  # noqa: SLF001
            ERR_GROUP_TABLE_TRUNCATED,
            f"RT_GROUP_ICON declares idCount={count} but the table holds "
            f"{len(raw)} byte(s); {needed} byte(s) are required for the header "
            "and all GRPICONDIRENTRY records",
            location=f"GRPICONDIR idCount={count}",
            extra={"count": count, "available": len(raw), "required": needed},
        )
    entries: List[_GroupEntry] = []
    for i in range(count):
        fields = struct.unpack_from("<BBBBHHIH", raw, 6 + 14 * i)
        width, height, color_count, reserved, planes, bit_count, bytes_in_res, nid = fields
        entries.append(
            _GroupEntry(
                index=i, width=width, height=height, color_count=color_count,
                reserved=reserved, planes=planes, bit_count=bit_count,
                bytes_in_res=bytes_in_res, icon_id=nid,
            )
        )
    return tuple(entries)


def _validate_icon_dib(raw: bytes, entry: _GroupEntry, reader: _SourcePE) -> None:
    """Validate the 32-bit uncompressed BITMAPINFOHEADER DIB layout."""
    if len(raw) < 40:
        raise reader._error(  # noqa: SLF001
            ERR_DIB_TRUNCATED,
            f"RT_ICON {entry.icon_id} DIB is {len(raw)} byte(s); a 40-byte "
            "BITMAPINFOHEADER is required",
            icon_id=entry.icon_id,
            location=f"BITMAPINFOHEADER of RT_ICON({entry.icon_id})",
            extra={"available": len(raw)},
        )
    bi_size = _u32(raw, 0)
    if bi_size < 40:
        raise reader._error(  # noqa: SLF001
            ERR_DIB_TRUNCATED,
            f"BITMAPINFOHEADER biSize={bi_size} is smaller than 40; the DIB header is truncated",
            icon_id=entry.icon_id,
            location=f"BITMAPINFOHEADER.biSize of RT_ICON({entry.icon_id})",
        )
    bi_width = struct.unpack_from("<i", raw, 4)[0]
    bi_height = struct.unpack_from("<i", raw, 8)[0]
    bi_bpp = _u16(raw, 14)
    bi_compression = _u32(raw, 16)
    bi_clr_used = _u32(raw, 32)

    if bi_compression != 0:
        raise reader._error(  # noqa: SLF001
            ERR_DIB_INVALID,
            f"RT_ICON {entry.icon_id} uses biCompression={bi_compression}; "
            "only uncompressed BI_RGB (0) icon DIBs are supported",
            icon_id=entry.icon_id,
            location=f"BITMAPINFOHEADER.biCompression of RT_ICON({entry.icon_id})",
        )
    if not 1 <= bi_width <= 256:
        raise reader._error(  # noqa: SLF001
            ERR_DIB_INVALID,
            f"RT_ICON {entry.icon_id} DIB biWidth={bi_width} is outside 1..256",
            icon_id=entry.icon_id,
            location=f"BITMAPINFOHEADER.biWidth of RT_ICON({entry.icon_id})",
        )
    if bi_bpp not in (1, 4, 8, 16, 24, 32):
        raise reader._error(  # noqa: SLF001
            ERR_DIB_INVALID,
            f"RT_ICON {entry.icon_id} DIB biBitCount={bi_bpp} is not a supported "
            "uncompressed color depth",
            icon_id=entry.icon_id,
            location=f"BITMAPINFOHEADER.biBitCount of RT_ICON({entry.icon_id})",
        )

    icon_h = entry.pixel_height
    palette_bytes = (
        bi_clr_used if bi_clr_used != 0 else (1 << bi_bpp if bi_bpp <= 8 else 0)
    ) * 4
    xor_stride = ((bi_width * bi_bpp + 31) // 32) * 4
    mask_stride = ((bi_width + 31) // 32) * 4
    header_bytes = max(bi_size, 40)
    need_color = header_bytes + palette_bytes + xor_stride * icon_h
    need_full_icon = need_color + mask_stride * icon_h
    total_rows = abs(bi_height)
    canonical_double_height = total_rows == 2 * icon_h
    if len(raw) < need_color:
        raise reader._error(  # noqa: SLF001
            ERR_DIB_TRUNCATED,
            f"RT_ICON {entry.icon_id} DIB is internally truncated: header declares "
            f"{bi_width}x{total_rows} at {bi_bpp}bpp but only {len(raw)} image byte(s) "
            f"are present; at least {need_color} byte(s) are needed for the color plane",
            icon_id=entry.icon_id,
            location=f"DIB pixel data of RT_ICON({entry.icon_id})",
            extra={
                "available": len(raw), "need_color": need_color,
                "bi_width": bi_width, "bi_height": bi_height, "bi_bpp": bi_bpp,
            },
        )
    if len(raw) < need_full_icon and canonical_double_height:
        raise reader._error(  # noqa: SLF001
            ERR_DIB_TRUNCATED,
            f"RT_ICON {entry.icon_id} DIB is internally truncated: the {icon_h}px icon "
            "with a doubled-height BITMAPINFOHEADER requires the XOR color plane and the "
            f"1bpp AND mask ({need_full_icon} byte(s) total) but the resource contains {len(raw)}",
            icon_id=entry.icon_id,
            location=f"DIB XOR/AND pixel data of RT_ICON({entry.icon_id})",
            extra={"available": len(raw), "required": need_full_icon},
        )


# ---------------------------------------------------------------------------
# Output DLL construction
# ---------------------------------------------------------------------------


class _BlobStore:
    """Content-addressed blob store: identical image bytes are stored once."""

    def __init__(self) -> None:
        self.blobs: List[bytes] = []
        self._index: Dict[bytes, int] = {}

    def add(self, data: bytes) -> int:
        existing = self._index.get(data)
        if existing is not None and data in self._index:
            return existing
        index = len(self.blobs)
        self.blobs.append(data)
        self._index[data] = index
        return index

    def index_of(self, data: bytes) -> int:
        return self._index[data]


# Resource tree shape: rtype -> resource id -> language -> blob-store index.
ResourceTree = Dict[int, Dict[int, Dict[int, int]]]


def serialize_resource_section(tree: ResourceTree, blobs: Sequence[bytes]) -> bytes:
    """Serialize the resource tree into the ``.rsrc`` section raw blob.

    Directory-entry pointers use the canonical convention (offsets relative
    to the resource root; high bit set for subdirectories).  Each leaf gets
    its own 16-byte ``IMAGE_RESOURCE_DATA_ENTRY``; data entries point at
    absolute RVAs and may share one blob when bytes are identical.
    """
    buf = bytearray()

    def emit(payload: bytes) -> int:
        pos = len(buf)
        buf.extend(payload)
        return pos

    rtypes = sorted(tree)

    # Root directory: IMAGE_RESOURCE_DIRECTORY + one entry per type.
    emit(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(rtypes)))
    root_entry_fields: List[int] = []
    for rtype in rtypes:
        root_entry_fields.append(emit(struct.pack("<II", rtype, 0)) + 4)

    type_dir_pos: Dict[int, int] = {}
    type_entry_fields: List[Tuple[int, int, int]] = []
    for rtype in rtypes:
        ids = sorted(tree[rtype])
        type_dir_pos[rtype] = emit(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(ids)))
        for rid in ids:
            field_pos = emit(struct.pack("<II", rid, 0)) + 4
            type_entry_fields.append((rtype, rid, field_pos))

    id_dir_pos: Dict[Tuple[int, int], int] = {}
    lang_entry_fields: List[Tuple[int, int, int, int]] = []
    for rtype in rtypes:
        for rid in sorted(tree[rtype]):
            langs = sorted(tree[rtype][rid])
            id_dir_pos[(rtype, rid)] = emit(
                struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(langs))
            )
            for lang in langs:
                field_pos = emit(struct.pack("<II", lang, 0)) + 4
                lang_entry_fields.append((rtype, rid, lang, field_pos))

    # Patch directory pointers (all offsets relative to the blob start).
    for field_pos, rtype in zip(root_entry_fields, rtypes):
        struct.pack_into("<I", buf, field_pos, DIR_ENTRY_HIGH_BIT | type_dir_pos[rtype])
    for rtype, rid, field_pos in type_entry_fields:
        struct.pack_into(
            "<I", buf, field_pos,
            DIR_ENTRY_HIGH_BIT | id_dir_pos[(rtype, rid)],
        )

    # IMAGE_RESOURCE_DATA_ENTRY table (16 bytes per language leaf).
    if len(buf) % 4:
        buf.extend(b"\x00" * (4 - len(buf) % 4))
    de_records: List[Tuple[int, int, int, int]] = []
    for rtype, rid, lang, lang_field_pos in lang_entry_fields:
        de_pos = len(buf)
        buf.extend(b"\x00" * 16)
        de_records.append((rtype, rid, lang, de_pos))
        # Canonical leaf pointer: relative offset of the data entry.
        struct.pack_into("<I", buf, lang_field_pos, de_pos)

    # Data blobs, each 4-byte aligned; unique blobs are emitted once.
    blob_offsets: Dict[int, int] = {}
    for blob_index, blob in enumerate(blobs):
        if len(buf) % 4:
            buf.extend(b"\x00" * (4 - len(buf) % 4))
        blob_offsets[blob_index] = len(buf)
        buf.extend(blob)

    # Patch data entries: OffsetToData (absolute RVA), Size, CodePage, Reserved.
    for rtype, rid, lang, de_pos in de_records:
        blob_index = tree[rtype][rid][lang]
        struct.pack_into(
            "<IIII", buf, de_pos,
            OUT_RSRC_RVA + blob_offsets[blob_index],
            len(blobs[blob_index]),
            0, 0,
        )

    return bytes(buf)


def _build_optional_header(raw_size: int, size_of_image: int) -> bytes:
    opt = (
        struct.pack("<H", 0x010B)                    # Magic = PE32
        + struct.pack("<BB", 14, 0)                 # Linker version
        + struct.pack("<I", 0)                      # SizeOfCode
        + struct.pack("<I", raw_size)               # SizeOfInitializedData
        + struct.pack("<I", 0)                      # SizeOfUninitializedData
        + struct.pack("<I", 0)                      # AddressOfEntryPoint (none)
        + struct.pack("<II", OUT_RSRC_RVA, OUT_RSRC_RVA)  # BaseOfCode/BaseOfData
        + struct.pack("<I", OUT_IMAGE_BASE)        # ImageBase
        + struct.pack("<II", OUT_SECTION_ALIGN, OUT_FILE_ALIGN)
        + struct.pack("<HHHHHH", 6, 0, 0, 0, 6, 0)  # OS/image/subsystem versions
        + struct.pack("<I", 0)                      # Win32VersionValue
        + struct.pack("<I", size_of_image)          # SizeOfImage
        + struct.pack("<I", OUT_HEADERS_SIZE)        # SizeOfHeaders
        + struct.pack("<I", 0)                      # CheckSum
        + struct.pack("<H", 2)                      # Subsystem = WINDOWS_GUI
        + struct.pack("<H", 0)                      # DllCharacteristics
        + struct.pack("<IIII", 0x100000, 0x1000, 0x100000, 0x1000)
        + struct.pack("<II", 0, 16)                 # LoaderFlags, NumberOfRvaAndSizes
        + b"\x00" * (16 * 8)                        # Data directories
    )
    assert len(opt) == OUT_OPT_HEADER_SIZE
    # Data directory[2] (resource) is patched in by assemble_pe_dll().
    return opt


def assemble_pe_dll(section_blob: bytes, *, resource_size: Optional[int] = None) -> bytes:
    """Wrap a resource-section blob in a minimal no-entry-point PE32 DLL."""
    raw_size = _align_up(len(section_blob), OUT_FILE_ALIGN)
    size_of_image = OUT_RSRC_RVA + _align_up(len(section_blob), OUT_SECTION_ALIGN)

    headers = bytearray(OUT_HEADERS_SIZE)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, OUT_E_LFANEW)

    off = OUT_E_LFANEW
    headers[off:off + 4] = b"PE\x00\x00"
    off += 4
    # Machine=i386, one section, no symbols, PE32 optional header, DLL|EXEC|32BIT.
    headers[off:off + 20] = struct.pack(
        "<HHIIIHH", 0x014C, 1, 0, 0, 0, OUT_OPT_HEADER_SIZE, 0x2102,
    )
    off += 20

    opt = bytearray(_build_optional_header(raw_size, size_of_image))
    res_dir_off = 96 + 2 * 8
    struct.pack_into(
        "<II", opt, res_dir_off, OUT_RSRC_RVA,
        resource_size if resource_size is not None else len(section_blob),
    )
    headers[off:off + OUT_OPT_HEADER_SIZE] = opt
    off += OUT_OPT_HEADER_SIZE

    headers[off:off + 40] = struct.pack(
        "<8sIIIIIIHHI",
        b".rsrc\x00\x00\x00",
        len(section_blob),       # VirtualSize
        OUT_RSRC_RVA,            # VirtualAddress
        raw_size,                # SizeOfRawData
        OUT_RSRC_RAW,            # PointerToRawData
        0, 0, 0, 0,              # relocs/linenums
        0x40000040,              # INITIALIZED_DATA | MEM_READ
    )

    body = section_blob + b"\x00" * (raw_size - len(section_blob))
    return bytes(headers) + body


# ---------------------------------------------------------------------------
# Merge orchestration
# ---------------------------------------------------------------------------


@dataclass
class _VerifyVariant:
    target_group_id: int
    language: int
    expected_group: bytes
    expected_images: Tuple[Tuple[int, bytes], ...]  # (output icon id, raw bytes)


def _verify_output_payload(payload: bytes, variants: Sequence[_VerifyVariant]) -> None:
    """Round-trip the generated DLL with the strict reader before publishing."""
    reader = _SourcePE(data=payload, path_label="<icon-merge-output>")
    for variant in variants:
        try:
            group_rva, group_size = reader.find_data_leaf(
                RT_GROUP_ICON, variant.target_group_id, variant.language,
                missing_code=ERR_OUTPUT_VERIFY,
                missing_message=(
                    f"internal verification: output group "
                    f"{variant.target_group_id}/0x{variant.language:04X} missing"
                ),
                path_label="verify-group",
            )
            group_raw = reader.read_at_rva(
                group_rva, group_size, ERR_OUTPUT_VERIFY,
                f"output group {variant.target_group_id}/0x{variant.language:04X}",
            )
            if group_raw != variant.expected_group:
                raise IconMergeError(
                    ERR_OUTPUT_VERIFY,
                    "internal verification failed: rebuilt group table bytes differ",
                    source_path="<icon-merge-output>",
                )
            entries = _parse_group_table(group_raw, reader)
            if len(entries) != len(variant.expected_images):
                raise IconMergeError(
                    ERR_OUTPUT_VERIFY,
                    "internal verification failed: image count mismatch",
                    source_path="<icon-merge-output>",
                )
            for entry, (expected_icon_id, expected_raw) in zip(entries, variant.expected_images):
                if entry.icon_id != expected_icon_id:
                    raise IconMergeError(
                        ERR_OUTPUT_VERIFY,
                        f"internal verification failed: group entry references "
                        f"icon {entry.icon_id}, expected {expected_icon_id}",
                        source_path="<icon-merge-output>",
                        icon_id=entry.icon_id,
                    )
                icon_rva, icon_size = reader.find_data_leaf(
                    RT_ICON, entry.icon_id, variant.language,
                    missing_code=ERR_OUTPUT_VERIFY,
                    missing_message=(
                        f"internal verification: output RT_ICON {entry.icon_id} "
                        f"language 0x{variant.language:04X} missing"
                    ),
                    path_label="verify-icon",
                    icon_id=entry.icon_id,
                )
                icon_raw = reader.read_at_rva(
                    icon_rva, icon_size, ERR_OUTPUT_VERIFY,
                    f"output RT_ICON {entry.icon_id}/0x{variant.language:04X}",
                    icon_id=entry.icon_id,
                )
                if icon_raw != expected_raw:
                    raise IconMergeError(
                        ERR_OUTPUT_VERIFY,
                        f"internal verification failed: RT_ICON {entry.icon_id} image "
                        "bytes differ from the selected source bytes",
                        source_path="<icon-merge-output>",
                        icon_id=entry.icon_id,
                    )
        except IconMergeError as exc:
            if exc.code == ERR_OUTPUT_VERIFY:
                raise
            raise IconMergeError(
                ERR_OUTPUT_VERIFY,
                f"internal verification could not read the generated DLL: {exc.message}",
                source_path="<icon-merge-output>",
            ) from exc


def _atomic_publish(target_path: Path, payload: bytes, overwrite: bool) -> None:
    parent = target_path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise IconMergeError(
            ERR_OUTPUT_WRITE,
            f"cannot create output directory {parent}: {exc}",
            source_path=str(target_path),
        ) from exc

    if target_path.exists() and not overwrite:
        raise IconMergeError(
            ERR_OUTPUT_WRITE,
            f"target file {target_path} already exists and overwrite=False",
            source_path=str(target_path),
        )

    fd, tmp_name = tempfile.mkstemp(
        prefix=".iconmerge-", suffix=".tmp", dir=str(parent),
    )
    tmp_path = Path(tmp_name)
    try:
        if target_path.exists():
            try:
                mode = target_path.stat().st_mode & 0o7777
                os.fchmod(fd, mode if mode else 0o644)
            except OSError:
                pass
        else:
            # mkstemp creates 0600; published build artifacts are world-readable.
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target_path)
    except BaseException as exc:  # never leave a temp file or touch the target
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        if isinstance(exc, IconMergeError):
            raise
        raise IconMergeError(
            ERR_OUTPUT_WRITE,
            f"failed to write target {target_path}: {exc}",
            source_path=str(target_path),
        ) from exc


def _coerce_selections(selections: Any) -> List[IconGroupSelection]:
    if isinstance(selections, (str, bytes, Mapping)) or not isinstance(selections, Sequence):
        raise IconMergeError(
            ERR_INVALID_SELECTION,
            "selections must be a sequence (list/tuple) of up to 32 selection items",
        )
    items = list(selections)
    if len(items) > MAX_SELECTIONS:
        raise IconMergeError(
            ERR_TOO_MANY,
            f"at most {MAX_SELECTIONS} icon group selections are allowed, "
            f"got {len(items)}",
            extra={"count": len(items), "limit": MAX_SELECTIONS},
        )
    return [IconGroupSelection.coerce(item, i) for i, item in enumerate(items)]


def merge_icon_groups(
    target: Union[str, os.PathLike, Mapping[str, Any], None] = None,
    selections: Optional[Sequence[Any]] = None,
    *,
    overwrite: bool = True,
    **kwargs: Any,
) -> IconMergeResult:
    """Merge up to 32 selected icon groups into one standalone resource DLL.

    Args:
        target: path of the output DLL.  May also be a mapping of the form
            ``{"target": ..., "selections": [...]}`` in which case the second
            argument is ignored.
        selections: sequence of :class:`IconGroupSelection`, mappings or
            ``(source, source_group_id, language, target_group_id)`` tuples.
            The keyword names ``options``, ``requests``, ``items`` and
            ``groups`` are accepted as aliases.
        overwrite: when ``False``, refuse to replace an existing target.

    Returns:
        An :class:`IconMergeResult` describing the published file.

    Raises:
        IconMergeError: with a stable ``code`` and source-locating context.
        The target file is never modified when any error occurs.
    """
    if selections is None:
        for alias in ("options", "requests", "items", "groups"):
            if alias in kwargs and kwargs[alias] is not None:
                selections = kwargs[alias]
                break

    if isinstance(target, Mapping):
        spec = target
        target = spec.get("target") or spec.get("output") or spec.get("output_path")
        if selections is None:
            selections = spec.get("selections") or spec.get("options") or spec.get("groups")

    if target is None or (isinstance(target, str) and target == ""):
        raise IconMergeError(ERR_INVALID_TARGET, "a non-empty target output path is required")
    target_path = Path(os.fspath(target))

    sel_list = _coerce_selections(selections)

    # Duplicate output coordinates are a caller error; check before any I/O.
    seen_keys: Dict[Tuple[int, int], int] = {}
    for index, selection in enumerate(sel_list):
        key = selection.key()
        previous = seen_keys.get(key)
        if previous is not None:
            raise IconMergeError(
                ERR_DUPLICATE_TARGET,
                f"target group id={key[0]} language=0x{key[1]:04X} ({key[1]}) "
                f"is used by both selection #{previous} and selection #{index}; "
                "each (target_group_id, language) may be delivered only once",
                selection_index=index,
                source_path=selection.source,
                source_group_id=selection.source_group_id,
                language=selection.language,
                location=f"target RT_GROUP_ICON({key[0]})/lang 0x{key[1]:04X}",
                extra={"previous_selection_index": previous, "target_key": list(key)},
            )
        seen_keys[key] = index

    # Validate and extract every source group before building anything.
    prepared_groups = [
        _SourcePE(selection, index).collect_group()
        for index, selection in enumerate(sel_list)
    ]

    store = _BlobStore()
    tree: ResourceTree = {}
    content_icon_id: Dict[bytes, int] = {}
    next_icon_id = 1
    group_infos: List[GroupOutputInfo] = []
    verify_variants: List[_VerifyVariant] = []
    unique_icon_bytes = 0

    for prepared in prepared_groups:
        selection = prepared.selection
        output_icon_ids: List[int] = []
        expected_images: List[Tuple[int, bytes]] = []

        for image in prepared.images:
            raw = image.raw
            if raw not in content_icon_id:
                content_icon_id[raw] = next_icon_id
                next_icon_id += 1
                store.add(raw)
                unique_icon_bytes += len(raw)
            output_icon_id = content_icon_id[raw]
            output_icon_ids.append(output_icon_id)
            expected_images.append((output_icon_id, raw))
            tree.setdefault(RT_ICON, {}).setdefault(output_icon_id, {})[
                selection.language
            ] = store.index_of(raw)

        # Rebuild the group table, preserving every field and order except
        # the RT_ICON nID, which is reassigned into the output namespace.
        rebuilt = bytearray(struct.pack("<HHH", 0, 1, len(prepared.entries)))
        for entry, output_icon_id in zip(prepared.entries, output_icon_ids):
            rebuilt.extend(struct.pack(
                "<BBBBHHIH",
                entry.width, entry.height, entry.color_count, entry.reserved,
                entry.planes, entry.bit_count, entry.bytes_in_res, output_icon_id,
            ))
        rebuilt_group = bytes(rebuilt)
        group_blob_index = store.add(rebuilt_group)
        tree.setdefault(RT_GROUP_ICON, {}).setdefault(
            selection.target_group_id, {},
        )[selection.language] = group_blob_index

        group_infos.append(GroupOutputInfo(
            target_group_id=selection.target_group_id,
            language=selection.language,
            source_path=str(selection.source),
            source_group_id=selection.source_group_id,
            image_count=len(prepared.images),
            output_icon_ids=tuple(output_icon_ids),
            image_sizes=tuple(len(image.raw) for image in prepared.images),
        ))
        verify_variants.append(_VerifyVariant(
            target_group_id=selection.target_group_id,
            language=selection.language,
            expected_group=rebuilt_group,
            expected_images=tuple(expected_images),
        ))

    section_blob = serialize_resource_section(tree, store.blobs)
    payload = assemble_pe_dll(section_blob)

    # Never publish a DLL that our own reader cannot round-trip exactly.
    _verify_output_payload(payload, verify_variants)

    result = IconMergeResult(
        output_path=str(target_path),
        selection_count=len(sel_list),
        target_group_count=len({s.target_group_id for s in sel_list}),
        language_variant_count=len(sel_list),
        group_resource_count=len(tree.get(RT_GROUP_ICON, {})),
        icon_resource_count=len(tree.get(RT_ICON, {})),
        unique_image_bytes=unique_icon_bytes,
        file_size=len(payload),
        sha256=hashlib.sha256(payload).hexdigest(),
        groups=tuple(group_infos),
    )

    _atomic_publish(target_path, payload, overwrite)
    return result


# Convenience aliases.
merge_icon_resources = merge_icon_groups
combine_icon_groups = merge_icon_groups
merge_icons = merge_icon_groups
merge_icon_group = merge_icon_groups
build_icon_dll = merge_icon_groups
merge = merge_icon_groups
combine = merge_icon_groups


class IconMerger:
    """Fluent builder for a merge request.

    Example::

        result = (
            IconMerger("out.dll")
            .add("a.dll", 7, 0x0409, 100)
            .add("b.dll", 3, 0x0409, 101)
            .merge()
        )
    """

    def __init__(self, target: Union[str, os.PathLike], *, overwrite: bool = True) -> None:
        self.target = target
        self.overwrite = overwrite
        self._selections: List[IconGroupSelection] = []

    def add(
        self,
        source: Union[str, os.PathLike],
        source_group_id: int,
        language: int,
        target_group_id: int,
    ) -> "IconMerger":
        self._selections.append(
            IconGroupSelection(source, source_group_id, language, target_group_id)
        )
        return self

    def add_selection(self, selection: Any) -> "IconMerger":
        self._selections.append(IconGroupSelection.coerce(selection))
        return self

    def merge(self) -> IconMergeResult:
        return merge_icon_groups(
            self.target, self._selections, overwrite=self.overwrite
        )

    def __len__(self) -> int:
        return len(self._selections)


def read_icon_group(
    source: Union[str, os.PathLike],
    group_id: int,
    language: int,
) -> IconGroupInfo:
    """Read one exact ``(RT_GROUP_ICON id, language)`` group from a source DLL.

    The returned :class:`IconGroupInfo` preserves the raw group table and the
    complete raw ``RT_ICON`` bytes in group order.  Useful for callers that
    want to inspect selections before merging.
    """
    selection = IconGroupSelection(source, group_id, language, group_id)
    prepared = _SourcePE(selection, 0).collect_group()
    images = tuple(
        IconImage(
            icon_id=image.entry.icon_id,
            data=image.raw,
            width=image.entry.pixel_width,
            height=image.entry.pixel_height,
            bit_count=image.entry.bit_count,
            bytes_in_res=image.entry.bytes_in_res,
            planes=image.entry.planes,
        )
        for image in prepared.images
    )
    return IconGroupInfo(
        source_path=str(Path(source)),
        group_id=group_id,
        language=language,
        raw_group=prepared.group_raw,
        images=images,
    )


# ---------------------------------------------------------------------------
# Command line interface: python -m icon_merge spec.json
# spec.json: {"target": "out.dll", "selections": [{...}, ...]}
# ---------------------------------------------------------------------------


def run_cli(argv: Optional[Sequence[str]] = None) -> int:
    import json

    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1 or args[0] in ("-h", "--help"):
        print(
            "Usage: python -m icon_merge <spec.json>\n"
            "spec.json = {\"target\": \"out.dll\", \"selections\": [\n"
            "  {\"source\": \"a.dll\", \"source_group_id\": 7,\n"
            "   \"language\": 1033, \"target_group_id\": 100},\n"
            "... ]}",
        )
        return 0 if args and args[0] in ("-h", "--help") else 2
    spec_path = Path(args[0])
    try:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": {"code": ERR_INVALID_SELECTION, "message": str(exc)}}),
              file=sys.stderr)
        return 2
    try:
        result = merge_icon_groups(spec)
    except IconMergeError as exc:
        print(json.dumps({"error": exc.to_dict()}, ensure_ascii=False), file=sys.stderr)
        return 2
    print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    return 0


def main() -> None:
    raise SystemExit(run_cli())


if __name__ == "__main__":
    main()




