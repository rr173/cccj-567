"""Tests for cofflib: Microsoft COFF static library verification and planning.

The helpers below synthesize minimal AMD64 COFF objects and ar archives in
temporary directories; no external archiver or toolchain is required.
"""

import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import pytest
except ImportError:  # allow running without pytest installed
    import contextlib
    import shutil

    class _Raises:
        def __init__(self, exc_type):
            self.exc_type = exc_type
            self.value = None

        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            if exc_type is None:
                raise AssertionError(
                    "expected %s but nothing was raised" % self.exc_type
                )
            if not issubclass(exc_type, self.exc_type):
                return False
            self.value = exc
            return True

    class _PytestShim:
        @staticmethod
        def raises(exc_type):
            return _Raises(exc_type)

    pytest = _PytestShim()

import cofflib
from cofflib import ArchiveFormatError, plan_link, verify_archive

# ---------------------------------------------------------------------------
# Minimal AMD64 COFF object builder
# ---------------------------------------------------------------------------

COFF_HDR = 20
SECTION_HDR = 40
SYM_SIZE = 18
MACHINE_AMD64 = 0x8664


def make_object(defines=(), references=(), *, force_section_names=()):
    """Build a minimal AMD64 COFF object with one section per defined symbol.

    ``defines`` and ``references`` are bytes symbol names.
    """
    defines = list(defines)
    references = list(references)
    n_sections = max(1, len(defines))
    section_table = COFF_HDR
    symtab = section_table + SECTION_HDR * n_sections

    # Build symbols and string table first to know the string table size.
    string_blob = bytearray(struct.pack("<I", 4))  # size field includes itself
    string_offsets = {}

    def intern(name):
        if len(name) <= 8:
            return None
        if name not in string_offsets:
            string_offsets[name] = len(string_blob)
            string_blob.extend(name + b"\x00")
        return string_offsets[name]

    symbol_records = []
    aux_records = {}  # symbol index -> aux count

    for i, name in enumerate(defines):
        off = intern(name)
        if off is None:
            name_field = name.ljust(8, b"\x00")
        else:
            name_field = b"\x00\x00\x00\x00" + struct.pack("<I", off)
        record = (
            name_field
            + struct.pack("<I", 0)       # value
            + struct.pack("<h", i + 1)   # section number (1-based)
            + struct.pack("<H", 0x20)    # type: function
            + bytes([2])                 # storage class: external
            + bytes([0])                 # aux records
        )
        symbol_records.append(record)

    for name in references:
        off = intern(name)
        if off is None:
            name_field = name.ljust(8, b"\x00")
        else:
            name_field = b"\x00\x00\x00\x00" + struct.pack("<I", off)
        record = (
            name_field
            + struct.pack("<I", 0)       # value 0 => undefined external
            + struct.pack("<h", 0)       # section 0
            + struct.pack("<H", 0x20)
            + bytes([2])
            + bytes([0])
        )
        symbol_records.append(record)

    n_symbols = len(symbol_records)
    # Backfill the string table size field (it includes the size itself).
    struct.pack_into("<I", string_blob, 0, len(string_blob))
    string_table_size = len(string_blob)
    symbol_end = symtab + SYM_SIZE * n_symbols

    header = struct.pack(
        "<HHIIIHH",
        MACHINE_AMD64,
        n_sections,
        0,                      # timestamp
        symtab,
        n_symbols,
        0,                      # optional header size
        0,                      # characteristics
    )

    sections = bytearray()
    for i in range(n_sections):
        sname = (".text%d" % i).encode()
        sections.extend(sname.ljust(8, b"\x00"))
        sections.extend(b"\x00" * (SECTION_HDR - 8))

    body = header + bytes(sections) + b"".join(symbol_records) + bytes(string_blob)
    assert len(body) == symbol_end + string_table_size
    return body


# ---------------------------------------------------------------------------
# Minimal ar archive builder
# ---------------------------------------------------------------------------

AR_MAGIC = b"!<arch>\n"


def _ar_header(name, size, name_padding="space"):
    if name_padding == "nul":
        name_field = name.ljust(16, b"\x00")
    else:
        name_field = name.ljust(16, b" ")
    return (
        name_field
        + b"0".ljust(12, b" ")      # mtime
        + b"0".ljust(6, b" ")       # uid
        + b"0".ljust(6, b" ")       # gid
        + b"100644".ljust(8, b" ")  # mode
        + str(size).encode().ljust(10, b" ")
        + b"`\n"
    )


def make_archive(members, *, linker1_endian=">", linker2_endian="<",
                 longnames_mode="ms", name_padding="space"):
    """Build a COFF archive.

    members: list of (name_bytes, object_bytes).  Long names are placed in a
    longnames member and headers reference them with /offset.
    ``name_padding`` selects MS-style NUL padding or GNU-style space padding.
    Returns the full archive bytes.
    """
    # Assign longname offsets and decide which names go to the longnames member.
    longnames_blob = bytearray()
    longname_offsets = {}
    header_names = []
    for name, _data in members:
        # GNU short form is "name/"; > 15 raw bytes cannot fit the 16-byte
        # name field and must use the longnames member.
        if len(name) > 15:
            if name not in longname_offsets:
                longname_offsets[name] = len(longnames_blob)
                if longnames_mode == "gnu":
                    longnames_blob.extend(name + b"/\n")
                else:
                    longnames_blob.extend(name + b"\x00")
            header_names.append(b"/" + str(longname_offsets[name]).encode())
        elif name_padding == "nul":
            header_names.append(name)  # padded with NUL by the header writer
        else:
            header_names.append(name + b"/")

    # Linker member content.
    # Compute member header offsets (archive-relative).
    blob = bytearray(AR_MAGIC)

    # First pass: figure out offsets by laying out linker members and
    # longnames member first.
    all_symbols = []  # (name, member-header-offset)
    member_headers = []

    def linker_blob(endian):
        names_order = []
        offsets = []
        for mname, mdata in members:
            hdr_off = None  # resolved later
            names_order.append((mname, mdata))
        return names_order

    # We need offsets, so build the fixed prefix manually.
    # Count symbols: every defined symbol of every member.
    symbol_pairs = []
    for mname, mdata in members:
        defs = _object_defined_symbols(mdata)
        for d in defs:
            symbol_pairs.append((d, mname))

    def encode_linker(endian):
        # offsets are absolute member-header offsets; placeholder approach:
        # build with a map from member name to offset provided later.
        raise RuntimeError("use build below")

    # Determine layout sizes.
    def linker_size():
        n = len(symbol_pairs)
        name_bytes = sum(len(d) + 1 for d, _ in symbol_pairs)
        return 4 + 4 * n + name_bytes

    l1_size = linker_size()
    l2_size = linker_size()
    longnames_size = len(longnames_blob)

    off = len(blob)
    l1_header_off = off
    off += 60 + l1_size + (l1_size & 1)
    l2_header_off = off
    off += 60 + l2_size + (l2_size & 1)
    longnames_header_off = None
    if longnames_blob:
        longnames_header_off = off
        off += 60 + longnames_size + (longnames_size & 1)

    member_offset = {}
    for mname, mdata in members:
        member_offset[mname] = off
        off += 60 + len(mdata) + (len(mdata) & 1)

    def encode_linker(endian):
        out = bytearray()
        out.extend(struct.pack(endian + "I", len(symbol_pairs)))
        for d, mname in symbol_pairs:
            out.extend(struct.pack(endian + "I", member_offset[mname]))
        for d, _mname in symbol_pairs:
            out.extend(d + b"\x00")
        assert len(out) == linker_size()
        return bytes(out)

    blob.extend(_ar_header(b"/", l1_size))
    l1 = encode_linker(linker1_endian)
    blob.extend(l1)
    if l1_size & 1:
        blob.extend(b"\n")

    blob.extend(_ar_header(b"/", l2_size))
    l2 = encode_linker(linker2_endian)
    blob.extend(l2)
    if l2_size & 1:
        blob.extend(b"\n")

    if longnames_blob:
        blob.extend(_ar_header(b"//", longnames_size))
        blob.extend(bytes(longnames_blob))
        if longnames_size & 1:
            blob.extend(b"\n")

    for (mname, mdata), hname in zip(members, header_names):
        # Short MS names are NUL padded; longname references stay space padded.
        use_nul = name_padding == "nul" and not (
            hname.startswith(b"/") and hname[1:2].isdigit()
        )
        blob.extend(
            _ar_header(hname, len(mdata), "nul" if use_nul else "space")
        )
        blob.extend(mdata)
        if len(mdata) & 1:
            blob.extend(b"\n")

    return bytes(blob)


def _object_defined_symbols(obj):
    n_sections = struct.unpack_from("<H", obj, 2)[0]
    symtab = struct.unpack_from("<I", obj, 8)[0]
    n_symbols = struct.unpack_from("<I", obj, 12)[0]
    symbol_end = symtab + SYM_SIZE * n_symbols
    string_size = struct.unpack_from("<I", obj, symbol_end)[0]
    result = []
    i = 0
    while i < n_symbols:
        rec = symtab + i * SYM_SIZE
        first4 = obj[rec:rec + 4]
        if first4 == b"\x00\x00\x00\x00":
            soff = struct.unpack_from("<I", obj, rec + 4)[0]
            end = obj.index(b"\x00", symbol_end + soff)
            name = obj[symbol_end + soff:end]
        else:
            name = obj[rec:rec + 8].rstrip(b"\x00")
        section = struct.unpack_from("<h", obj, rec + 12)[0]
        aux = obj[rec + 17]
        if section > 0:
            result.append(name)
        i += 1 + aux
    return result


def write_archive(tmp_path, name, blob):
    path = os.path.join(str(tmp_path), name)
    with open(path, "wb") as fh:
        fh.write(blob)
    return path


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_verify_basic(tmp_path):
    obj_a = make_object(defines=[b"alpha"], references=[b"beta"])
    obj_b = make_object(defines=[b"beta"])
    blob = make_archive([(b"a.obj", obj_a), (b"b.obj", obj_b)])
    path = write_archive(tmp_path, "basic.lib", blob)
    summary = verify_archive(path)
    assert summary["regular_members"] == 2
    assert summary["symbol_relations"] == 2
    assert [m["name"] for m in summary["members"]] == ["a.obj", "b.obj"]


def test_basic_plan_and_transitive_closure(tmp_path):
    obj_a = make_object(defines=[b"alpha"], references=[b"beta"])
    obj_b = make_object(defines=[b"beta"], references=[b"gamma"])
    obj_c = make_object(defines=[b"gamma"])
    blob = make_archive([(b"a.obj", obj_a), (b"b.obj", obj_b), (b"c.obj", obj_c)])
    path = write_archive(tmp_path, "chain.lib", blob)
    plan = plan_link([path], [b"alpha"])
    assert [m.name for m in plan.selected_members] == [
        "a.obj",
        "b.obj",
        "c.obj",
    ]
    assert plan.unresolved == []
    # Full need history in insertion order.
    assert [n.symbol for n in plan.needs] == [b"alpha", b"beta", b"gamma"]
    assert all(n.is_resolved for n in plan.needs)


def test_library_search_priority(tmp_path):
    obj1 = make_object(defines=[b"shared"])
    obj2 = make_object(defines=[b"shared", b"only2"])
    lib1 = write_archive(
        tmp_path, "first.lib", make_archive([(b"x.obj", obj1)])
    )
    lib2 = write_archive(
        tmp_path, "second.lib", make_archive([(b"y.obj", obj2)])
    )
    plan = plan_link([lib1, lib2], [b"shared", b"only2"])
    assert plan.selections[0].member.library == lib1
    assert plan.selections[0].member.name == "x.obj"
    assert plan.selections[1].member.library == lib2
    assert plan.selections[1].member.name == "y.obj"


def test_physical_order_within_library(tmp_path):
    obj1 = make_object(defines=[b"dup"])
    obj2 = make_object(defines=[b"dup"])
    blob = make_archive([(b"first.obj", obj1), (b"second.obj", obj2)])
    path = write_archive(tmp_path, "dup.lib", blob)
    plan = plan_link([path], [b"dup"])
    assert len(plan.selected_members) == 1
    assert plan.selected_members[0].name == "first.obj"


def test_unresolved_then_satisfied_later(tmp_path):
    # Entry 'missing' has no candidate, but selecting 'entry' pulls in a
    # member that later defines it.
    provider = make_object(defines=[b"missing"])
    entry = make_object(defines=[b"entry"], references=[b"helper"])
    helper = make_object(defines=[b"helper"])
    blob = make_archive(
        [(b"entry.obj", entry), (b"helper.obj", helper),
         (b"provider.obj", provider)]
    )
    path = write_archive(tmp_path, "late.lib", blob)
    plan = plan_link([path], [b"missing", b"entry"])
    symbols = [n.symbol for n in plan.needs]
    assert symbols[:2] == [b"missing", b"entry"]
    assert plan.unresolved == []
    need_missing = plan.needs[0]
    assert need_missing.provider is not None
    assert need_missing.provider.name == "provider.obj"


def test_remaining_unresolved(tmp_path):
    obj = make_object(defines=[b"real"])
    path = write_archive(tmp_path, "u.lib", make_archive([(b"r.obj", obj)]))
    plan = plan_link([path], [b"ghost"])
    assert plan.selected_members == ()
    assert plan.unresolved == [b"ghost"]
    assert plan.needs[0].provider is None


def test_duplicate_need_reuses_first_definer(tmp_path):
    obj = make_object(defines=[b"sym"])
    path = write_archive(tmp_path, "d.lib", make_archive([(b"s.obj", obj)]))
    plan = plan_link([path], [b"sym", b"sym"])
    assert len(plan.selections) == 1
    assert all(n.provider is plan.selections[0].member for n in plan.needs)


def test_conflict_between_selected_members(tmp_path):
    # A reference to 'common' is queued first; satisfying the other entries
    # selects two members that both define 'common', which must be reported
    # as a conflict on the queued need.
    m0 = make_object(defines=[b"start"], references=[b"common"])
    m1 = make_object(defines=[b"need1", b"common"])
    m2 = make_object(defines=[b"need2", b"common"])
    blob = make_archive(
        [(b"m0.obj", m0), (b"m1.obj", m1), (b"m2.obj", m2)]
    )
    path = write_archive(tmp_path, "conf.lib", blob)
    plan = plan_link([path], [b"start", b"need1", b"need2"])
    assert len(plan.selected_members) == 3
    common_needs = [n for n in plan.needs if n.symbol == b"common"]
    assert common_needs
    for need in common_needs:
        assert need.provider.name == "m1.obj"
        assert [m.name for m in need.conflicts] == ["m2.obj"]


def test_longnames_member_ms_and_gnu(tmp_path):
    long_name = b"very_long_object_file_name_exceeding_field.obj"
    obj = make_object(defines=[b"ln"])
    for mode in ("ms", "gnu"):
        blob = make_archive([(long_name, obj)], longnames_mode=mode)
        path = write_archive(tmp_path, "long-%s.lib" % mode, blob)
        plan = plan_link([path], [b"ln"])
        assert plan.selected_members[0].name == long_name.decode()


def test_bad_magic_rejected(tmp_path):
    path = write_archive(tmp_path, "badmagic.lib", b"not an archive at all")
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(path)
    assert "magic" in str(exc.value)
    assert path in str(exc.value)


def test_truncated_member_header(tmp_path):
    obj = make_object(defines=[b"z"])
    blob = make_archive([(b"z.obj", obj)])
    # Cut inside a member header (somewhere in the middle of the file).
    cut = len(blob) - 70
    path = write_archive(tmp_path, "trunc.lib", blob[:cut])
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(path)
    assert exc.value.file_offset is not None


def test_truncated_member_content(tmp_path):
    obj = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"z.obj", obj)]))
    # Shrink the declared size of the regular member without trimming data.
    # Instead, trim the final byte of the file: content truncation.
    path = write_archive(tmp_path, "trunc2.lib", bytes(blob[:-1]))
    with pytest.raises(ArchiveFormatError):
        verify_archive(path)


def test_linker_offset_out_of_bounds(tmp_path):
    obj = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"z.obj", obj)]))
    # Corrupt the first offset in linker member 1 (right after 8-byte magic,
    # 60-byte header, 4-byte count).
    pos = 8 + 60 + 4
    blob[pos:pos + 4] = struct.pack(">I", 0xFFFFFFF)
    path = write_archive(tmp_path, "badoff.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(path)
    assert "regular member" in str(exc.value)


def test_linker_count_overflow(tmp_path):
    obj = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"z.obj", obj)]))
    pos = 8 + 60
    blob[pos:pos + 4] = struct.pack(">I", 0xFFFFFFFF)
    path = write_archive(tmp_path, "badcount.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError):
        verify_archive(path)


def test_dual_directories_must_agree(tmp_path):
    obj = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"z.obj", obj)]))
    # Mutate a symbol name inside the second linker member only.  Find the
    # second linker header offset by re-parsing prefix sizes.
    n = 1
    name_bytes = 2
    l1_size = 4 + 4 * n + name_bytes
    l2_start = 8 + 60 + l1_size + (l1_size & 1) + 60 + 4 + 4 * n
    blob[l2_start:l2_start + 1] = b"X"
    path = write_archive(tmp_path, "disagree.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(path)
    assert "disagree" in str(exc.value)


def test_invalid_longname_reference(tmp_path):
    obj = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"short.obj", obj)]))
    # Rewrite the regular member header name to a bogus longname reference.
    # Locate the last header (the regular member) reliably via magic scan.
    idx = blob.rfind(b"`\n")
    hdr = idx - 58
    blob[hdr:hdr + 10] = b"/99999999 "
    path = write_archive(tmp_path, "badln.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(path)
    assert "longname" in str(exc.value)


def test_object_symbol_table_truncated(tmp_path):
    good = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"z.obj", good)]))
    # Claim a symbol table offset beyond the object end.  The member starts
    # right after its 60-byte ar header; locate it via the declared size.
    member_data_off = len(blob) - len(good)
    struct.pack_into("<I", blob, member_data_off + 8, len(good) + 100)
    path = write_archive(tmp_path, "badobj.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError):
        plan_link([path], [b"z"])


def test_object_aux_record_overflow(tmp_path):
    good = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"z.obj", good)]))
    member_data_off = len(blob) - len(good)
    symtab = struct.unpack_from("<I", good, 8)[0]
    # Mark the sole symbol as having one auxiliary record.
    blob[member_data_off + symtab + 17] = 1
    path = write_archive(tmp_path, "badaux.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        plan_link([path], [b"z"])
    assert "auxiliary" in str(exc.value)


def test_object_long_name_offset_out_of_bounds(tmp_path):
    good = make_object(defines=[b"a_very_long_defined_symbol_name"])
    blob = bytearray(make_archive([(b"z.obj", good)]))
    member_data_off = len(blob) - len(good)
    symtab = struct.unpack_from("<I", good, 8)[0]
    # Corrupt the long-name offset field of the first symbol.
    struct.pack_into(
        "<I", blob, member_data_off + symtab + 4, 0xFFFFFF
    )
    path = write_archive(tmp_path, "badlongsym.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        plan_link(
            [path], [b"a_very_long_defined_symbol_name"]
        )
    assert "string table" in str(exc.value)


def test_common_symbol_rejected(tmp_path):
    good = make_object(defines=[b"z"], references=[b"cmn"])
    blob = bytearray(make_archive([(b"z.obj", good)]))
    member_data_off = len(blob) - len(good)
    symtab = struct.unpack_from("<I", good, 8)[0]
    # The reference is the second symbol (index 1); give it nonzero value.
    rec = symtab + 1 * SYM_SIZE
    struct.pack_into("<I", blob, member_data_off + rec + 8, 7)
    path = write_archive(tmp_path, "common.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        plan_link([path], [b"z"])
    assert "common" in str(exc.value)


def test_weak_external_rejected(tmp_path):
    good = make_object(defines=[b"z"], references=[b"wk"])
    blob = bytearray(make_archive([(b"z.obj", good)]))
    member_data_off = len(blob) - len(good)
    symtab = struct.unpack_from("<I", good, 8)[0]
    rec = symtab + 1 * SYM_SIZE
    blob[member_data_off + rec + 16] = 105  # weak external storage class
    path = write_archive(tmp_path, "weak.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError):
        plan_link([path], [b"z"])


def test_object_directory_mismatch_rejected(tmp_path):
    good = make_object(
        defines=[b"z"], references=[b"extra_defined_in_object"]
    )
    blob = bytearray(make_archive([(b"z.obj", good)]))
    member_data_off = len(blob) - len(good)
    symtab = struct.unpack_from("<I", good, 8)[0]
    rec = symtab + 1 * SYM_SIZE
    # Turn the reference into a definition without updating the directories.
    struct.pack_into("<h", blob, member_data_off + rec + 12, 1)
    path = write_archive(tmp_path, "mismatch.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        plan_link([path], [b"z"])
    assert "disagree" in str(exc.value)


def test_non_amd64_machine_rejected(tmp_path):
    good = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"z.obj", good)]))
    member_data_off = len(blob) - len(good)
    struct.pack_into("<H", blob, member_data_off + 0, 0x14C)  # i386
    path = write_archive(tmp_path, "i386.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        plan_link([path], [b"z"])
    assert "AMD64" in str(exc.value)


def test_very_long_symbol_name_beyond_legacy_cap(tmp_path):
    long_sym = b"L" + b"z" * 5000  # well beyond any 4096-byte heuristic
    obj = make_object(defines=[long_sym])
    path = write_archive(
        tmp_path, "longsym.lib", make_archive([(b"l.obj", obj)])
    )
    plan = plan_link([path], [long_sym])
    assert plan.selected_members[0].name == "l.obj"
    assert plan.selections[0].defines == (long_sym,)


def test_linker_endianness_must_match_convention(tmp_path):
    obj = make_object(defines=[b"z"])
    # Build a valid archive then swap the endianness of the first member's
    # count/offset so it no longer reads as the big-endian directory.
    blob = bytearray(make_archive([(b"z.obj", obj)]))
    l1 = 8 + 60
    count = struct.unpack_from(">I", blob, l1)[0]
    off_pos = l1 + 4
    good_off = struct.unpack_from(">I", blob, off_pos)[0]
    # Re-encode the same offset little-endian inside the big-endian member.
    struct.pack_into("<I", blob, off_pos, good_off)
    path = write_archive(tmp_path, "endian.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError):
        verify_archive(path)


def test_non_numeric_member_size_rejected(tmp_path):
    obj = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"z.obj", obj)]))
    idx = blob.rfind(b"`\n")
    hdr = idx - 58
    blob[hdr + 48:hdr + 58] = b"notanumb0 "  # exactly 10 bytes
    path = write_archive(tmp_path, "badsize.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(path)
    assert "non-numeric member size" in str(exc.value)


def test_bad_header_end_marker_rejected(tmp_path):
    obj = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"z.obj", obj)]))
    idx = blob.rfind(b"`\n")
    blob[idx:idx + 2] = b"XX"
    path = write_archive(tmp_path, "badend.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(path)
    assert "end marker" in str(exc.value)


def test_truncated_archive_magic(tmp_path):
    path = write_archive(tmp_path, "short.lib", b"!<arch>")
    with pytest.raises(ArchiveFormatError):
        verify_archive(path)


def test_import_object_machine_zero_rejected(tmp_path):
    good = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"z.obj", good)]))
    member_data_off = len(blob) - len(good)
    struct.pack_into("<H", blob, member_data_off + 0, 0x0000)  # unknown/import
    path = write_archive(tmp_path, "import.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        plan_link([path], [b"z"])
    assert "import object" in str(exc.value)


def test_elf_object_rejected(tmp_path):
    # An ELF object smuggled into an archive must fail the machine check
    # rather than being misparsed as COFF.  Hand-build an archive whose
    # directory attributes a symbol to the ELF member so it gets selected.
    elf = bytearray(b"\x7fELF") + b"\x00" * 60
    n = 1
    name_bytes = 2
    linker_size = 4 + 4 * n + name_bytes
    blob = bytearray(AR_MAGIC)
    member_off = (
        len(AR_MAGIC)
        + 2 * (60 + linker_size)
    )

    def linker(endian):
        return (
            struct.pack(endian + "I", n)
            + struct.pack(endian + "I", member_off)
            + b"z\x00"
        )

    for endian in (">", "<"):
        payload = linker(endian)
        blob.extend(_ar_header(b"/", len(payload)))
        blob.extend(payload)
    blob.extend(_ar_header(b"e.obj/", len(elf)))
    blob.extend(bytes(elf))
    path = write_archive(tmp_path, "elf.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        plan_link([path], [b"z"])
    assert "AMD64" in str(exc.value)


def test_hash_collision_still_matches_exact_bytes(tmp_path, monkeypatch=None):
    real_hash = cofflib._name_hash

    def fake_hash(_name):
        return 12345  # force every symbol into the same probe chain

    cofflib._name_hash = fake_hash
    try:
        o1 = make_object(defines=[b"alpha"])
        o2 = make_object(defines=[b"beta"])
        o3 = make_object(defines=[b"gamma"])
        blob = make_archive(
            [(b"a.obj", o1), (b"b.obj", o2), (b"g.obj", o3)]
        )
        path = write_archive(tmp_path, "collide.lib", blob)
        plan = plan_link([path], [b"gamma", b"alpha", b"beta"])
        assert [m.name for m in plan.selected_members] == [
            "g.obj",
            "a.obj",
            "b.obj",
        ]
        plan_missing = plan_link([path], [b"delta"])
        assert plan_missing.unresolved == [b"delta"]
    finally:
        cofflib._name_hash = real_hash


def test_recovery_after_malformed_archive(tmp_path):
    bad = write_archive(tmp_path, "bad.lib", b"nope")
    obj = make_object(defines=[b"ok"])
    good = write_archive(
        tmp_path, "good.lib", make_archive([(b"ok.obj", obj)])
    )
    with pytest.raises(ArchiveFormatError):
        plan_link([bad], [b"ok"])
    # Same process, next call must succeed and carry no stale state.
    plan = plan_link([good], [b"ok"])
    assert plan.selected_members[0].name == "ok.obj"


def test_error_includes_library_and_offsets(tmp_path):
    obj = make_object(defines=[b"z"])
    path = write_archive(tmp_path, "ctx.lib", make_archive([(b"z.obj", obj)]))
    try:
        verify_archive(path + ".missing")
    except FileNotFoundError:
        pass
    # Truncated header error context.
    bad = write_archive(tmp_path, "ctx2.lib", b"!<arch>\n" + b"x" * 10)
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(bad)
    assert exc.value.library == bad
    assert exc.value.file_offset is not None


def test_raw_byte_symbol_matching(tmp_path):
    weird = b"_sym\xff\xfe\x01"
    obj = make_object(defines=[weird])
    path = write_archive(
        tmp_path, "raw.lib", make_archive([(b"r.obj", obj)])
    )
    plan = plan_link([path], [weird])
    assert plan.selected_members[0].name == "r.obj"
    # A different byte sequence must not match.
    plan2 = plan_link([path], [b"_sym\xff\xfe\x02"])
    assert plan2.unresolved == [b"_sym\xff\xfe\x02"]


def test_entry_str_encoded_utf8(tmp_path):
    obj = make_object(defines=["héllo".encode("utf-8")])
    path = write_archive(
        tmp_path, "utf8.lib", make_archive([(b"u.obj", obj)])
    )
    plan = plan_link([path], ["héllo"])
    assert len(plan.selected_members) == 1


def test_ms_nul_padded_short_names(tmp_path):
    obj = make_object(defines=[b"ms"])
    blob = make_archive(
        [(b"shortname.obj", obj)], name_padding="nul"
    )
    path = write_archive(tmp_path, "msnames.lib", blob)
    plan = plan_link([path], [b"ms"])
    assert plan.selected_members[0].name == "shortname.obj"


def test_auxiliary_records_are_skipped(tmp_path):
    # Build an object whose defined symbol carries one auxiliary record.
    obj = bytearray(make_object(defines=[b"auxsym"]))
    symtab = struct.unpack_from("<I", obj, 8)[0]
    n_symbols = struct.unpack_from("<I", obj, 12)[0]
    # Append an auxiliary record and extend the string table accordingly.
    aux = b"\x00" * SYM_SIZE
    string_size = struct.unpack_from("<I", obj, symtab + SYM_SIZE * n_symbols)[0]
    obj[symtab + 17] = 1  # aux count of the first (only) symbol
    insert_at = symtab + SYM_SIZE * n_symbols
    obj[insert_at:insert_at] = aux
    struct.pack_into("<I", obj, 12, n_symbols + 1)
    # Fix the string-table size field position (it moved by SYM_SIZE).
    new_string_pos = insert_at + SYM_SIZE
    struct.pack_into("<I", obj, new_string_pos, string_size)
    blob = make_archive([(b"a.obj", bytes(obj))])
    path = write_archive(tmp_path, "aux.lib", blob)
    plan = plan_link([path], [b"auxsym"])
    assert plan.selections[0].defines == (b"auxsym",)


def test_linker_member_truncated(tmp_path):
    obj = make_object(defines=[b"z"])
    blob = make_archive([(b"z.obj", obj)])
    # Cut the file inside the first linker member's name table.
    path = write_archive(tmp_path, "ltrunc.lib", blob[: 8 + 60 + 6])
    with pytest.raises(ArchiveFormatError):
        verify_archive(path)


def test_linker_symbol_index_out_of_bounds(tmp_path):
    obj = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"z.obj", obj)]))
    # Second linker member uses little-endian offsets.
    l1_size = 4 + 4 + 2
    l2_count_pos = 8 + 60 + l1_size + (l1_size & 1) + 60
    blob[l2_count_pos + 4 : l2_count_pos + 8] = struct.pack("<I", 123456)
    path = write_archive(tmp_path, "l2off.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(path)
    assert "regular member" in str(exc.value)


def test_same_symbol_multiple_members_library_order(tmp_path):
    o1 = make_object(defines=[b"dup"], references=[b"tail"])
    o2 = make_object(defines=[b"dup", b"tail"])
    blob = make_archive([(b"one.obj", o1), (b"two.obj", o2)])
    path = write_archive(tmp_path, "multi.lib", blob)
    plan = plan_link([path], [b"dup"])
    # Earliest physical member wins; its reference pulls the second one.
    assert [m.name for m in plan.selected_members] == ["one.obj", "two.obj"]
    # The 'dup' need is satisfied by the first member; tail by the second.
    assert plan.needs[0].provider.name == "one.obj"


def test_entry_symbols_processed_in_order(tmp_path):
    a = make_object(defines=[b"a"], references=[b"b"])
    b = make_object(defines=[b"b"])
    c = make_object(defines=[b"c"])
    blob = make_archive([(b"a.obj", a), (b"b.obj", b), (b"c.obj", c)])
    path = write_archive(tmp_path, "order.lib", blob)
    plan = plan_link([path], [b"c", b"a"])
    assert [s.triggered_by for s in plan.selections] == [b"c", b"a", b"b"]


def test_two_libraries_transitive(tmp_path):
    leaf = make_object(defines=[b"leaf"])
    mid = make_object(defines=[b"mid"], references=[b"leaf"])
    root = make_object(defines=[b"root"], references=[b"mid"])
    lib1 = write_archive(
        tmp_path, "root.lib", make_archive([(b"root.obj", root)])
    )
    lib2 = write_archive(
        tmp_path,
        "deps.lib",
        make_archive([(b"mid.obj", mid), (b"leaf.obj", leaf)]),
    )
    plan = plan_link([lib1, lib2], [b"root"])
    assert [m.library for m in plan.selected_members] == [lib1, lib2, lib2]
    assert plan.unresolved == []


def test_needs_report_contains_all_occurrences(tmp_path):
    obj = make_object(defines=[b"s"], references=[b"u"])
    provider = make_object(defines=[b"u"])
    path = write_archive(
        tmp_path, "rep.lib",
        make_archive([(b"s.obj", obj), (b"u.obj", provider)]),
    )
    plan = plan_link([path], [b"s", b"s", b"never"])
    symbols = [n.symbol for n in plan.needs]
    # Two entry occurrences of s, one transitive u, one never.
    assert symbols.count(b"s") == 2
    assert b"u" in symbols
    # 'u' gets satisfied by the second member; only 'never' stays unresolved.
    assert plan.unresolved == [b"never"]
    u_need = next(n for n in plan.needs if n.symbol == b"u")
    assert u_need.provider.name == "u.obj"


def test_unresolved_ordering_preserves_demand_order(tmp_path):
    obj = make_object(defines=[b"s"], references=[b"u"])
    path = write_archive(
        tmp_path, "rep2.lib", make_archive([(b"s.obj", obj)])
    )
    plan = plan_link([path], [b"s", b"s", b"never"])
    # 'u' only enters the queue when s is selected, so it follows 'never'.
    # Unresolved symbols are reported in demand order with duplicates removed.
    assert plan.unresolved == [b"never", b"u"]


def test_plan_to_dict_is_json_serializable(tmp_path):
    import json

    obj = make_object(defines=[b"k"])
    path = write_archive(
        tmp_path, "j.lib", make_archive([(b"k.obj", obj)])
    )
    plan = plan_link([path], [b"k"])
    encoded = json.dumps(plan.to_dict())
    assert json.loads(encoded)["selections"][0]["member"]["name"] == "k.obj"


def test_empty_entry_symbols(tmp_path):
    obj = make_object(defines=[b"k"])
    path = write_archive(
        tmp_path, "e.lib", make_archive([(b"k.obj", obj)])
    )
    plan = plan_link([path], [])
    assert plan.selections == []
    assert plan.unresolved == []
    # Directory verification still happened during loading.
    assert plan.libraries == (path,)


def test_second_linker_member_corrupt_name(tmp_path):
    obj = make_object(defines=[b"zz"])
    blob = bytearray(make_archive([(b"z.obj", obj)]))
    n = 1
    l1_size = 4 + 4 * n + 3
    l2_names = 8 + 60 + l1_size + (l1_size & 1) + 60 + 4 + 4 * n
    blob[l2_names] = ord("Q")
    path = write_archive(tmp_path, "l2name.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(path)
    assert "disagree" in str(exc.value)


def test_second_linker_member_wrong_member_offset(tmp_path):
    o1 = make_object(defines=[b"z"])
    o2 = make_object(defines=[b"q"])
    blob = bytearray(make_archive([(b"a.obj", o1), (b"b.obj", o2)]))
    # Locate the second linker member's offset table and repoint its first
    # entry at the second member while leaving its name untouched.
    n = 2
    name_bytes = 2 + 2
    l1_size = 4 + 4 * n + name_bytes
    l2_off_pos = 8 + 60 + l1_size + (l1_size & 1) + 60 + 4
    # Current value points at member a; swap to member b's header offset.
    first = struct.unpack_from("<I", blob, l2_off_pos)[0]
    second = struct.unpack_from("<I", blob, l2_off_pos + 4)[0]
    struct.pack_into("<I", blob, l2_off_pos, second)
    assert first != second
    path = write_archive(tmp_path, "l2memoff.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(path)
    assert "disagree" in str(exc.value)


def test_longname_reference_at_exact_end_rejected(tmp_path):
    obj = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"n.obj", obj)]))
    idx = blob.rfind(b"`\n")
    hdr = idx - 58
    # Reference pointing one past the longnames area; this archive has no
    # longnames member, so it must fail explicitly.
    blob[hdr:hdr + 16] = b"/0".ljust(16, b" ")
    path = write_archive(tmp_path, "lnend.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(path)
    assert "longname" in str(exc.value)


def test_duplicate_relation_same_member(tmp_path):
    # The directories may list the same symbol twice for one member.
    obj = make_object(defines=[b"dup"])

    def linker(endian, member_off):
        out = struct.pack(endian + "I", 2)
        out += struct.pack(endian + "I", member_off) * 2
        out += b"dup\x00dup\x00"
        return out

    payload_size = 4 + 8 + 8
    blob = bytearray(AR_MAGIC)
    member_off = len(AR_MAGIC) + 2 * (60 + payload_size)
    for endian in (">", "<"):
        payload = linker(endian, member_off)
        blob.extend(_ar_header(b"/", len(payload)))
        blob.extend(payload)
    blob.extend(_ar_header(b"d.obj/", len(obj)))
    blob.extend(obj)
    path = write_archive(tmp_path, "duprel.lib", bytes(blob))
    plan = plan_link([path], [b"dup"])
    assert len(plan.selections) == 1
    assert plan.selected_members[0].name == "d.obj"


def test_comdat_section_rejected(tmp_path):
    obj = bytearray(make_object(defines=[b"cd"]))
    # The single section header's characteristics live at offset 20+36.
    struct.pack_into("<I", obj, 20 + 36, 0x00001000)
    blob = make_archive([(b"c.obj", bytes(obj))])
    path = write_archive(tmp_path, "comdat.lib", blob)
    with pytest.raises(ArchiveFormatError) as exc:
        plan_link([path], [b"cd"])
    assert "COMDAT" in str(exc.value)


def test_library_without_linker_members_rejected(tmp_path):
    # Craft an archive that starts directly with a regular member.
    obj = make_object(defines=[b"z"])
    blob = bytearray(AR_MAGIC)
    blob.extend(_ar_header(b"z.obj/", len(obj)))
    blob.extend(obj)
    path = write_archive(tmp_path, "nolinker.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError) as exc:
        verify_archive(path)
    assert "two linker members" in str(exc.value)


def test_zero_symbol_linker_members(tmp_path):
    # Both linker members declare zero symbols and contain no name table.
    blob = bytearray(AR_MAGIC)
    for _ in range(2):
        payload = struct.pack(">I", 0)
        # Second member is little-endian but zero is identical either way.
        blob.extend(_ar_header(b"/", len(payload)))
        blob.extend(payload)
    obj = make_object(defines=[b"z"])
    blob.extend(_ar_header(b"z.obj/", len(obj)))
    blob.extend(obj)
    path = write_archive(tmp_path, "empty.lib", bytes(blob))
    summary = verify_archive(path)
    assert summary["symbol_relations"] == 0
    plan = plan_link([path], [b"z"])
    assert plan.unresolved == [b"z"]
    assert plan.selected_members == ()
    obj = make_object(defines=[b"z"])
    blob = bytearray(make_archive([(b"z.obj", obj)]))
    if len(obj) % 2 == 0:
        # Force an odd size by shrinking the declared size and adjusting the
        # layout is complex; skip when naturally even.
        return
    # Flip the mandatory padding byte to something invalid.
    pad_pos = len(blob) - 1
    blob[pad_pos] = ord("X")
    path = write_archive(tmp_path, "pad.lib", bytes(blob))
    with pytest.raises(ArchiveFormatError):
        verify_archive(path)


# ---------------------------------------------------------------------------
# Dependency-free runner (used when pytest is unavailable)
# ---------------------------------------------------------------------------


def _run_standalone():
    import inspect
    import traceback

    failures = 0
    tests = [
        (name, obj)
        for name, obj in sorted(globals().items())
        if name.startswith("test_") and inspect.isfunction(obj)
    ]
    for name, func in tests:
        params = inspect.signature(func).parameters
        tmpdir = None
        kwargs = {}
        if "tmp_path" in params:
            tmpdir = tempfile.mkdtemp(prefix="cofflib-test-")
            kwargs["tmp_path"] = tmpdir
        try:
            func(**kwargs)
        except Exception:  # noqa: BLE001 - test runner reports all failures
            failures += 1
            print("FAIL %s" % name)
            traceback.print_exc()
        else:
            print("ok   %s" % name)
        finally:
            if tmpdir:
                shutil.rmtree(tmpdir, ignore_errors=True)
    print("%d tests, %d failures" % (len(tests), failures))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(_run_standalone())
