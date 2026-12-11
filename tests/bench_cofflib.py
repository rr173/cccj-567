"""Memory and behavior benchmark for cofflib against large synthetic libs.

Builds two libraries whose linker members together hold roughly the target
number of distinct symbol relations with long average symbol names, then
runs plan_link with a handful of entry symbols and reports the RSS
high-water-mark delta measured from just before opening the inputs.
"""

import argparse
import os
import resource
import struct
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import cofflib

AR_MAGIC = b"!<arch>\n"
SECTION_HDR = 40
SYM_SIZE = 18


def ar_header(name, size):
    return (
        name.ljust(16, b" ")
        + b"0".ljust(12, b" ")
        + b"0".ljust(6, b" ")
        + b"0".ljust(6, b" ")
        + b"100644".ljust(8, b" ")
        + str(size).encode().ljust(10, b" ")
        + b"`\n"
    )


def generic_name(index, name_len):
    base = b"sym_%010d_" % index
    return base + b"x" * (name_len - len(base))


def build_object(defines, references=()):
    n_sections = max(1, len(defines))
    symtab = 20 + SECTION_HDR * n_sections
    string_blob = bytearray(b"\x00\x00\x00\x00")
    offsets = {}

    def field(name):
        if len(name) <= 8:
            return name.ljust(8, b"\x00")
        if name not in offsets:
            offsets[name] = len(string_blob)
            string_blob.extend(name + b"\x00")
        return b"\x00\x00\x00\x00" + struct.pack("<I", offsets[name])

    records = bytearray()
    for i, name in enumerate(defines):
        records.extend(
            field(name)
            + struct.pack("<I", 0)
            + struct.pack("<h", i + 1)
            + struct.pack("<H", 0x20)
            + bytes([2, 0])
        )
    for name in references:
        records.extend(
            field(name)
            + struct.pack("<I", 0)
            + struct.pack("<h", 0)
            + struct.pack("<H", 0x20)
            + bytes([2, 0])
        )
    n_symbols = len(defines) + len(references)
    struct.pack_into("<I", string_blob, 0, len(string_blob))
    header = struct.pack(
        "<HHIIIHH", 0x8664, n_sections, 0, symtab, n_symbols, 0, 0
    )
    sections = b"\x00" * (SECTION_HDR * n_sections)
    return header + sections + bytes(records) + bytes(string_blob)


def build_library(path, relations, members_n, name_len, member_specs):
    """Stream a large library without materializing all names in memory.

    member_specs: {member_index: (name_bytes, references)} for the handful of
        members the plan will actually select.  Each special member holds
        exactly one directory relation and its object defines that symbol;
        other members each carry a block of generic (never-decoded) relations.
    """
    special_members = dict(member_specs)

    # Layout: generic relations are spread over the non-special members; the
    # special members each contribute exactly one relation.
    generic_total = relations - len(special_members)
    generic_members = [
        mi for mi in range(members_n) if mi not in special_members
    ]
    base = generic_total // len(generic_members)
    extra = generic_total % len(generic_members)
    generic_count = {
        mi: base + (1 if j < extra else 0)
        for j, mi in enumerate(generic_members)
    }

    # Symbol-index range occupied by each member.
    member_symbols = {}
    sym_idx = 0
    special_index_by_member = {}
    for mi in range(members_n):
        if mi in special_members:
            member_symbols[mi] = (sym_idx, sym_idx + 1)
            special_index_by_member[mi] = sym_idx
            sym_idx += 1
        else:
            count = generic_count[mi]
            member_symbols[mi] = (sym_idx, sym_idx + count)
            sym_idx += count
    assert sym_idx == relations

    name_blob_size = relations * (name_len + 1)
    linker_payload = 4 + 4 * relations + name_blob_size

    cursor = len(AR_MAGIC)
    for _ in range(2):
        cursor += 60 + linker_payload + (linker_payload & 1)

    member_headers = []
    bodies = []
    for mi in range(members_n):
        if mi in special_members:
            name, refs = special_members[mi]
            body = build_object([name], list(refs))
        else:
            body = build_object([b"dummy_%d" % mi])
        bodies.append(body)
        member_headers.append(cursor)
        cursor += 60 + len(body) + (len(body) & 1)

    # Map each special symbol index to its name.
    special_name_by_index = {
        member_symbols[mi][0]: name for mi, (name, _refs) in special_members.items()
    }

    with open(path, "wb") as fh:
        fh.write(AR_MAGIC)

        def write_linker(endian):
            fh.write(ar_header(b"/", linker_payload))
            start = fh.tell()
            fh.write(struct.pack(endian + "I", relations))
            offset_table = bytearray()
            for mi in range(members_n):
                lo, hi = member_symbols[mi]
                offset_table.extend(
                    struct.pack(endian + "I", member_headers[mi]) * (hi - lo)
                )
            assert len(offset_table) == 4 * relations
            fh.write(bytes(offset_table))
            for sym in range(relations):
                name = special_name_by_index.get(
                    sym
                ) or generic_name(sym, name_len)
                assert len(name) == name_len
                fh.write(name + b"\x00")
            assert fh.tell() - start == linker_payload
            if linker_payload & 1:
                fh.write(b"\n")

        write_linker(">")
        write_linker("<")

        for mi, body in enumerate(bodies):
            fh.write(ar_header(b"m%08d.obj/" % mi, len(body)))
            fh.write(body)
            if len(body) & 1:
                fh.write(b"\n")

    return special_index_by_member


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--relations", type=int, default=1_500_000)
    parser.add_argument("--name-len", type=int, default=96)
    parser.add_argument("--members", type=int, default=20_000)
    parser.add_argument("--budget-mib", type=int, default=96)
    args = parser.parse_args()

    workdir = tempfile.mkdtemp(prefix="cofflib-bench-")
    half = args.relations // 2
    paths = [
        os.path.join(workdir, "big1.lib"),
        os.path.join(workdir, "big2.lib"),
    ]

    entry1 = generic_name(12345, args.name_len)
    entry2 = generic_name(half + 77, args.name_len)
    transitive = b"transitive_dep_symbol_" + b"y" * (
        args.name_len - len(b"transitive_dep_symbol_")
    )

    # Library 1: entry1 in member 7, which references transitive (defined in
    # library 2).  Pick indices that fall in the right members.
    t0 = time.time()
    build_library(
        paths[0], half, args.members, args.name_len,
        {7: (entry1, [transitive])},
    )
    build_library(
        paths[1], half, args.members, args.name_len,
        {3: (entry2, []), 11: (transitive, [])},
    )
    print("built in %.1fs" % (time.time() - t0))
    for p in paths:
        print("  %s: %.1f MiB" % (p, os.path.getsize(p) / 2 ** 20))

    rss_before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    t0 = time.time()
    plan = cofflib.plan_link(
        paths, [entry1, entry2, b"totally_missing"]
    )
    rss_after = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    elapsed = time.time() - t0

    delta_kib = rss_after - rss_before
    print("plan elapsed: %.1fs" % elapsed)
    print(
        "RSS HWM delta: %.2f MiB (budget %d MiB)"
        % (delta_kib / 1024, args.budget_mib)
    )
    print("selections: %d" % len(plan.selections))
    for sel in plan.selections:
        print(
            "  #%d %s %s triggers=%s"
            % (
                sel.order,
                os.path.basename(sel.member.library),
                sel.member.name,
                sel.triggered_by[:24],
            )
        )
    print("unresolved:", plan.unresolved)
    assert len(plan.selections) <= 20
    assert plan.unresolved == [b"totally_missing"]
    assert delta_kib / 1024 <= args.budget_mib, "MEMORY BUDGET EXCEEDED"
    print("OK")


if __name__ == "__main__":
    main()
