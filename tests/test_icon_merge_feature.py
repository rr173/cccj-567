"""Self-contained tests for the icon resource merge feature.

Runs under both ``pytest`` and ``python tests/test_icon_merge_feature.py``.
The PE/DLL fixture builder here is intentionally small and hand-rolled so the
tests do not depend on the encrypted test corpus or on Windows tools.
"""

from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

# Allow `import icon_merge` / `import pefile` when launched directly.
_WORKSPACE = Path(__file__).resolve().parent.parent
if str(_WORKSPACE) not in sys.path:
    sys.path.insert(0, str(_WORKSPACE))

import icon_merge as im  # noqa: E402

try:
    import pefile  # noqa: E402
    _HAS_PEFILE = True
except Exception:  # pragma: no cover - pefile ships in the repo root
    _HAS_PEFILE = False


# ---------------------------------------------------------------------------
# Minimal PE32 resource-DLL builder (canonical resource offset convention)
# ---------------------------------------------------------------------------

FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000
RSRC_RVA = 0x1000
RSRC_RAW = 0x200


def _align_up(value: int, alignment: int) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def make_dib(width: int, height: int, seed: int = 0, *, truncate: int | None = None) -> bytes:
    xor_stride = ((width * 32 + 31) // 32) * 4
    and_stride = ((width + 31) // 32) * 4
    xor = bytes((x * 3 + y * 5 + seed + (x ^ y)) & 0xFF
                for y in range(height) for x in range(xor_stride))[: xor_stride * height]
    mask = bytes(((x + y + seed) & 0xFF) for y in range(height)
                 for x in range(and_stride))[: and_stride * height]
    header = struct.pack(
        "<IiiHHIIiiII", 40, width, height * 2, 1, 32, 0, 0, 0, 0, 0, 0,
    )
    blob = header + xor + mask
    return blob[:truncate] if truncate is not None else blob


def make_group(entries: list[dict], *, count_override: int | None = None,
               truncate: int | None = None, bad_lengths: dict[int, int] | None = None) -> bytes:
    count = count_override if count_override is not None else len(entries)
    out = struct.pack("<HHH", 0, 1, count)
    for i, e in enumerate(entries):
        size = bad_lengths.get(i, e["bytes_in_res"]) if bad_lengths else e["bytes_in_res"]
        out += struct.pack(
            "<BBBBHHIH",
            0 if e["width"] >= 256 else e["width"],
            0 if e["height"] >= 256 else e["height"],
            0, 0, e.get("planes", 1), 32, size, e["nid"],
        )
    return out[:truncate] if truncate is not None else out


class _TreeBuilder:
    def __init__(self) -> None:
        self.buf = bytearray()
        self.leaf_records: list[tuple[int, int, int]] = []  # lang-field pos, lang, data

    def emit(self, data: bytes) -> int:
        pos = len(self.buf)
        self.buf.extend(data)
        return pos

    def build(self, tree: list[tuple[int, list[tuple[int, list[tuple[int, bytes]]]]]]) -> bytes:
        """tree: [(rtype, [(rid, [(lang, data), ...]), ...]), ...]."""
        rtypes = [rt for rt, _ in tree]
        self.emit(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(rtypes)))
        root_fields = [self.emit(struct.pack("<II", rt, 0)) + 4 for rt in rtypes]

        type_dir_pos: dict[int, int] = {}
        type_fields: list[tuple[int, int, int]] = []
        for rt, ids in tree:
            type_dir_pos[rt] = self.emit(
                struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(ids)))
            for rid, _leaves in ids:
                type_fields.append((rt, rid, self.emit(struct.pack("<II", rid, 0)) + 4))

        id_dir_pos: dict[tuple[int, int], int] = {}
        lang_fields: list[tuple[int, int, int, int]] = []
        for rt, ids in tree:
            for rid, leaves in ids:
                id_dir_pos[(rt, rid)] = self.emit(
                    struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(leaves)))
                for lang, _data in leaves:
                    lang_fields.append(
                        (rt, rid, lang, self.emit(struct.pack("<II", lang, 0)) + 4))

        for fp, rt in zip(root_fields, rtypes):
            struct.pack_into("<I", self.buf, fp, 0x80000000 | type_dir_pos[rt])
        for rt, rid, fp in type_fields:
            struct.pack_into("<I", self.buf, fp, 0x80000000 | id_dir_pos[(rt, rid)])

        if len(self.buf) % 4:
            self.buf.extend(b"\0" * (4 - len(self.buf) % 4))
        de_positions: list[tuple[int, int, int, int]] = []
        leaf_data: list[bytes] = []
        for rt, rid, lang, fp in lang_fields:
            dep = len(self.buf)
            self.buf.extend(b"\0" * 16)
            de_positions.append((rt, rid, lang, dep))
            struct.pack_into("<I", self.buf, fp, dep)
            leaf = dict(
                (l, d) for r, ids in tree if r == rt for i, ls in ids if i == rid
                for l, d in ls
            )[lang]
            leaf_data.append(leaf)

        blob_offsets: list[int] = []
        for data in leaf_data:
            if len(self.buf) % 4:
                self.buf.extend(b"\0" * (4 - len(self.buf) % 4))
            blob_offsets.append(len(self.buf))
            self.buf.extend(data)

        for (rt, rid, lang, dep), data, boff in zip(de_positions, leaf_data, blob_offsets):
            struct.pack_into("<IIII", self.buf, dep, RSRC_RVA + boff, len(data), 0, 0)
        return bytes(self.buf)


def build_dll(path: Path, tree) -> Path:
    blob = _TreeBuilder().build(tree)
    raw_size = _align_up(len(blob), FILE_ALIGN)
    size_of_image = RSRC_RVA + _align_up(len(blob), SECT_ALIGN)
    headers = bytearray(FILE_ALIGN)
    headers[0:2] = b"MZ"
    struct.pack_into("<I", headers, 0x3C, 0x80)
    headers[0x80:0x84] = b"PE\0\0"
    headers[0x84:0x98] = struct.pack(
        "<HHIIIHH", 0x14C, 1, 0, 0, 0, 0xE0, 0x2102)
    opt = (
        struct.pack("<H", 0x10B) + struct.pack("<BB", 14, 0)
        + struct.pack("<I", 0) + struct.pack("<I", raw_size) + struct.pack("<I", 0)
        + struct.pack("<I", 0) + struct.pack("<II", RSRC_RVA, RSRC_RVA)
        + struct.pack("<I", 0x10000000)
        + struct.pack("<II", SECT_ALIGN, FILE_ALIGN)
        + struct.pack("<HHHHHH", 6, 0, 0, 0, 6, 0)
        + struct.pack("<I", 0) + struct.pack("<I", size_of_image)
        + struct.pack("<I", FILE_ALIGN) + struct.pack("<I", 0)
        + struct.pack("<HH", 2, 0)
        + struct.pack("<IIII", 0x100000, 0x1000, 0x100000, 0x1000)
        + struct.pack("<II", 0, 16) + b"\0" * 128
    )
    res_off = 96 + 16
    opt = opt[:res_off] + struct.pack("<II", RSRC_RVA, len(blob)) + opt[res_off + 8:]
    headers[0x98:0x98 + 0xE0] = opt
    headers[0x98 + 0xE0:0x98 + 0xE0 + 40] = struct.pack(
        "<8sIIIIIIHHI", b".rsrc\0\0\0", len(blob), RSRC_RVA, raw_size, RSRC_RAW,
        0, 0, 0, 0, 0x40000040)
    path.write_bytes(bytes(headers) + blob + b"\0" * (raw_size - len(blob)))
    return path


LANG = 0x0409


class AcceptanceScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_eight_groups_budget_and_readback(self) -> None:
        big = make_dib(128, 128, seed=42)
        self.assertEqual(len(big), 67624)
        smalls = [make_dib(32, 32, seed=10 + i) for i in range(8)]

        def dll(name: str, groups: list[tuple[int, int, int]]) -> Path:
            """groups: (src_group_id, big_icon_id, small_index)."""
            g_nodes, i_nodes = [], []
            for gid, big_nid, si in groups:
                small = smalls[si]
                small_nid = 300 + si
                g_nodes.append((gid, [(LANG, make_group([
                    {"width": 128, "height": 128, "bytes_in_res": len(big), "nid": big_nid},
                    {"width": 32, "height": 32, "bytes_in_res": len(small), "nid": small_nid},
                ]))]))
                i_nodes.append((big_nid, [(LANG, big)]))
                i_nodes.append((small_nid, [(LANG, small)]))
            return build_dll(self.root / name, [
                (im.RT_GROUP_ICON, g_nodes), (im.RT_ICON, i_nodes)])

        d1 = dll("a.dll", [(1, 7, 0)])
        d2 = dll("b.dll", [(5, 42, 1), (6, 42, 2)])
        d3 = dll("c.dll", [(11, 100, 3), (12, 101, 4), (13, 102, 5)])
        d4 = dll("d.dll", [(20, 5, 6), (21, 5, 7)])

        plan = [
            (d1, 1, 101, [big, smalls[0]]),
            (d2, 5, 102, [big, smalls[1]]),
            (d2, 6, 103, [big, smalls[2]]),
            (d3, 11, 104, [big, smalls[3]]),
            (d3, 12, 105, [big, smalls[4]]),
            (d3, 13, 106, [big, smalls[5]]),
            (d4, 20, 107, [big, smalls[6]]),
            (d4, 21, 108, [big, smalls[7]]),
        ]
        target = self.root / "merged.dll"
        result = im.merge_icon_groups(
            str(target),
            [im.IconGroupSelection(str(p), g, LANG, t) for p, g, t, _ in plan],
        )
        self.assertLessEqual(target.stat().st_size, 160 * 1024)
        self.assertEqual(result.file_size, target.stat().st_size)
        self.assertEqual(result.icon_resource_count, 9)  # shared big + 8 smalls
        self.assertEqual(result.group_resource_count, 8)

        # My own reader agrees.
        for _p, _g, tgt, expected in plan:
            info = im.read_icon_group(str(target), tgt, LANG)
            self.assertEqual([i.width for i in info.images], [128, 32])
            self.assertEqual([i.height for i in info.images], [128, 32])
            self.assertEqual([i.bit_count for i in info.images], [32, 32])
            self.assertEqual([i.data for i in info.images], expected)

        if _HAS_PEFILE:
            pe = pefile.PE(str(target))
            types = {e.id: e for e in pe.DIRECTORY_ENTRY_RESOURCE.entries if e.id is not None}
            gmap = {e.id: e for e in types[im.RT_GROUP_ICON].directory.entries}
            imap = {e.id: e for e in types[im.RT_ICON].directory.entries}
            self.assertEqual(sorted(gmap), [t for _p, _g, t, _e in plan])
            for _p, _g, tgt, expected in plan:
                lang_entry = [e for e in gmap[tgt].directory.entries if e.id == LANG][0]
                de = lang_entry.data.struct
                grp = pe.get_data(de.OffsetToData, de.Size)
                self.assertEqual(struct.unpack_from("<HHH", grp, 0), (0, 1, 2))
                for j in range(2):
                    w, h, _cc, _r, _planes, bpp, nbytes, nid = struct.unpack_from(
                        "<BBBBHHIH", grp, 6 + 14 * j)
                    self.assertEqual((w or 256, h or 256),
                                     (128 if j == 0 else 32, 128 if j == 0 else 32))
                    self.assertEqual(bpp, 32)
                    ide = [e for e in imap[nid].directory.entries if e.id == LANG][0].data.struct
                    raw = pe.get_data(ide.OffsetToData, ide.Size)
                    self.assertEqual((nbytes, ide.Size), (len(expected[j]), len(expected[j])))
                    self.assertEqual(raw, expected[j])


class ErrorMatrixTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.good_icon = make_dib(16, 16, seed=5)
        self.good_group = make_group([
            {"width": 16, "height": 16, "bytes_in_res": len(self.good_icon), "nid": 7}])

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _simple_dll(self, name: str, group: bytes | None = None, icon: bytes | None = None,
                    *, group_lang=LANG, icon_lang=LANG, icon_id=7, group_id=1) -> Path:
        group = self.good_group if group is None else group
        icon = self.good_icon if icon is None else icon
        tree = [
            (im.RT_GROUP_ICON, [(group_id, [(group_lang, group)])]),
            (im.RT_ICON, [(icon_id, [(icon_lang, icon)])]),
        ]
        return build_dll(self.root / name, tree)

    def _merge_expect_code(self, target: Path, selections, code: str):
        with self.assertRaises(im.IconMergeError) as ctx:
            im.merge_icon_groups(str(target), selections)
        self.assertEqual(ctx.exception.code, code, ctx.exception.message)
        return ctx.exception

    def _sel(self, path: Path, **over) -> im.IconGroupSelection:
        kw = dict(source=str(path), source_group_id=1, language=LANG, target_group_id=10)
        kw.update(over)
        return im.IconGroupSelection(**kw)

    def test_bad_pe_magic_variants(self) -> None:
        good = self._simple_dll("good.dll")

        def corrupt_mz(b: bytearray) -> None:
            b[0:2] = b"XX"

        def corrupt_pe_sig(b: bytearray) -> None:
            b[0x80:0x84] = b"XXXX"

        for name, mutate in [
            ("bad_mz.dll", corrupt_mz),
            ("bad_sig.dll", corrupt_pe_sig),
        ]:
            p = self.root / name
            data = bytearray(good.read_bytes())
            mutate(data)
            p.write_bytes(bytes(data))
            err = self._merge_expect_code(self.root / f"out_{name}.dll",
                                          [self._sel(p)], im.ERR_BAD_PE_MAGIC)
            self.assertEqual(Path(err.source_path).name, name)
        text = self.root / "text.dll"
        text.write_bytes(b"not a PE file\n" * 8)
        self._merge_expect_code(self.root / "out_text.dll",
                                [self._sel(text)], im.ERR_BAD_PE_MAGIC)

    def test_truncated_resource_directory_path(self) -> None:
        good = self._simple_dll("good.dll")
        cut = self.root / "cut_dir.dll"
        cut.write_bytes(good.read_bytes()[:0x200 + 20])
        err = self._merge_expect_code(self.root / "out.dll",
                                      [self._sel(cut)], im.ERR_RD_TRUNCATED)
        self.assertEqual(err.source_group_id, 1)
        self.assertEqual(err.language, LANG)

    def test_truncated_group_table(self) -> None:
        truncated = make_group([
            {"width": 16, "height": 16, "bytes_in_res": 1128, "nid": 7},
            {"width": 16, "height": 16, "bytes_in_res": 1128, "nid": 8},
        ], count_override=8)
        p = self._simple_dll("grp_trunc.dll", group=truncated)
        err = self._merge_expect_code(self.root / "out.dll",
                                      [self._sel(p)], im.ERR_GROUP_TABLE_TRUNCATED)
        self.assertIn("idCount=8", err.message)

    def test_same_language_icon_must_exist(self) -> None:
        p = self._simple_dll("icon_other_lang.dll", icon_lang=0x0804)
        err = self._merge_expect_code(self.root / "out.dll",
                                      [self._sel(p)], im.ERR_ICON_NOT_FOUND)
        self.assertEqual(err.icon_id, 7)
        self.assertEqual(err.language, LANG)
        self.assertIn("0x0804", err.message)

    def test_icon_out_of_file_range(self) -> None:
        good = self._simple_dll("good.dll")
        cut = self.root / "oor.dll"
        cut.write_bytes(good.read_bytes()[: len(good.read_bytes()) - 700])
        err = self._merge_expect_code(self.root / "out.dll",
                                      [self._sel(cut)], im.ERR_ICON_OUT_OF_RANGE)
        self.assertEqual(err.icon_id, 7)

    def test_dib_internal_truncation(self) -> None:
        dib = make_dib(32, 32, seed=6, truncate=500)
        grp = make_group([{"width": 32, "height": 32,
                           "bytes_in_res": len(dib), "nid": 7}])
        p = self._simple_dll("dib_cut.dll", group=grp, icon=dib)
        self._merge_expect_code(self.root / "out.dll",
                                [self._sel(p)], im.ERR_DIB_TRUNCATED)

        full = make_dib(32, 32, seed=6)
        tail_cut = full[:4200]  # cuts part of the AND mask only
        grp2 = make_group([{"width": 32, "height": 32,
                            "bytes_in_res": len(tail_cut), "nid": 7}])
        p2 = self._simple_dll("dib_mask_cut.dll", group=grp2, icon=tail_cut)
        self._merge_expect_code(self.root / "out2.dll",
                                [self._sel(p2)], im.ERR_DIB_TRUNCATED)

    def test_group_length_mismatch(self) -> None:
        icon = make_dib(32, 32, seed=6)
        grp = make_group(
            [{"width": 32, "height": 32, "bytes_in_res": len(icon), "nid": 7}],
            bad_lengths={0: 9999})
        p = self._simple_dll("lenmis.dll", group=grp, icon=icon)
        err = self._merge_expect_code(self.root / "out.dll",
                                      [self._sel(p)], im.ERR_LENGTH_MISMATCH)
        self.assertEqual(err.icon_id, 7)
        self.assertEqual(err.extra["declared_bytes"], 9999)
        self.assertEqual(err.extra["resource_size"], len(icon))

    def test_duplicate_target_and_language(self) -> None:
        p1 = self._simple_dll("a.dll")
        p2 = self._simple_dll("b.dll", group_id=2, icon_id=8)
        sels = [self._sel(p1, target_group_id=50),
                self._sel(p2, source_group_id=2, target_group_id=50)]
        err = self._merge_expect_code(self.root / "out.dll", sels, im.ERR_DUPLICATE_TARGET)
        self.assertEqual(err.selection_index, 1)
        self.assertEqual(err.extra["previous_selection_index"], 0)

    def test_too_many_selections(self) -> None:
        p = self._simple_dll("good.dll")
        sels = [self._sel(p, target_group_id=100 + i) for i in range(33)]
        self._merge_expect_code(self.root / "out.dll", sels, im.ERR_TOO_MANY)

    def test_invalid_selection_shapes(self) -> None:
        p = self._simple_dll("good.dll")
        target = self.root / "out.dll"
        target.write_bytes(b"sentinel")
        for bad in [
            {"source": str(p), "language": LANG, "target_group_id": 1},
            {"source": str(p), "source_group_id": "x", "language": LANG, "target_group_id": 1},
            (str(p), 1, LANG),
        ]:
            with self.assertRaises(im.IconMergeError) as ctx:
                im.merge_icon_groups(str(target), [bad])
            self.assertEqual(ctx.exception.code, im.ERR_INVALID_SELECTION)
            self.assertEqual(target.read_bytes(), b"sentinel")

    def test_existing_target_preserved_and_recovery(self) -> None:
        bad = self._simple_dll("bad.dll")
        data = bytearray(bad.read_bytes()); data[0:2] = b"XX"
        bad.write_bytes(bytes(data))
        good = self._simple_dll("good.dll")
        target = self.root / "keep.dll"
        target.write_bytes(b"ORIGINAL")
        self._merge_expect_code(target, [self._sel(bad)], im.ERR_BAD_PE_MAGIC)
        self.assertEqual(target.read_bytes(), b"ORIGINAL")
        self.assertEqual(list(self.root.glob(".iconmerge-*.tmp")), [])

        # Same process, next legal request works.
        result = im.merge_icon_groups(str(target), [self._sel(good, target_group_id=7)])
        self.assertTrue(target.exists())
        self.assertEqual(result.selection_count, 1)
        info = im.read_icon_group(str(target), 7, LANG)
        self.assertEqual(info.images[0].data, self.good_icon)

    def test_multiple_languages_same_target_group(self) -> None:
        en_img = make_dib(32, 32, seed=1)
        zh_img = make_dib(32, 32, seed=2)
        en_grp = make_group([{"width": 32, "height": 32,
                              "bytes_in_res": len(en_img), "nid": 7}])
        zh_grp = make_group([{"width": 32, "height": 32,
                              "bytes_in_res": len(zh_img), "nid": 8}])
        p = build_dll(self.root / "ml.dll", [
            (im.RT_GROUP_ICON, [(1, [(LANG, en_grp), (0x0804, zh_grp)])]),
            (im.RT_ICON, [(7, [(LANG, en_img)]), (8, [(0x0804, zh_img)])]),
        ])
        out = self.root / "ml_out.dll"
        result = im.merge_icon_groups(str(out), [
            im.IconGroupSelection(str(p), 1, LANG, 77),
            im.IconGroupSelection(str(p), 1, 0x0804, 77),
        ])
        self.assertEqual(result.language_variant_count, 2)
        info_en = im.read_icon_group(str(out), 77, LANG)
        info_zh = im.read_icon_group(str(out), 77, 0x0804)
        self.assertEqual(info_en.images[0].data, en_img)
        self.assertEqual(info_zh.images[0].data, zh_img)

    def test_cli_spec_file(self) -> None:
        import json
        import subprocess
        good = self._simple_dll("cli_good.dll")
        spec = self.root / "spec.json"
        out = self.root / "cli_out.dll"
        spec.write_text(json.dumps({
            "target": str(out),
            "selections": [{"source": str(good), "source_group_id": 1,
                            "language": LANG, "target_group_id": 5}],
        }), encoding="utf-8")
        proc = subprocess.run(
            [sys.executable, "-m", "icon_merge", str(spec)],
            cwd=str(_WORKSPACE), capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["selection_count"], 1)
        self.assertTrue(out.exists())


    def test_same_source_icon_number_seven_different_images(self) -> None:
        # The motivating case: two DLLs' groups both reference RT_ICON id 7,
        # but the two id-7 images are different bytes.  Content-addressed
        # remapping must keep them as two distinct output icons.
        img_a = make_dib(32, 32, seed=111)
        img_b = make_dib(32, 32, seed=222)
        self.assertNotEqual(img_a, img_b)
        grp_a = make_group([{"width": 32, "height": 32,
                             "bytes_in_res": len(img_a), "nid": 7}])
        grp_b = make_group([{"width": 32, "height": 32,
                             "bytes_in_res": len(img_b), "nid": 7}])
        dll_a = build_dll(self.root / "a7.dll", [
            (im.RT_GROUP_ICON, [(1, [(LANG, grp_a)])]),
            (im.RT_ICON, [(7, [(LANG, img_a)])]),
        ])
        dll_b = build_dll(self.root / "b7.dll", [
            (im.RT_GROUP_ICON, [(1, [(LANG, grp_b)])]),
            (im.RT_ICON, [(7, [(LANG, img_b)])]),
        ])
        out = self.root / "seven.dll"
        result = im.merge_icon_groups(str(out), [
            im.IconGroupSelection(str(dll_a), 1, LANG, 10),
            im.IconGroupSelection(str(dll_b), 1, LANG, 11),
        ])
        self.assertEqual(result.icon_resource_count, 2)
        info_a = im.read_icon_group(str(out), 10, LANG)
        info_b = im.read_icon_group(str(out), 11, LANG)
        self.assertEqual(info_a.images[0].data, img_a)
        self.assertEqual(info_b.images[0].data, img_b)
        self.assertNotEqual(info_a.images[0].icon_id, info_b.images[0].icon_id)
        if _HAS_PEFILE:
            pe = pefile.PE(str(out))
            types = {e.id: e for e in pe.DIRECTORY_ENTRY_RESOURCE.entries if e.id is not None}
            gmap = {e.id: e for e in types[im.RT_GROUP_ICON].directory.entries}
            imap = {e.id: e for e in types[im.RT_ICON].directory.entries}
            for tgt, expected in [(10, img_a), (11, img_b)]:
                de = [e for e in gmap[tgt].directory.entries if e.id == LANG][0].data.struct
                grp = pe.get_data(de.OffsetToData, de.Size)
                nid = struct.unpack_from("<H", grp, 6 + 12)[0]
                ide = [e for e in imap[nid].directory.entries if e.id == LANG][0].data.struct
                self.assertEqual(pe.get_data(ide.OffsetToData, ide.Size), expected)


if __name__ == "__main__":
    unittest.main(verbosity=2)

