"""dmpcheck 功能与错误处理测试。运行：python3 -I -m pytest（或直接运行本文件）。"""

from __future__ import annotations

import importlib.util
import os
import random
import resource
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, rel)
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


dmpcheck = _load("dmpcheck_pkg", "dmpcheck/__init__.py")
fixtures = _load("dmpcheck_fixtures", "tests/fixtures.py")

verify = dmpcheck.verify_section
PREF_BASE = 0x180000000
LOAD_BASE = 0x7FF9_00000000
DELTA = LOAD_BASE - PREF_BASE

CH_DATA = 0x40000040  # INITIALIZED_DATA | READ
CH_CODE = 0x60000020  # CNT_CODE | EXEC | READ
CH_RELOC = 0x42000040  # INITIALIZED_DATA | READ | DISCARDABLE


def make_dll(tmp, **kw):
    rng = random.Random(42)
    rdata_raw = bytes(rng.randrange(256) for _ in range(0x2000))
    text_raw = b"\xCC" * 0x400
    reloc_sec = bytearray(0x200)
    sections = [
        (".text", 0x1000, len(text_raw), CH_CODE, text_raw),
        (".rdata", 0x2400, len(rdata_raw), CH_DATA, rdata_raw),
        (".reloc", 0x1000, len(reloc_sec), CH_RELOC, bytes(reloc_sec)),
    ]
    rvas = fixtures.build_pe_dll(
        os.path.join(tmp, "t.dll"),
        image_base=PREF_BASE,
        size_of_image=0x5000,
        sections=sections,
        **kw,
    )
    return rvas, rdata_raw


def expected_image(rdata_raw, vsize, raw_size, relocs, delta, sect_rva=None):
    exp = bytearray(vsize)
    exp[:raw_size] = rdata_raw
    for rva in relocs:
        local = rva - sect_rva if sect_rva is not None else rva
        struct.pack_into("<q", exp, local, delta)
    return exp


def test_basic_mismatch_missing_and_reloc(tmp_path=None):
    with tempfile.TemporaryDirectory() as tmp:
        rvas, rdata_raw = make_dll(tmp)
        rdata_rva = rvas[1]
        relocs = [rdata_rva + 0x10, rdata_rva + 0x128, rdata_rva + 0x888]
        # 重建带重定位目录的 DLL
        rng = random.Random(42)
        rdata_raw = bytes(rng.randrange(256) for _ in range(0x2000))
        sections = [
            (".text", 0x1000, 0x400, CH_CODE, b"\xCC" * 0x400),
            (".rdata", 0x2400, 0x2000, CH_DATA, rdata_raw),
            (".reloc", 0x1000, 0x200, CH_RELOC, b"\x00" * 0x200),
        ]
        entries = [(r, 10) for r in relocs]
        entries += [(rdata_rva + 0x500, 0), (rdata_rva + 0x502, 0)]
        rvas = fixtures.build_pe_dll(
            os.path.join(tmp, "t.dll"),
            image_base=PREF_BASE,
            size_of_image=0x5000,
            sections=sections,
            reloc_entries=entries,
        )
        vsize = 0x2400
        raw_size = 0x2000
        exp = expected_image(rdata_raw, vsize, raw_size, relocs, DELTA, rdata_rva)

        # 转储记录：乱序、相邻、跨记录的重定位字、局部缺失、真实差异
        va = LOAD_BASE + rdata_rva
        # 段 A: [0x0, 0x500)；段 B: [0x500, 0x1000)（先给 B 制造乱序）
        a = bytearray(exp[0x0:0x500])
        b = bytearray(exp[0x500:0x1000])
        c = bytearray(exp[0x1000:0x1800])  # 段 C
        # 段 D 只采集 [0x1c00, 0x2000)，中间 0x1800..0x1c00 缺失
        d = bytearray(exp[0x1c00:0x2000])
        # 真实差异：节内偏移 0x300 单字节、0x600..0x610 连续区间
        a[0x300] ^= 0xFF
        b[0x100:0x110] = bytes(x ^ 0x5A for x in b[0x100:0x110])
        # 让一个重定位字横跨 A/B 边界（0x4f8..0x500 在 A，0x500 在 B）
        assert rdata_rva + 0x4F8 not in relocs
        entries2 = entries + [(rdata_rva + 0x4F8, 10)]
        relocs2 = sorted(relocs + [rdata_rva + 0x4F8])
        fixtures.build_pe_dll(
            os.path.join(tmp, "t.dll"),
            image_base=PREF_BASE,
            size_of_image=0x5000,
            sections=sections,
            reloc_entries=entries2,
        )
        exp = expected_image(rdata_raw, vsize, raw_size, relocs2, DELTA, rdata_rva)
        a = bytearray(exp[0x0:0x500])
        b = bytearray(exp[0x500:0x1000])
        a[0x300] ^= 0xFF
        b[0x100:0x110] = bytes(x ^ 0x5A for x in b[0x100:0x110])

        records = [
            (va + 0x1c00, bytes(d), None),
            (va + 0x500, bytes(b), None),
            (va + 0x1000, bytes(c), None),
            (va + 0x0, bytes(a), None),
        ]
        fixtures.build_minidump(
            os.path.join(tmp, "t.dmp"),
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=records,
            use64=True,
        )
        res = verify(
            os.path.join(tmp, "t.dmp"),
            os.path.join(tmp, "t.dll"),
            LOAD_BASE,
            rdata_rva,
        )
        assert res.virtual_size == vsize
        assert res.preferred_base == PREF_BASE
        mm = res.mismatch_runs
        # 差异区间：0x300 一字节；0x600..0x610
        got = [(r.rva - rdata_rva, r.size) for r in mm]
        assert (0x300, 1) in got
        assert (0x600, 0x10) in got
        assert all(sz == 1 or (off == 0x600 and sz == 0x10)
                   for off, sz in got), got
        # 缺失区间：[0x1800,0x1c00) 与零填充尾 [0x2000,0x2400)
        miss = [(r.rva - rdata_rva, r.size) for r in res.missing_runs]
        assert (0x1800, 0x400) in miss
        assert (0x2000, 0x400) in miss
        # 其余字节全部匹配：matched + 两类区间之和 == vsize
        total = (sum(r.size for r in mm)
                 + sum(r.size for r in res.missing_runs)
                 + res.matched_size)
        assert total == vsize

        # 同样的输入用 MemoryListStream 再核对一次
        fixtures.build_minidump(
            os.path.join(tmp, "t32.dmp"),
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=records,
            use64=False,
        )
        res2 = verify(
            os.path.join(tmp, "t32.dmp"),
            os.path.join(tmp, "t.dll"),
            LOAD_BASE,
            rdata_rva,
        )
        assert ([(r.rva, r.size) for r in res2.mismatch_runs]
                == [(r.rva, r.size) for r in mm])
        assert ([(r.rva, r.size) for r in res2.missing_runs]
                == [(r.rva, r.size) for r in res.missing_runs])
        print("test_basic_mismatch_missing_and_reloc OK")


def test_overlap_consistent_and_conflict():
    with tempfile.TemporaryDirectory() as tmp:
        rvas, rdata_raw = make_dll(tmp)
        rdata_rva = rvas[1]
        va = LOAD_BASE + rdata_rva
        exp = expected_image(rdata_raw, 0x2400, 0x2000, [], 0, rdata_rva)
        # 两条重叠且一致的记录，覆盖整节文件部分
        r1 = bytearray(exp[0:0x1500])
        r2 = bytearray(exp[0x1000:0x2000])
        fixtures.build_minidump(
            os.path.join(tmp, "ok.dmp"),
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=[
                (va, bytes(r1), None),
                (va + 0x1000, bytes(r2), None),
            ],
            use64=True,
        )
        res = verify(os.path.join(tmp, "ok.dmp"),
                     os.path.join(tmp, "t.dll"),
                     LOAD_BASE, rdata_rva)
        assert res.mismatch_runs == []
        assert [(r.rva - rdata_rva, r.size) for r in res.missing_runs] == [
            (0x2000, 0x400)
        ]

        # 冲突：重叠区 [0x1000,0x1500) 内某个字节不同，即使两者都与预期不同
        r2_bad = bytearray(r2)
        r2_bad[0x10] ^= 0x01  # 节偏移 0x1010
        r1_at = r1[0x1010]
        r1[0x1010] ^= 0x02  # 两条记录都偏离预期
        assert r1[0x1010] != r2_bad[0x10]
        fixtures.build_minidump(
            os.path.join(tmp, "bad.dmp"),
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=[
                (va, bytes(r1), None),
                (va + 0x1000, bytes(r2_bad), None),
            ],
            use64=True,
        )
        try:
            verify(os.path.join(tmp, "bad.dmp"),
                   os.path.join(tmp, "t.dll"),
                   LOAD_BASE, rdata_rva)
        except dmpcheck.OverlapConflictError as e:
            assert hex(va + 0x1010) in str(e), str(e)
        else:
            raise AssertionError("应当抛出 OverlapConflictError")
        print("test_overlap_consistent_and_conflict OK")


def test_partial_reloc_word_collected():
    """DIR64 字跨记录且只采集到一部分，已采集字节仍参与比较。"""
    with tempfile.TemporaryDirectory() as tmp:
        rvas, rdata_raw = make_dll(tmp)
        rdata_rva = rvas[1]
        target = rdata_rva + 0x404  # 字 [0x404,0x40c)
        sections = [
            (".text", 0x1000, 0x400, CH_CODE, b"\xCC" * 0x400),
            (".rdata", 0x2400, 0x2000, CH_DATA, rdata_raw),
            (".reloc", 0x1000, 0x200, CH_RELOC, b"\x00" * 0x200),
        ]
        fixtures.build_pe_dll(
            os.path.join(tmp, "t.dll"),
            image_base=PREF_BASE,
            size_of_image=0x5000,
            sections=sections,
            reloc_entries=[(target, 10), (rdata_rva + 0x900, 0)],
        )
        exp = expected_image(rdata_raw, 0x2400, 0x2000, [target], DELTA, rdata_rva)
        va = LOAD_BASE + rdata_rva
        # 记录 1 到 0x408 为止（字的前 4 字节），记录 2 从 0x40c 开始
        r1 = exp[0:0x408]
        r2 = exp[0x40c:0x1000]
        fixtures.build_minidump(
            os.path.join(tmp, "p.dmp"),
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=[
                (va, bytes(r1), None),
                (va + 0x40c, bytes(r2), None),
            ],
            use64=True,
        )
        res = verify(os.path.join(tmp, "p.dmp"),
                     os.path.join(tmp, "t.dll"),
                     LOAD_BASE, rdata_rva)
        # 已采集的重定位字节必须匹配
        assert res.mismatch_runs == []
        miss = [(r.rva - rdata_rva, r.size) for r in res.missing_runs]
        assert (0x408, 4) in miss  # 字的后 4 字节未采集
        assert (0x1000, 0x1400) in miss

        # 再让已采集部分的一个字节变坏
        r1b = bytearray(r1)
        r1b[0x406] ^= 0x77
        fixtures.build_minidump(
            os.path.join(tmp, "p2.dmp"),
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=[
                (va, bytes(r1b), None),
                (va + 0x40c, bytes(r2), None),
            ],
            use64=True,
        )
        res = verify(os.path.join(tmp, "p2.dmp"),
                     os.path.join(tmp, "t.dll"),
                     LOAD_BASE, rdata_rva)
        assert [(r.rva - rdata_rva, r.size) for r in res.mismatch_runs] == [
            (0x406, 1)
        ]
        print("test_partial_reloc_word_collected OK")


def test_format_errors_are_distinguishable():
    with tempfile.TemporaryDirectory() as tmp:
        rvas, _ = make_dll(tmp)
        rdata_rva = rvas[1]
        dll = os.path.join(tmp, "t.dll")
        va = LOAD_BASE + rdata_rva
        base_kw = dict(
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=[(va, b"\x00" * 0x100, None)],
            use64=True,
        )

        def build(name, **kw):
            fixtures.build_minidump(os.path.join(tmp, name), **dict(base_kw, **kw))
            return os.path.join(tmp, name)

        cases = [
            ("sig.dmp", dmpcheck.DumpMagicError, dict(bad_sig=True)),
            ("ver.dmp", dmpcheck.DumpMagicError, dict(bad_version=True)),
            ("impl.dmp", dmpcheck.DumpMagicError, dict(bad_impl=True)),
            ("dir.dmp", dmpcheck.DumpFormatError,
             dict(stream_dir_out_of_range=True)),
            ("modovf.dmp", dmpcheck.ModuleTableError,
             dict(module_count_overflow=True)),
            ("memovf.dmp", dmpcheck.MemoryRecordError,
             dict(memory_count_overflow=True)),
            ("oor.dmp", dmpcheck.MemoryRecordError,
             dict(record_out_of_range=True)),
            ("trunc.dmp", dmpcheck.DumpFormatError,
             dict(truncate_at=40)),
        ]
        for name, exc, kw in cases:
            p = build(name, **kw)
            try:
                verify(p, dll, LOAD_BASE, rdata_rva)
            except exc:
                pass
            except Exception as e:  # noqa: BLE001
                raise AssertionError(
                    "%s 预期 %s，实际 %s: %s"
                    % (name, exc.__name__, type(e).__name__, e)
                )
            else:
                raise AssertionError("%s 预期抛出 %s" % (name, exc.__name__))

        # 模块表中没有该基址
        fixtures.build_minidump(
            os.path.join(tmp, "nomod.dmp"),
            modules=[(LOAD_BASE + 0x10000, 0x5000, "t.dll")],
            records=base_kw["records"],
            use64=True,
        )
        try:
            verify(os.path.join(tmp, "nomod.dmp"), dll, LOAD_BASE, rdata_rva)
        except dmpcheck.ModuleTableError:
            pass
        else:
            raise AssertionError("应当抛出 ModuleTableError")

        # 失败后同一进程仍可核对合法输入
        good = build("good.dmp")
        res = verify(good, dll, LOAD_BASE, rdata_rva)
        assert res.virtual_size == 0x2400
        print("test_format_errors_are_distinguishable OK")


def test_relocation_truncation_and_boundary():
    with tempfile.TemporaryDirectory() as tmp:
        rvas, rdata_raw = make_dll(tmp)
        rdata_rva = rvas[1]
        sections = [
            (".text", 0x1000, 0x400, CH_CODE, b"\xCC" * 0x400),
            (".rdata", 0x2400, 0x2000, CH_DATA, rdata_raw),
            (".reloc", 0x1000, 0x200, CH_RELOC, b"\x00" * 0x200),
        ]
        target = rdata_rva + 0x23FC  # 字跨出节尾 0x2400
        dll_path = os.path.join(tmp, "t.dll")
        fixtures.build_pe_dll(
            dll_path,
            image_base=PREF_BASE,
            size_of_image=0x5000,
            sections=sections,
            reloc_entries=[(target, 10)],
        )
        va = LOAD_BASE + rdata_rva
        fixtures.build_minidump(
            os.path.join(tmp, "b.dmp"),
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=[(va, b"\x00" * 0x100, None)],
            use64=True,
        )
        try:
            verify(os.path.join(tmp, "b.dmp"), dll_path,
                   LOAD_BASE, rdata_rva)
        except dmpcheck.RelocationBoundaryError as e:
            assert hex(target) in str(e)
        else:
            raise AssertionError("应当抛出 RelocationBoundaryError")

        # 截断 .reloc 目录大小（数据目录 size 比实际块大）
        fixtures.build_pe_dll(
            dll_path,
            image_base=PREF_BASE,
            size_of_image=0x5000,
            sections=sections,
            reloc_entries=[(rdata_rva + 0x100, 10),
                           (rdata_rva + 0x102, 0)],
        )
        with open(dll_path, "r+b") as f:
            # 数据目录 [5] 的 size 字段：e_lfanew=0x40 -> opt 0x58 ->
            # 目录偏移 0x58 + 112 + 40 = 0x58+0x98 = 0xF0；size 在 +4
            f.seek(0x40 + 24 + 112 + 5 * 8 + 4)
            f.write(struct.pack("<I", 0x400))  # 实际 .reloc 节只有 0x200
        try:
            verify(os.path.join(tmp, "b.dmp"), dll_path,
                   LOAD_BASE, rdata_rva)
        except dmpcheck.RelocationError:
            pass
        else:
            raise AssertionError("应当抛出 RelocationError")
        print("test_relocation_truncation_and_boundary OK")


def test_reloc_cross_into_section_and_unsupported_type():
    with tempfile.TemporaryDirectory() as tmp:
        rvas, rdata_raw = make_dll(tmp)
        rdata_rva = rvas[1]
        va = LOAD_BASE + rdata_rva
        sections = [
            (".text", 0x1000, 0x400, CH_CODE, b"\xCC" * 0x400),
            (".rdata", 0x2400, 0x2000, CH_DATA, rdata_raw),
            (".reloc", 0x1000, 0x200, CH_RELOC, b"\x00" * 0x200),
        ]
        # 字起点在前一页（节外），8 字节跨入节首
        target = rdata_rva - 4
        dll_path = os.path.join(tmp, "t.dll")
        fixtures.build_pe_dll(
            dll_path, image_base=PREF_BASE, size_of_image=0x5000,
            sections=sections, reloc_entries=[(target, 10)],
        )
        fixtures.build_minidump(
            os.path.join(tmp, "b.dmp"),
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=[(va, b"\x00" * 0x100, None)], use64=True,
        )
        try:
            verify(os.path.join(tmp, "b.dmp"), dll_path,
                   LOAD_BASE, rdata_rva)
        except dmpcheck.RelocationBoundaryError as e:
            assert hex(target) in str(e)
        else:
            raise AssertionError("字跨入节首应当抛出 RelocationBoundaryError")

        # 参与核对的块中出现不支持的重定位类型（HIGHLOW=3，AMD64 不使用）
        fixtures.build_pe_dll(
            dll_path, image_base=PREF_BASE, size_of_image=0x5000,
            sections=sections,
            reloc_entries=[(rdata_rva + 0x200, 3)],
        )
        try:
            verify(os.path.join(tmp, "b.dmp"), dll_path,
                   LOAD_BASE, rdata_rva)
        except dmpcheck.RelocationError:
            pass
        else:
            raise AssertionError("不支持的重定位类型应当抛出 RelocationError")
        print("test_reloc_cross_into_section_and_unsupported_type OK")


def test_zero_fill_and_all_matched():
    with tempfile.TemporaryDirectory() as tmp:
        rvas, rdata_raw = make_dll(tmp)
        rdata_rva = rvas[1]
        va = LOAD_BASE + rdata_rva
        exp = expected_image(rdata_raw, 0x2400, 0x2000, [], 0, rdata_rva)
        # 全部采集，且零填充尾也显式采集为零
        fixtures.build_minidump(
            os.path.join(tmp, "z.dmp"),
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=[(va, bytes(exp), None)],
            use64=True,
        )
        res = verify(os.path.join(tmp, "z.dmp"),
                     os.path.join(tmp, "t.dll"),
                     LOAD_BASE, rdata_rva)
        assert res.mismatch_runs == []
        assert res.missing_runs == []
        assert res.matched_size == 0x2400
        print("test_zero_fill_and_all_matched OK")


def test_large_section_rss_and_correctness():
    """192 MiB+ 节：稀疏转储 + 独立子进程测 RSS 增量 <= 96 MiB，并核对正确性。"""
    script = os.path.join(HERE, "_rss_child.py")
    import subprocess
    with tempfile.TemporaryDirectory(dir="/workspace/dmpdata") as tmp:
        rc = subprocess.run(
            [sys.executable, "-I", script, tmp],
            capture_output=True, text=True, timeout=600,
        )
        sys.stdout.write(rc.stdout)
        sys.stderr.write(rc.stderr)
        assert rc.returncode == 0, rc.stderr


def test_contained_records_and_first_diff():
    """一条记录被另一条完全包含：一致则不重复计数，冲突则报精确地址。"""
    with tempfile.TemporaryDirectory() as tmp:
        rvas, raw = make_dll(tmp)
        rva = rvas[1]
        va = LOAD_BASE + rva
        exp = expected_image(raw, 0x2400, 0x2000, [], 0, rva)
        big = exp[0:0x2000]
        small = exp[0x800:0x1000]
        fixtures.build_minidump(
            os.path.join(tmp, "c.dmp"),
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=[(va, bytes(big), None),
                     (va + 0x800, bytes(small), None)],
            use64=True,
        )
        res = verify(os.path.join(tmp, "c.dmp"),
                     os.path.join(tmp, "t.dll"), LOAD_BASE, rva)
        assert res.mismatch_runs == []
        assert [(r.rva - rva, r.size) for r in res.missing_runs] == [
            (0x2000, 0x400)
        ]
        bad = bytearray(small)
        bad[0x10] ^= 0x01
        fixtures.build_minidump(
            os.path.join(tmp, "c2.dmp"),
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=[(va, bytes(big), None),
                     (va + 0x800, bytes(bad), None)],
            use64=True,
        )
        try:
            verify(os.path.join(tmp, "c2.dmp"),
                   os.path.join(tmp, "t.dll"), LOAD_BASE, rva)
        except dmpcheck.OverlapConflictError as e:
            assert hex(va + 0x810) in str(e)
        else:
            raise AssertionError("包含记录冲突应当报 OverlapConflictError")
        print("test_contained_records_and_first_diff OK")


def test_adjacent_records_merge_and_rva_ordering():
    """相邻记录应合并为连续覆盖；结果区间严格按 RVA 升序。"""
    with tempfile.TemporaryDirectory() as tmp:
        rvas, rdata_raw = make_dll(tmp)
        rdata_rva = rvas[1]
        va = LOAD_BASE + rdata_rva
        exp = expected_image(rdata_raw, 0x2400, 0x2000, [], 0, rdata_rva)
        # 三条相邻记录，故意逆序给出，整体只覆盖 [0, 0x1800)
        recs = [
            (va + 0x1000, bytes(exp[0x1000:0x1800]), None),
            (va + 0x800, bytes(exp[0x800:0x1000]), None),
            (va + 0x0, bytes(exp[0x0:0x800]), None),
        ]
        fixtures.build_minidump(
            os.path.join(tmp, "a.dmp"),
            modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=recs, use64=True,
        )
        res = verify(os.path.join(tmp, "a.dmp"),
                     os.path.join(tmp, "t.dll"), LOAD_BASE, rdata_rva)
        assert res.mismatch_runs == []
        # 相邻合并后只有一条缺失区间 [0x1800, 0x2400)
        assert [(r.rva - rdata_rva, r.size) for r in res.missing_runs] == [
            (0x1800, 0xC00)
        ]
        # 结果 RVA 严格升序
        mm_rvas = [r.rva for r in res.mismatch_runs]
        ms_rvas = [r.rva for r in res.missing_runs]
        assert mm_rvas == sorted(mm_rvas)
        assert ms_rvas == sorted(ms_rvas)
        print("test_adjacent_records_merge_and_rva_ordering OK")


def test_recover_after_format_error():
    """连续多次格式错误后，同一进程仍能准确核对合法输入。"""
    with tempfile.TemporaryDirectory() as tmp:
        rvas, _ = make_dll(tmp)
        rdata_rva = rvas[1]
        dll = os.path.join(tmp, "t.dll")
        va = LOAD_BASE + rdata_rva
        # 一系列坏输入
        bad_kw = [
            dict(bad_sig=True),
            dict(bad_version=True),
            dict(module_count_overflow=True),
            dict(memory_count_overflow=True),
            dict(record_out_of_range=True),
        ]
        for i, kw in enumerate(bad_kw):
            p = os.path.join(tmp, "bad%d.dmp" % i)
            fixtures.build_minidump(
                p,
                modules=[(LOAD_BASE, 0x5000, "t.dll")],
                records=[(va, b"\x00" * 0x100, None)],
                use64=True, **kw,
            )
            try:
                verify(p, dll, LOAD_BASE, rdata_rva)
            except dmpcheck.DumpFormatError:
                pass
            else:
                raise AssertionError("第 %d 个坏输入应当报错" % i)
        # 坏输入之后核对合法输入
        rng = random.Random(42)
        raw = bytes(rng.randrange(256) for _ in range(0x2000))
        good = bytearray(0x2400)
        good[:0x2000] = raw
        good[0x77] ^= 0x3C
        gp = os.path.join(tmp, "good.dmp")
        fixtures.build_minidump(
            gp, modules=[(LOAD_BASE, 0x5000, "t.dll")],
            records=[(va, bytes(good), None)], use64=True,
        )
        res = verify(gp, dll, LOAD_BASE, rdata_rva)
        assert [(r.rva - rdata_rva, r.size) for r in res.mismatch_runs] == [
            (0x77, 1)
        ]
        print("test_recover_after_format_error OK")


if __name__ == "__main__":
    test_basic_mismatch_missing_and_reloc()
    test_overlap_consistent_and_conflict()
    test_partial_reloc_word_collected()
    test_format_errors_are_distinguishable()
    test_relocation_truncation_and_boundary()
    test_reloc_cross_into_section_and_unsupported_type()
    test_zero_fill_and_all_matched()
    test_contained_records_and_first_diff()
    test_adjacent_records_merge_and_rva_ordering()
    test_recover_after_format_error()
    test_large_section_rss_and_correctness()
    print("ALL TESTS PASSED")
