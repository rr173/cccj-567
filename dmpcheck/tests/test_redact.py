"""redact 功能、错误处理与发布约束测试。

运行：python3 -I tests/test_redact.py（或 pytest）。
测试内置一个与实现无关的 Minidump 读取器，对输出做独立交叉验证。
"""

from __future__ import annotations

import importlib.util
import os
import random
import struct
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
BIG_TMP = "/workspace/dmpdata" if os.path.isdir("/workspace/dmpdata") else None


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(ROOT, rel)
    )
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


redact_mod = _load("dmpcheck_redact", "dmpcheck/redact.py")
fixtures = _load("redact_fixtures", "tests/redact_fixtures.py")

redact_dump = redact_mod.redact_dump
E = redact_mod  # 异常命名空间

MiB = 1 << 20
K = 1 << 10


# ---------------------------------------------------------------------------
# 独立 Minidump 读取器（不调用被测模块的任何解析逻辑）
# ---------------------------------------------------------------------------


class IndependentDump:
    def __init__(self, path):
        with open(path, "rb") as f:
            self.blob = f.read()
        b = self.blob
        assert b[:4] == b"MDMP"
        assert struct.unpack_from("<HH", b, 4) == (0xA793, 0x0000)
        assert struct.unpack_from("<I", b, 8)[0] == 0
        n, dir_rva = struct.unpack_from("<II", b, 12)
        self.streams = {}
        for i in range(n):
            st, sz, rva = struct.unpack_from("<III", b, dir_rva + i * 12)
            assert rva + sz <= len(b), "流 %d 越界" % st
            self.streams[st] = (rva, sz)
        self.sysinfo = b[self.streams[7][0]:self.streams[7][0] + self.streams[7][1]]

        trva, _tsz = self.streams[3]
        self.tcount = struct.unpack_from("<I", b, trva)[0]
        self.threads = []
        for i in range(self.tcount):
            o = trva + 4 + i * 48
            tid, _sc, _pc, _pr, teb = struct.unpack_from("<IIIIQ", b, o)
            sva, ssz, srva = struct.unpack_from("<QII", b, o + 24)
            csz, crva = struct.unpack_from("<II", b, o + 40)
            assert srva + ssz <= len(b)
            assert crva + csz <= len(b)
            self.threads.append(dict(
                tid=tid, teb=teb,
                stack_va=sva, stack_size=ssz,
                stack_bytes=b[srva:srva + ssz],
                context=b[crva:crva + csz],
            ))

        mrva, _msz = self.streams[5]
        self.mcount = struct.unpack_from("<I", b, mrva)[0]
        self.records = []
        for i in range(self.mcount):
            o = mrva + 4 + i * 16
            va, sz, rva = struct.unpack_from("<QII", b, o)
            assert rva + sz <= len(b)
            self.records.append((va, b[rva:rva + sz]))

    def view_bytes(self, va):
        """按虚拟地址取一份采集字节（栈与全局记录均可）。"""
        for th in self.threads:
            if th["stack_va"] <= va < th["stack_va"] + th["stack_size"]:
                k = va - th["stack_va"]
                return th["stack_bytes"][k:]
        for rva, data in self.records:
            if rva <= va < rva + len(data):
                return data[va - rva:]
        raise KeyError(hex(va))


def make_source_views(path):
    """从源文件独立汇总每个视图的 (va, bytes)（栈 + 全局记录）。"""
    d = IndependentDump(path)
    views = []
    for th in d.threads:
        views.append((th["stack_va"], th["stack_bytes"]))
    views.extend(d.records)
    return d, views


def expected_byte_at(views, redacts, va):
    """独立重算脱敏后某虚拟地址应有的字节；未采集返回 None。"""
    val = None
    for base, data in views:
        if base <= va < base + len(data):
            x = data[va - base]
            assert val is None or val == x, "源文件本身在 %#x 冲突" % va
            val = x
    if val is None:
        return None
    for lo, hi in redacts:
        if lo <= va < hi:
            return 0
    return val


def verify_output(src_path, out_path, redacts, *, expect_threads, expect_records,
                  expect_sysinfo_blob=None):
    src, views = make_source_views(src_path)
    out = IndependentDump(out_path)

    # 流集合恰好是三种
    assert sorted(out.streams) == [3, 5, 7]
    assert out.tcount == expect_threads
    assert out.mcount == expect_records

    # 系统信息原样
    if expect_sysinfo_blob is not None:
        assert out.sysinfo == expect_sysinfo_blob
    else:
        assert out.sysinfo == src.sysinfo

    # 线程身份 / 栈地址范围 / 上下文原样
    for s, o in zip(src.threads, out.threads):
        assert s["tid"] == o["tid"]
        assert s["teb"] == o["teb"]
        assert s["stack_va"] == o["stack_va"]
        assert s["stack_size"] == o["stack_size"]
        assert s["context"] == o["context"]

    # 全局记录的虚拟地址集合原样（零长记录不采集地址，允许被丢弃）
    src_nonzero = [(va, len(d)) for va, d in src.records if d]
    out_set = [(va, len(d)) for va, d in out.records]
    assert src_nonzero == out_set

    # 所有视图逐字节核对：遮盖处为零，其余与源一致；未采集仍不可取
    out_views = []
    for th in out.threads:
        out_views.append((th["stack_va"], th["stack_bytes"]))
    out_views.extend(out.records)
    covered_vas = set()
    for base, data in out_views:
        for k in range(len(data)):
            va = base + k
            exp = expected_byte_at(views, redacts, va)
            assert exp is not None, "输出出现源文件未采集的地址 %#x" % va
            assert data[k] == exp, "虚拟地址 %#x 字节错误" % va
            covered_vas.add(va)
    # 源采集地址集合 == 输出采集地址集合
    src_vas = set()
    for base, data in views:
        src_vas.update(range(base, base + len(data)))
    assert covered_vas == src_vas

    # 遮盖地址在输出任何位置都不得保留原始字节：
    # 输出文件中除数据段外不含被遮盖原值，且数据段内对应字节必为零（已在上面验证）。
    for lo, hi in redacts:
        for va in range(lo, hi):
            if va in src_vas:
                raw = out.view_bytes(va)
                assert raw[0] == 0

    # 输出文件无空隙：文件尾 == 最后一个被引用范围的末端
    blob = out.blob
    max_end = len(blob)
    for rva, sz in out.streams.values():
        max_end = max(max_end, rva + sz)
    assert max_end == len(blob)
    return out


def make_thread(tid, va, data, ctx_seed, *, teb=0, stack_override=None,
                ctx_override=None):
    ctx = bytes(((ctx_seed * 31 + j) & 0xFF) for j in range(120))
    return {
        "tid": tid,
        "teb": teb,
        "stack": (va, data, stack_override),
        "context": (va, ctx, ctx_override),
    }


# ---------------------------------------------------------------------------
# 测试
# ---------------------------------------------------------------------------


def test_basic_redaction_preserves_everything():
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        rng = random.Random(1)
        g0, g1 = 0x10000, 0x20000
        global_data = bytes(rng.randrange(256) for _ in range(g1 - g0))
        s0_va, s0_len = 0x12000, 0x4000
        s1_va, s1_len = 0x18000, 0x4000
        t0 = make_thread(11, s0_va, global_data[s0_va - g0:s0_va - g0 + s0_len], 1)
        t1 = make_thread(22, s1_va, global_data[s1_va - g0:s1_va - g0 + s1_len], 2)
        records = [(g0, global_data, None)]
        src = os.path.join(tmp, "src.dmp")
        fixtures.build_thread_dump(src, threads=[t0, t1], records=records)
        out = os.path.join(tmp, "out.dmp")
        redacts = [(0x13000, 0x13010), (0x1A800, 0x1A808), (0x1FFFF, 0x20002)]
        res = redact_dump(src, out, redacts)
        assert os.path.getsize(out) == res.output_size
        verify_output(src, out, redacts, expect_threads=2, expect_records=1)
        assert res.thread_count == 2 and res.memory_record_count == 1
        # 合并后的遮盖区间（前两个不相邻）
        assert res.redacted_ranges == [(0x13000, 0x13010), (0x1A800, 0x1A808),
                                       (0x1FFFF, 0x20002)]
        print("test_basic_redaction_preserves_everything OK")


def test_redaction_block_sizes_and_unaligned_ranges():
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        rng = random.Random(2)
        va, size = 0x40000, 0x9000
        data = bytes(rng.randrange(256) for _ in range(size))
        t0 = make_thread(7, va, data[:0x3000], 3)
        records = [(va, data, None), (va + 0x5000, data[0x5000:], None)]
        src = os.path.join(tmp, "src.dmp")
        fixtures.build_thread_dump(src, threads=[t0], records=records)
        # 与块边界完全错位的遮盖区间
        redacts = [(va + 3, va + 5), (va + 0x8FFC, va + 0x9000),
                   (va + 0x5001, va + 0x5003)]
        for block in (8192, 10007, 1 << 20):
            out = os.path.join(tmp, "out_%d.dmp" % block)
            redact_dump(src, out, redacts, block=block)
            verify_output(src, out, redacts, expect_threads=1, expect_records=2)
        print("test_basic_redaction_unaligned OK")


def test_same_physical_location_different_virtual_addresses():
    """物理位置相同但虚拟地址不同：按各自虚拟地址决定是否遮盖。"""
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        rng = random.Random(3)
        payload = bytes(rng.randrange(256) for _ in range(0x2000))
        # 先放一条记录拿到文件偏移，再让线程栈指向同一物理位置
        va_rec = 0x70000
        va_stack = 0x90000
        t0 = make_thread(9, va_stack, payload, 4, stack_override=None)
        src = os.path.join(tmp, "src.dmp")
        fixtures.build_thread_dump(
            src, threads=[t0], records=[(va_rec, payload, None)]
        )
        # 找到记录与栈的物理偏移，手工改成同一段
        d = IndependentDump(src)
        # 解析定位
        b = d.blob
        trva = d.streams[3][0]
        mrva = d.streams[5][0]
        rec_rva = struct.unpack_from("<I", b, mrva + 4 + 12)[0]
        bb = bytearray(b)
        struct.pack_into("<I", bb, trva + 4 + 36, rec_rva)  # 栈 Rva 指向记录数据
        with open(src, "wb") as f:
            f.write(bb)

        # 只遮盖栈虚拟地址区间，记录虚拟地址不动
        redacts = [(va_stack + 0x10, va_stack + 0x20)]
        out = os.path.join(tmp, "out.dmp")
        redact_dump(src, out, redacts)
        od = IndependentDump(out)
        stack = od.threads[0]["stack_bytes"]
        rec = od.records[0][1]
        assert stack[0x10:0x20] == b"\x00" * 16
        assert stack[:0x10] == payload[:0x10]
        assert rec == payload  # 记录的同一物理字节按其虚拟地址不遮盖
        print("test_same_physical_location_different_virtual_addresses OK")


def test_conflict_reports_virtual_address_and_publishes_nothing():
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        rng = random.Random(4)
        va = 0x30000
        a = bytearray(rng.randrange(256) for _ in range(0x2000))
        b_data = bytearray(a)
        b_data[0x123] ^= 0x5A  # 同一虚拟地址，字节不一致
        t0 = make_thread(5, va, bytes(a), 5)
        src = os.path.join(tmp, "src.dmp")
        fixtures.build_thread_dump(
            src, threads=[t0], records=[(va, bytes(b_data), None)]
        )
        out = os.path.join(tmp, "out.dmp")
        guard = os.path.join(tmp, "guard.dmp")
        with open(guard, "wb") as f:
            f.write(b"PRE-EXISTING")
        # out 不存在：冲突应在落盘前拒绝，不产生成品或临时文件
        try:
            redact_dump(src, out, [(va, va + 1)])
        except E.OverlapConflictError as exc:
            assert "%#x" % (va + 0x123) in str(exc), str(exc)
        else:
            raise AssertionError("冲突输入应当拒绝发布")
        assert not os.path.exists(out)
        assert not [n for n in os.listdir(tmp) if n.endswith(".tmp")]
        # 已存在的无关文件保持原样
        assert open(guard, "rb").read() == b"PRE-EXISTING"
        print("test_conflict_reports_virtual_address OK")


def test_format_errors_are_distinguishable_and_recoverable():
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        rng = random.Random(6)
        data = bytes(rng.randrange(256) for _ in range(0x1000))
        t0 = make_thread(3, 0x50000, data, 6)
        records = [(0x50000, data, None)]

        cases = [
            (dict(bad_sig=True), E.DumpMagicError),
            (dict(bad_version=True), E.DumpMagicError),
            (dict(bad_impl=True), E.DumpMagicError),
            (dict(dir_rva_override="oor"), E.StreamDirectoryError),
            (dict(dir_count_override=9999), E.StreamDirectoryError),
            (dict(thread_count_overflow=True), E.ThreadTableError),
            (dict(memory_count_overflow=True), E.MemoryRecordError),
            (dict(stack_out_of_range=True), E.ThreadTableError),
            (dict(context_out_of_range=True), E.ThreadTableError),
            (dict(record_out_of_range=True), E.MemoryRecordError),
            (dict(zero_stack=True), E.ThreadTableError),
            (dict(zero_context=True), E.ThreadTableError),
            (dict(omit_thread_stream=True), E.ThreadTableError),
            (dict(omit_memory_stream=True), E.MemoryRecordError),
            (dict(omit_sysinfo=True), E.SystemInfoError),
            (dict(arch=0x014C), E.SystemInfoError),  # i386
            (dict(include_memory64=True, omit_memory_stream=True),
             E.MemoryRecordError),
        ]
        good_out = os.path.join(tmp, "good.dmp")
        for i, (kw, exc) in enumerate(cases):
            p = os.path.join(tmp, "bad%d.dmp" % i)
            fixtures.build_thread_dump(
                p, threads=[t0], records=records, **kw
            )
            try:
                redact_dump(p, os.path.join(tmp, "x%d.dmp" % i),
                            [(0x50000, 0x50001)])
            except exc:
                pass
            else:
                raise AssertionError("场景 %d %r 应抛 %s" % (i, kw, exc.__name__))
            assert not os.path.exists(os.path.join(tmp, "x%d.dmp" % i))
            assert not [n for n in os.listdir(tmp) if n.endswith(".tmp")]

        # 坏输入之后，同一进程继续处理合法转储
        good = os.path.join(tmp, "good_src.dmp")
        fixtures.build_thread_dump(good, threads=[t0], records=records)
        redact_dump(good, good_out, [(0x50000, 0x50010)])
        verify_output(good, good_out, [(0x50000, 0x50010)],
                      expect_threads=1, expect_records=1)
        print("test_format_errors_are_distinguishable_and_recoverable OK")


def test_truncated_header_directory_and_thread_table():
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        data = b"\x01" * 0x800
        t0 = make_thread(4, 0x60000, data, 7)
        src = os.path.join(tmp, "src.dmp")
        fixtures.build_thread_dump(src, threads=[t0],
                                   records=[(0x60000, data, None)])
        size = os.path.getsize(src)
        # 截断头部
        p = os.path.join(tmp, "trunc_head.dmp")
        with open(src, "rb") as f, open(p, "wb") as g:
            g.write(f.read(16))
        try:
            redact_dump(p, os.path.join(tmp, "o1.dmp"), [])
        except E.DumpMagicError:
            pass
        else:
            raise AssertionError("头部截断应报 DumpMagicError")
        # 截断到目录中间
        p2 = os.path.join(tmp, "trunc_dir.dmp")
        with open(src, "rb") as f, open(p2, "wb") as g:
            g.write(f.read(40))
        try:
            redact_dump(p2, os.path.join(tmp, "o2.dmp"), [])
        except (E.StreamDirectoryError, E.DumpFormatError):
            pass
        else:
            raise AssertionError("目录截断应报错")
        # 截断线程表
        p3 = os.path.join(tmp, "trunc_thread.dmp")
        fixtures.build_thread_dump(
            p3, threads=[t0], records=[(0x60000, data, None)],
            thread_list_size_override=8,
        )
        try:
            redact_dump(p3, os.path.join(tmp, "o3.dmp"), [])
        except E.ThreadTableError:
            pass
        else:
            raise AssertionError("线程表截断应报 ThreadTableError")
        assert size > 0
        print("test_truncated_structures OK")


def test_tail_and_gap_bytes_are_dropped():
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        rng = random.Random(8)
        data = bytes(rng.randrange(256) for _ in range(0x1000))
        junk = bytes((c ^ 0xA5) for c in b"JUNK-TAIL-SECRET-JUNK-TAIL") * 8
        t0 = make_thread(8, 0x80000, data, 8)
        src = os.path.join(tmp, "src.dmp")
        fixtures.build_thread_dump(
            src, threads=[t0],
            records=[(0x80000, data, None)],
            extra_unknown_stream=True,
        )
        # 追加未被任何保留记录引用的尾部内容
        with open(src, "ab") as f:
            f.write(junk)
        out = os.path.join(tmp, "out.dmp")
        redact_dump(src, out, [])
        ob = open(out, "rb").read()
        assert junk not in ob
        assert b"JUNK-TAIL-SECRET" not in ob
        assert os.path.getsize(out) < os.path.getsize(src)
        verify_output(src, out, [], expect_threads=1, expect_records=1)
        print("test_tail_and_gap_bytes_are_dropped OK")


def test_zero_length_and_missing_addresses():
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        rng = random.Random(9)
        d1 = bytes(rng.randrange(256) for _ in range(0x1000))
        d2 = bytes(rng.randrange(256) for _ in range(0x1000))
        t0 = make_thread(12, 0xA0000, d1, 9)
        # 两条记录之间留 0x2000 未采集空洞，另含一条零长记录
        records = [
            (0xA0000, d1, None),
            (0xA3000, d2, None),
            (0xA5000, b"", None),
        ]
        src = os.path.join(tmp, "src.dmp")
        fixtures.build_thread_dump(src, threads=[t0], records=records)
        out = os.path.join(tmp, "out.dmp")
        redact_dump(src, out, [(0xA1000, 0xA4000)])
        od = IndependentDump(out)
        assert od.mcount == 2  # 零长记录被丢弃
        # 空洞地址在输出中依旧不存在
        for va in (0xA2000, 0xA2FFF, 0xA2500):
            try:
                od.view_bytes(va)
            except KeyError:
                pass
            else:
                raise AssertionError("未采集地址 %#x 不应出现" % va)
        verify_output(src, out, [(0xA1000, 0xA4000)],
                      expect_threads=1, expect_records=2)
        print("test_zero_length_and_missing_addresses OK")


def test_bad_redaction_ranges():
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        data = b"\x02" * 0x400
        t0 = make_thread(13, 0xB0000, data, 10)
        src = os.path.join(tmp, "src.dmp")
        fixtures.build_thread_dump(src, threads=[t0],
                                   records=[(0xB0000, data, None)])
        out = os.path.join(tmp, "out.dmp")
        for bad in [
            None,
            [(1,)],
            [("a", 2)],
            [(10, 9)],
            [(-1, 2)],
            [(0, 2 ** 64 + 1)],
        ]:
            try:
                redact_dump(src, out, bad)
            except (E.RedactionRangeError, ValueError):
                pass
            else:
                raise AssertionError("非法区间 %r 应报错" % (bad,))
            assert not os.path.exists(out)
        # block 太小
        try:
            redact_dump(src, out, [], block=4096)
        except ValueError:
            pass
        else:
            raise AssertionError("block 下限校验失败")
        print("test_bad_redaction_ranges OK")


def test_adjacent_and_empty_ranges_merge():
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        rng = random.Random(11)
        data = bytes(rng.randrange(256) for _ in range(0x1000))
        t0 = make_thread(14, 0xC0000, data, 11)
        src = os.path.join(tmp, "src.dmp")
        fixtures.build_thread_dump(src, threads=[t0],
                                   records=[(0xC0000, data, None)])
        out = os.path.join(tmp, "out.dmp")
        res = redact_dump(src, out, [
            (0xC0010, 0xC0020), (0xC0020, 0xC0030),  # 相邻 → 合并
            (0xC0040, 0xC0040),                      # 空区间 → 丢弃
            (0xC0005, 0xC0008),
        ])
        assert res.redacted_ranges == [(0xC0005, 0xC0008),
                                       (0xC0010, 0xC0030)]
        verify_output(src, out, res.redacted_ranges,
                      expect_threads=1, expect_records=1)
        print("test_adjacent_and_empty_ranges_merge OK")


def test_idempotent_redaction():
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        rng = random.Random(12)
        data = bytes(rng.randrange(256) for _ in range(0x2000))
        t0 = make_thread(15, 0xD0000, data[:0x1000], 12)
        src = os.path.join(tmp, "src.dmp")
        fixtures.build_thread_dump(src, threads=[t0],
                                   records=[(0xD0000, data, None)])
        redacts = [(0xD0010, 0xD0020), (0xD1F00, 0xD2000)]
        o1 = os.path.join(tmp, "o1.dmp")
        o2 = os.path.join(tmp, "o2.dmp")
        redact_dump(src, o1, redacts)
        redact_dump(o1, o2, redacts)
        assert open(o1, "rb").read() == open(o2, "rb").read()
        print("test_idempotent_redaction OK")


def test_acceptance_8mib_global_three_4mib_stacks_under_12mib():
    """验收场景：8 MiB 全局 + 三个互相重叠、跨过全局边界的 4 MiB 栈。"""
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        G = 0x0000_0001_0000_0000
        global_len = 8 * MiB
        global_data = os.urandom(global_len)  # 不可压缩随机字节

        # 三个 4 MiB 栈，起点不同、彼此重叠、跨过全局分界
        stacks = [
            (G + 1 * MiB, 4 * MiB),
            (G + 3 * MiB, 4 * MiB),
            (G + 5 * MiB, 4 * MiB),  # 末端 G+9MiB，超出全局 1 MiB
        ]
        extra_len = 1 * MiB
        extra = os.urandom(extra_len)
        full = global_data + extra  # 并集虚拟内容 [G, G+9MiB)

        threads = []
        for i, (va, length) in enumerate(stacks):
            threads.append(make_thread(
                100 + i, va, full[va - G:va - G + length], 20 + i,
                teb=0x7FF0_0000 + i,
            ))
        records = [(G, global_data, None)]
        src = os.path.join(tmp, "acceptance_src.dmp")
        fixtures.build_thread_dump(src, threads=threads, records=records)
        assert os.path.getsize(src) > 12 * MiB  # 源文件含重复副本，超限

        # 遮盖区间穿过多个视图，但只占少量字节
        redacts = [
            (G + 2 * MiB + 123, G + 2 * MiB + 131),       # 栈0 + 全局
            (G + 4 * MiB + 0x1000, G + 4 * MiB + 0x1008),  # 栈0/1 重叠 + 全局
            (G + 7 * MiB + 5, G + 7 * MiB + 9),            # 栈1/2 重叠 + 全局
            (G + 8 * MiB + 77, G + 8 * MiB + 80),          # 仅栈2（全局之外）
        ]
        out = os.path.join(tmp, "acceptance_out.dmp")
        res = redact_dump(src, out, redacts)

        # 发布约束：完整文件不超过 12 MiB
        assert os.path.getsize(out) <= 12 * MiB, res.output_size
        # 并集 9 MiB 只存一份
        assert res.data_segment_count == 1
        assert res.thread_count == 3 and res.memory_record_count == 1
        verify_output(src, out, redacts, expect_threads=3, expect_records=1)

        od = IndependentDump(out)
        # 每个栈与全局内存都能完整读取，地址范围一个不少
        assert len(od.threads) == 3
        for (va, length), th in zip(stacks, od.threads):
            assert th["stack_va"] == va and th["stack_size"] == length
            assert len(th["stack_bytes"]) == length
        assert od.records[0][0] == G and len(od.records[0][1]) == global_len
        # 遮盖处全部为零（含仅栈2可见的全局外地址）
        for lo, hi in redacts:
            got = od.view_bytes(lo)
            assert got[:hi - lo] == b"\x00" * (hi - lo)
        # 未遮盖字节原样（抽查）
        assert od.view_bytes(G)[0:123] == global_data[0:123]
        print("acceptance: output=%d bytes (%.2f MiB), redacted=%d bytes"
              % (res.output_size, res.output_size / MiB, res.redacted_bytes))
        print("test_acceptance_scenario OK")


def test_many_records_merge_and_linear_behaviour():
    """数百条相邻/重叠视图：合并去重、逐字节一致、遮盖全部生效。"""
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        rng = random.Random(21)
        base = 0x2_0000_0000
        page = 0x1000
        n = 240
        # 连续的页内容，记录间相邻；再加一组重叠的栈
        pages = [bytes(rng.randrange(256) for _ in range(page)) for _ in range(n)]
        full = b"".join(pages)
        records = [(base + i * page, pages[i], None) for i in range(n)]
        t0 = make_thread(31, base + 10 * page, full[10 * page:50 * page], 31)
        src = os.path.join(tmp, "many.dmp")
        fixtures.build_thread_dump(src, threads=[t0], records=records)
        redacts = [(base + 0, base + 7),
                   (base + (n // 2) * page + 5, base + (n // 2) * page + 9)]
        out = os.path.join(tmp, "many.out.dmp")
        res = redact_dump(src, out, redacts)
        # 全部相邻视图应合并为单一物理段
        assert res.data_segment_count == 1
        verify_output(src, out, redacts, expect_threads=1, expect_records=n)
        od = IndependentDump(out)
        assert od.view_bytes(base)[:7] == b"\x00" * 7
        print("test_many_records_merge_and_linear_behaviour OK")


def test_existing_target_is_never_overwritten():
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        rng = random.Random(14)
        data = bytes(rng.randrange(256) for _ in range(0x1000))
        t0 = make_thread(17, 0xF0000, data, 14)
        src = os.path.join(tmp, "src.dmp")
        fixtures.build_thread_dump(src, threads=[t0],
                                   records=[(0xF0000, data, None)])
        out = os.path.join(tmp, "out.dmp")
        marker = b"DO-NOT-OVERWRITE-ME"
        with open(out, "wb") as f:
            f.write(marker)
        try:
            redact_dump(src, out, [(0xF0000, 0xF0010)])
        except FileExistsError:
            pass
        else:
            raise AssertionError("目标已存在时应当拒绝发布")
        assert open(out, "rb").read() == marker
        assert not [n for n in os.listdir(tmp) if n.endswith(".tmp")]
        # 换一个不存在的目标即可成功
        ok = os.path.join(tmp, "out2.dmp")
        redact_dump(src, ok, [(0xF0000, 0xF0010)])
        verify_output(src, ok, [(0xF0000, 0xF0010)],
                      expect_threads=1, expect_records=1)
        print("test_existing_target_is_never_overwritten OK")


def test_no_redaction_intersection_repacks_without_tail():
    with tempfile.TemporaryDirectory(dir=BIG_TMP) as tmp:
        rng = random.Random(13)
        data = bytes(rng.randrange(256) for _ in range(0x800))
        t0 = make_thread(16, 0xE0000, data, 13)
        src = os.path.join(tmp, "src.dmp")
        fixtures.build_thread_dump(
            src, threads=[t0], records=[(0xE0000, data, None)],
            extra_unknown_stream=True,
        )
        out = os.path.join(tmp, "out.dmp")
        redact_dump(src, out, [(0x1000, 0x2000)])  # 与采集地址不相交
        verify_output(src, out, [(0x1000, 0x2000)],
                      expect_threads=1, expect_records=1)
        print("test_no_redaction_intersection OK")


if __name__ == "__main__":
    test_basic_redaction_preserves_everything()
    test_redaction_block_sizes_and_unaligned_ranges()
    test_same_physical_location_different_virtual_addresses()
    test_conflict_reports_virtual_address_and_publishes_nothing()
    test_format_errors_are_distinguishable_and_recoverable()
    test_truncated_header_directory_and_thread_table()
    test_tail_and_gap_bytes_are_dropped()
    test_zero_length_and_missing_addresses()
    test_bad_redaction_ranges()
    test_adjacent_and_empty_ranges_merge()
    test_idempotent_redaction()
    test_many_records_merge_and_linear_behaviour()
    test_acceptance_8mib_global_three_4mib_stacks_under_12mib()
    test_existing_target_is_never_overwritten()
    test_no_redaction_intersection_repacks_without_tail()
    print("ALL REDACT TESTS PASSED")
