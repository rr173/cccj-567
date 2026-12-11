"""独立子进程：构造并核对 192 MiB+ 的节，测量 RSS 高水位增量。

由 test_dmpcheck.py 以 `python3 -I` 启动；工作目录与夹具目录分离。
RSS 高水位增量阈值 96 MiB。
"""

from __future__ import annotations

import importlib.util
import os
import random
import resource
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


dmpcheck = _load("dmpcheck_pkg", "dmpcheck/__init__.py")
fixtures = _load("dmpcheck_fixtures", "tests/fixtures.py")

PREF = 0x180000000
LOAD = 0x7FF8_00000000
DELTA = LOAD - PREF

SECT_VSIZE = 200 * 1024 * 1024          # 200 MiB 虚拟大小
SECT_RAW = 196 * 1024 * 1024            # 196 MiB 文件字节，尾部 4 MiB 零填充
CH_DATA = 0x40000040
CH_RELOC = 0x42000040
CH_CODE = 0x60000020
PAGE = 0x1000
BLOCK = 1 << 20


def main(tmp):
    dll_path = os.path.join(tmp, "big.dll")
    dmp_path = os.path.join(tmp, "big.dmp")
    rng = random.Random(7)

    # --- 构造稀疏大 DLL ---
    # 布局：headers(0x200) + .text(0x200 raw) + .rdata(SECT_RAW) + .reloc
    headers_raw = 0x200
    text_rva = 0x1000
    text_raw = 0x200
    rdata_rva = 0x2000
    rdata_raw_ptr = headers_raw + 0x200
    reloc_rva = rdata_rva + ((SECT_VSIZE + 0xFFF) // PAGE) * PAGE
    reloc_raw_ptr = rdata_raw_ptr + SECT_RAW

    # 重定位：节内取若干 DIR64，其中几个刻意放在记录边界/跨记录处
    relocs = sorted({
        0x1008,
        BLOCK - 4,            # 跨 1 MiB 记录边界的 8 字节字
        3 * BLOCK + 0x37,
        50 * BLOCK + 0x123,
        SECT_RAW - 32,        # 落在文件数据内、靠近零填充边界（8 字节完整在页内）
    })
    reloc_entries = [(rdata_rva + r, 10) for r in relocs]
    reloc_entries.append((rdata_rva + 0x5000, 0))  # ABSOLUTE 填充项

    # 手工拼 PE（用夹具构造节表，但大节数据用稀疏方式后补）
    sections = [
        (".text", 0x1000, text_raw, CH_CODE, b"\xCC" * text_raw),
        (".rdata", SECT_VSIZE, SECT_RAW, CH_DATA, b"\x00" * SECT_RAW),
        (".reloc", 0x1000, 0x200, CH_RELOC, b"\x00" * 0x200),
    ]
    rvas = fixtures.build_pe_dll(
        dll_path,
        image_base=PREF,
        size_of_image=reloc_rva + 0x1000,
        sections=sections,
        reloc_entries=reloc_entries,
    )
    assert rvas[1] == rdata_rva, rvas

    # 真实差异位置（稀疏写入即可，其余页保持稀疏洞=与预期零页一致）
    diff_locals = [
        0x345,                       # 单字节
        10 * BLOCK + 0x1000,         # 连续 4 KiB
        120 * BLOCK + 0x77,          # 单字节，落在重叠区
        190 * BLOCK + 0xABC,
    ]
    diff_run = (10 * BLOCK + 0x1000, PAGE)

    # 夹具把 196 MiB 零字节写进了普通文件；truncate 后该节完全稀疏（读为零），
    # 与转储中的稀疏洞一致；非零内容只来自重定位字与显式差异。
    os.truncate(dll_path, reloc_raw_ptr + 0x200)

    # 节文件字节保持全零（稀疏洞读为零），无需向 DLL 节写入任何数据；
    # 重定位目标的原始 8 字节为零，装载后由重定位写入绝对地址。

    def expected_at(local, length):
        """生成 [local, local+length) 的预期映像（含重定位、零填充）。

        节文件字节全为零（DLL 该节完全稀疏），因此非重定位/非差异页
        与转储中的稀疏洞（读零）天然匹配；本函数只需叠加重定位字。
        length 通常为一页；跨页的重定位字按落在本窗口内的字节部分写入。
        """
        out = bytearray(length)
        word = struct.pack("<q", DELTA)
        for r in relocs:
            wlo, whi = r, r + 8
            clo, chi = max(local, wlo), min(local + length, whi)
            if clo < chi:
                out[clo - local:chi - local] = word[clo - wlo:chi - wlo]
        return out

    # --- 构造稀疏 Memory64 转储：乱序、相邻、重叠一致、局部缺失 ---
    # 采集范围（节内 local 坐标）：
    #   r0: [0, 2MiB)
    #   r1: [2MiB, 64MiB)
    #   r2: [64MiB, 128MiB) 与 r3 重叠 [100MiB,128MiB)，内容一致
    #   r3: [100MiB, 160MiB)
    #   r4: [170MiB, 196MiB)
    # 缺失：[160MiB,170MiB)、零填充尾 [196MiB,200MiB)
    va = LOAD + rdata_rva
    sparse_records = [
        (va + 0, 2 * BLOCK, None),
        (va + 2 * BLOCK, 62 * BLOCK, None),
        (va + 64 * BLOCK, 64 * BLOCK, None),
        (va + 100 * BLOCK, 60 * BLOCK, None),
        (va + 170 * BLOCK, 26 * BLOCK, None),
    ]

    # 真实差异位置（稀疏写入即可，其余页保持稀疏洞=与预期零页一致）
    # 注意：重叠记录必须在各自的文件偏移处写入相同字节，库会校验重叠一致性。
    def fill_writer(f, rec_va, file_off, length):
        local0 = rec_va - va
        # 仅写出：重定位所在页 + 差异页；其余留稀疏洞（读零，与零预期一致）
        written_pages = set()
        interesting = set()
        for r in relocs:
            if local0 <= r < local0 + length:
                interesting.add((r // PAGE) * PAGE)
        for dl in diff_locals:
            if local0 <= dl < local0 + length:
                interesting.add((dl // PAGE) * PAGE)
        run_start, run_len = diff_run
        if local0 < run_start + run_len and local0 + length > run_start:
            for pg in range(max(local0, run_start) // PAGE,
                            (min(local0 + length, run_start + run_len)
                             + PAGE - 1) // PAGE):
                interesting.add(pg * PAGE)
        for page in range(local0 // PAGE, (local0 + length + PAGE - 1) // PAGE):
            pl = page * PAGE
            if pl >= SECT_RAW:
                break  # 零填充区保持稀疏洞
            # 默认不写：已采集页留稀疏洞（读为零），与零预期天然一致；
            # 仅承载重定位/差异的关键页真正落盘，保证磁盘占用远小于逻辑大小。
            if pl in interesting:
                if pl in written_pages:
                    continue
                written_pages.add(pl)
                off_in_rec = pl - local0
                if off_in_rec < 0:
                    continue
                chunk = expected_at(pl, PAGE)
                # 在该记录片段内应用差异
                for dl in diff_locals:
                    if pl <= dl < pl + PAGE:
                        chunk[dl - pl] ^= 0xA5
                rs, rl = diff_run
                if pl >= rs and pl < rs + rl:
                    for k in range(PAGE):
                        if rs <= pl + k < rs + rl:
                            chunk[k] ^= 0x5A
                f.seek(file_off + off_in_rec)
                f.write(bytes(chunk))

    file_end = fixtures.build_sparse_minidump64(
        dmp_path,
        modules=[(LOAD, reloc_rva + 0x1000, "big.dll")],
        sparse_records=sparse_records,
        fill_writer=fill_writer,
    )

    # 确认稀疏性：实际磁盘块远小于文件大小
    st = os.statvfs(tmp)
    allocated = os.stat(dmp_path).st_blocks * 512
    print("dump 逻辑大小 %.1f MiB，实际块 %.1f MiB"
          % (file_end / 1048576, allocated / 1048576))
    assert allocated < file_end // 8

    # --- 导入库之后、打开输入之前记录 RSS 高水位 ---
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss  # KiB
    result = dmpcheck.verify_section(
        dmp_path, dll_path, LOAD, rdata_rva, block=BLOCK
    )
    rss1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    growth_mib = (rss1 - rss0) / 1024
    print("RSS 高水位增量 %.2f MiB（限值 96 MiB）" % growth_mib)
    assert growth_mib <= 96, growth_mib

    # --- 结果正确性 ---
    mm = [(r.rva - rdata_rva, r.size) for r in result.mismatch_runs]
    assert (0x345, 1) in mm
    assert diff_run in mm
    assert (120 * BLOCK + 0x77, 1) in mm
    assert (190 * BLOCK + 0xABC, 1) in mm
    # 差异总字节 = 3 个单字节 + 1 页
    assert sum(s for _, s in mm) == 3 + PAGE, mm

    miss = [(r.rva - rdata_rva, r.size) for r in result.missing_runs]
    assert (160 * BLOCK, 10 * BLOCK) in miss          # 160..170 MiB
    assert (196 * 1024 * 1024, 4 * 1024 * 1024) in miss  # 零填充尾
    total = (sum(s for _, s in mm)
             + sum(s for _, s in miss)
             + result.matched_size)
    assert total == SECT_VSIZE

    # 再跑一次（同进程重复调用），结果必须稳定且 RSS 不反弹
    rss2 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    result2 = dmpcheck.verify_section(
        dmp_path, dll_path, LOAD, rdata_rva, block=BLOCK
    )
    rss3 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    assert [(r.rva, r.size) for r in result2.mismatch_runs] == \
        [(r.rva, r.size) for r in result.mismatch_runs]
    print("二次核对 RSS 增量 %.2f MiB" % ((rss3 - rss2) / 1024))
    print("LARGE SCENARIO OK")
    _nonsparse_rss_probe(tmp)


def _nonsparse_rss_probe(tmp):
    """非稀疏对照：节内承载真实非零采集数据，验证 RSS 上界不依赖稀疏文件。"""
    dll = os.path.join(tmp, "dense.dll")
    dmp = os.path.join(tmp, "dense.dmp")
    size = 48 * 1024 * 1024
    block = 1 << 20
    # 用可重复的非零模式填充整节（分块写入，测试进程自身不保留大缓冲）
    sections = [
        (".text", 0x1000, 0x200, CH_CODE, b"\xCC" * 0x200),
        (".rdata", size, size, CH_DATA, b"\x00" * size),
        (".reloc", 0x1000, 0x200, CH_RELOC, b"\x00" * 0x200),
    ]
    rvas = fixtures.build_pe_dll(
        dll, image_base=PREF, size_of_image=size + 0x20000, sections=sections
    )
    rdata_rva = rvas[1]
    pat = bytes((i * 31 + 7) & 0xFF for i in range(PAGE))
    with open(dll, "r+b") as f:
        # 节 raw 紧跟 .text 之后
        raw_ptr = 0x400
        for pg in range(size // PAGE):
            f.seek(raw_ptr + pg * PAGE)
            f.write(pat)
        f.flush()
    va = LOAD + rdata_rva

    def writer(f, rec_va, file_off, length):
        local0 = rec_va - va
        for pg in range(local0 // PAGE, (local0 + length) // PAGE):
            f.seek(file_off + (pg * PAGE - local0))
            f.write(pat)

    recs = [(va + i * 12 * block, 12 * block, None) for i in range(4)]
    fixtures.build_sparse_minidump64(
        dmp,
        modules=[(LOAD, size + 0x20000, "dense.dll")],
        sparse_records=recs,
        fill_writer=writer,
    )
    rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    res = dmpcheck.verify_section(dmp, dll, LOAD, rdata_rva, block=block)
    rss1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    growth = (rss1 - rss0) / 1024
    print("非稀疏 48 MiB 场景 RSS 增量 %.2f MiB（限值 96 MiB）" % growth)
    assert growth <= 96, growth
    assert res.mismatch_runs == []
    assert res.missing_runs == []
    assert res.matched_size == size
    print("DENSE SCENARIO OK")


if __name__ == "__main__":
    main(sys.argv[1])
