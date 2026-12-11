"""dmpcheck -- 归档核对：将 Windows Minidump 中采集到的只读数据节与同版 PE32+ DLL
按实际装载基址重定位后的预期内容逐字节核对。

入口
----
verify_section(dump_path, dll_path, load_base, section_rva, *, block=1 << 20)
    -> SectionVerification

输入有格式问题时抛出 DumpFormatError 的可区分子类，消息携带相关文件位置或地址。
核对失败不留下全局状态，同一进程随后仍可核对合法输入。

设计要点
--------
* 分块流式处理：任意时刻驻留内存为常数个 block 大小的缓冲，与节大小无关。
* 内存记录先裁剪到目标节虚拟地址范围，重叠部分逐字节比对一致性后再合并。
* 预期字节 = DLL 节文件字节 + 零填充，再叠加 IMAGE_REL_BASED_DIR64 重定位。
* 块内分类用大整数按位运算（C 层）完成，避免对 192 MiB 数据做 Python 逐字节循环。
"""

from __future__ import annotations

import bisect
import os
import struct
from dataclasses import dataclass, field

from .redact import (
    RedactionRangeError,
    RedactionResult,
    StreamDirectoryError,
    SystemInfoError,
    ThreadTableError,
    redact_dump,
)

__all__ = [
    "DumpFormatError",
    "DumpMagicError",
    "ModuleTableError",
    "MemoryRecordError",
    "RelocationError",
    "RelocationBoundaryError",
    "OverlapConflictError",
    "MismatchRun",
    "MissingRun",
    "SectionVerification",
    "verify_section",
    # 脱敏发布（redact_dump 的异常类见 dmpcheck.redact）
    "StreamDirectoryError",
    "SystemInfoError",
    "ThreadTableError",
    "RedactionRangeError",
    "RedactionResult",
    "redact_dump",
]

# ---------------------------------------------------------------------------
# 错误类型：彼此可区分，消息中携带文件位置或地址
# ---------------------------------------------------------------------------


class DumpFormatError(Exception):
    """所有可区分格式错误的基类。"""


class DumpMagicError(DumpFormatError):
    """转储不是 Minidump（签名 / 版本 / 实现判定字段不对，或头部被截断）。"""


class ModuleTableError(DumpFormatError):
    """模块列表流或其中的模块表项被截断，或找不到指定装载基址的模块。"""


class MemoryRecordError(DumpFormatError):
    """内存列表流被截断，或内存记录指向转储文件之外。"""


class RelocationError(DumpFormatError):
    """参与核对的基址重定位块被截断或含不支持的重定位项。"""


class RelocationBoundaryError(DumpFormatError):
    """DIR64 目标与所选节相交，但其 8 字节字跨出节边界。"""


class OverlapConflictError(DumpFormatError):
    """重叠内存记录在同一地址给出了不同的采集字节。"""


# ---------------------------------------------------------------------------
# 结果数据结构
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MismatchRun:
    """已采集且与预期不同的连续区间，地址为模块 RVA。"""

    rva: int
    size: int


@dataclass(frozen=True)
class MissingRun:
    """转储未采集的连续区间，地址为模块 RVA。"""

    rva: int
    size: int


@dataclass
class SectionVerification:
    section_rva: int
    virtual_size: int
    load_base: int
    preferred_base: int
    mismatch_runs: list = field(default_factory=list)
    missing_runs: list = field(default_factory=list)

    @property
    def matched_size(self) -> int:
        """已采集且与预期一致的字节数。"""
        accounted = sum(r.size for r in self.mismatch_runs) + sum(
            r.size for r in self.missing_runs
        )
        return self.virtual_size - accounted


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

_HEADER_SIZE = 32
_SIG = b"MDMP"
_SUPPORTED_VERSION = (0xA793, 0x0000)  # (VersionLow/Reserved, VersionHigh)
_MODULE_LIST_STREAM = 4
_MEMORY_LIST_STREAM = 5
_MEMORY64_LIST_STREAM = 9

_MINIDUMP_MODULE_SIZE = 108
_DIR_ENTRY_SIZE = 12
_MEMORY_DESCRIPTOR_SIZE = 16

_IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
_IMAGE_SCN_MEM_DISCARDABLE = 0x02000000
_IMAGE_FILE_DLL = 0x2000
_IMAGE_FILE_MACHINE_AMD64 = 0x8664
_PE32_MAGIC = 0x20B

_REL_ABSOLUTE = 0
_REL_DIR64 = 10
_RELOC_BLOCK_HEADER = 8
_RELOC_ENTRY = 2
_PAGE_SIZE = 0x1000


def _u16(b, off):
    return struct.unpack_from("<H", b, off)[0]


def _u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def _u64(b, off):
    return struct.unpack_from("<Q", b, off)[0]


def _read_at(f, offset, size, what):
    f.seek(offset)
    data = f.read(size)
    if len(data) != size:
        raise DumpFormatError(
            "%s 被截断：文件偏移 %#x 处需要 %d 字节，实际读到 %d 字节"
            % (what, offset, size, len(data))
        )
    return data


# ---------------------------------------------------------------------------
# Minidump 解析
# ---------------------------------------------------------------------------


def _parse_directory(f, file_size):
    hdr = _read_at(f, 0, _HEADER_SIZE, "minidump 头部")
    if hdr[:4] != _SIG:
        raise DumpMagicError(
            "minidump 签名错误：文件偏移 0 处为 %r，预期 %r" % (hdr[:4], _SIG)
        )
    if (_u16(hdr, 4), _u16(hdr, 6)) != _SUPPORTED_VERSION:
        raise DumpMagicError(
            "minidump 版本不支持：文件偏移 0x4 处版本字段为 %#06x/%#06x，"
            "预期 %#06x/%#06x"
            % (_u16(hdr, 4), _u16(hdr, 6), *_SUPPORTED_VERSION)
        )
    impl = _u32(hdr, 8)
    if impl != 0:
        raise DumpMagicError(
            "minidump 实现判定字段非零：文件偏移 0x8 处为 %#x，预期 0" % impl
        )
    stream_count = _u32(hdr, 12)
    dir_rva = _u32(hdr, 16)
    if stream_count > (file_size // _DIR_ENTRY_SIZE) + 1:
        raise DumpFormatError(
            "流目录条目数 %d 超出文件容量（计数位于文件偏移 0xc）" % stream_count
        )
    dir_data = _read_at(
        f, dir_rva, stream_count * _DIR_ENTRY_SIZE, "minidump 流目录"
    )
    streams = {}
    for i in range(stream_count):
        e = i * _DIR_ENTRY_SIZE
        stream_type = _u32(dir_data, e)
        data_size = _u32(dir_data, e + 4)
        data_rva = _u32(dir_data, e + 8)
        if data_rva > file_size or data_rva + data_size > file_size:
            raise DumpFormatError(
                "流目录第 %d 项（流类型 %d）指向文件外：位置 %#x+%#x，文件大小 %#x"
                % (i, stream_type, data_rva, data_size, file_size)
            )
        streams.setdefault(stream_type, (data_rva, data_size))
    return streams


def _find_module(f, streams, load_base):
    if _MODULE_LIST_STREAM not in streams:
        raise ModuleTableError(
            "转储缺少 ModuleListStream（流类型 %d），无法定位模块"
            % _MODULE_LIST_STREAM
        )
    rva, size = streams[_MODULE_LIST_STREAM]
    if size < 4:
        raise ModuleTableError(
            "ModuleListStream 被截断：流位置 %#x 处连模块计数（4 字节）都不完整" % rva
        )
    data = _read_at(f, rva, size, "ModuleListStream")
    count = _u32(data, 0)
    need = 4 + count * _MINIDUMP_MODULE_SIZE
    if size < need:
        raise ModuleTableError(
            "模块表被截断：流位置 %#x 声明 %d 个模块，需要 %#x 字节，流实际 %#x 字节"
            % (rva, count, need, size)
        )
    for i in range(count):
        off = 4 + i * _MINIDUMP_MODULE_SIZE
        base = _u64(data, off)
        if base == load_base:
            return base, _u32(data, off + 8)  # SizeOfImage
    raise ModuleTableError(
        "模块表（%d 个模块）中找不到装载基址为 %#x 的模块" % (count, load_base)
    )


def _parse_memory_streams(f, streams, file_size):
    """返回内存记录列表 [(va_start, va_end, file_offset), ...]。"""
    if _MEMORY64_LIST_STREAM in streams:
        rva, size = streams[_MEMORY64_LIST_STREAM]
        if size < 16:
            raise MemoryRecordError(
                "Memory64ListStream 头部被截断：流位置 %#x，长度 %#x（至少 16 字节）"
                % (rva, size)
            )
        data = _read_at(f, rva, size, "Memory64ListStream")
        count = _u64(data, 0)
        base_rva = _u64(data, 8)
        need = 16 + count * 16
        if size < need:
            raise MemoryRecordError(
                "Memory64ListStream 描述符表被截断：流位置 %#x 声明 %d 条记录，"
                "需要 %#x 字节，流实际 %#x 字节" % (rva, count, need, size)
            )
        records = []
        cursor = base_rva
        for i in range(count):
            desc = 16 + i * 16
            start = _u64(data, desc)
            length = _u64(data, desc + 8)
            end = start + length
            if end < start:
                raise MemoryRecordError(
                    "Memory64ListStream 第 %d 条记录虚拟地址回绕：%#x+%#x"
                    % (i, start, length)
                )
            if cursor > file_size or cursor + length > file_size:
                raise MemoryRecordError(
                    "Memory64ListStream 第 %d 条记录指向文件外：文件偏移 %#x+%#x，"
                    "文件大小 %#x（记录虚拟地址 %#x）"
                    % (i, cursor, length, file_size, start)
                )
            if length:
                records.append((start, end, cursor))
            cursor += length
        return records

    if _MEMORY_LIST_STREAM in streams:
        rva, size = streams[_MEMORY_LIST_STREAM]
        if size < 4:
            raise MemoryRecordError(
                "MemoryListStream 被截断：流位置 %#x 处连记录计数（4 字节）都不完整"
                % rva
            )
        data = _read_at(f, rva, size, "MemoryListStream")
        count = _u32(data, 0)
        need = 4 + count * _MEMORY_DESCRIPTOR_SIZE
        if size < need:
            raise MemoryRecordError(
                "MemoryListStream 被截断：流位置 %#x 声明 %d 条记录，需要 %#x 字节，"
                "流实际 %#x 字节" % (rva, count, need, size)
            )
        records = []
        for i in range(count):
            off = 4 + i * _MEMORY_DESCRIPTOR_SIZE
            start = _u64(data, off)
            length = _u32(data, off + 8)
            loc_rva = _u32(data, off + 12)
            end = start + length
            if end < start:
                raise MemoryRecordError(
                    "MemoryListStream 第 %d 条记录虚拟地址回绕：%#x+%#x"
                    % (i, start, length)
                )
            if loc_rva > file_size or loc_rva + length > file_size:
                raise MemoryRecordError(
                    "MemoryListStream 第 %d 条记录指向文件外：文件偏移 %#x+%#x，"
                    "文件大小 %#x（记录虚拟地址 %#x）"
                    % (i, loc_rva, length, file_size, start)
                )
            if length:
                records.append((start, end, loc_rva))
        return records

    raise MemoryRecordError(
        "转储中既没有 MemoryListStream（流类型 %d）也没有 Memory64ListStream（流类型 %d）"
        % (_MEMORY_LIST_STREAM, _MEMORY64_LIST_STREAM)
    )


# ---------------------------------------------------------------------------
# PE32+ 解析（仅本任务所需；不把整个 DLL 读入内存）
# ---------------------------------------------------------------------------


@dataclass
class _Section:
    rva: int
    virtual_size: int
    raw_size: int
    raw_ptr: int
    characteristics: int


@dataclass
class _PeInfo:
    image_base: int
    size_of_image: int
    reloc_rva: int
    reloc_size: int
    section_rva: int
    section_vsize: int
    section_raw_size: int
    section_raw_ptr: int
    section_characteristics: int
    sections: list


def _rva_to_raw(pe, rva, size):
    """把 RVA 区间转换为文件偏移；落在未映射（零填充）范围则返回 None。"""
    for s in pe.sections:
        if s.rva <= rva < s.rva + max(s.virtual_size, s.raw_size):
            local = rva - s.rva
            if local + size <= s.raw_size:
                return s.raw_ptr + local
            return None
    return None


def _parse_pe(f, file_size, target_rva):
    if file_size < 0x40:
        raise DumpFormatError("DLL 文件过小，连 DOS 头都不完整")
    dos = _read_at(f, 0, 0x40, "DOS 头")
    if dos[:2] != b"MZ":
        raise DumpFormatError(
            "DLL 的 DOS 头魔数错误：文件偏移 0 处为 %r，预期 b'MZ'" % dos[:2]
        )
    e_lfanew = _u32(dos, 0x3C)
    if e_lfanew <= 0 or e_lfanew + 24 > file_size:
        raise DumpFormatError("DLL 的 e_lfanew=%#x 越界" % e_lfanew)
    if _read_at(f, e_lfanew, 4, "PE 签名") != b"PE\x00\x00":
        raise DumpFormatError(
            "DLL 的 PE 签名错误：文件偏移 %#x 处不是 b'PE\\x00\\x00'" % e_lfanew
        )
    coff = _read_at(f, e_lfanew + 4, 20, "COFF 头")
    machine = _u16(coff, 0)
    num_sections = _u16(coff, 2)
    size_opt_hdr = _u16(coff, 16)
    characteristics = _u16(coff, 18)
    if machine != _IMAGE_FILE_MACHINE_AMD64:
        raise DumpFormatError(
            "仅支持 AMD64 (机器类型 %#x) 映像，DLL 机器类型为 %#x"
            % (_IMAGE_FILE_MACHINE_AMD64, machine)
        )
    if not (characteristics & _IMAGE_FILE_DLL):
        raise DumpFormatError("输入 PE 不是 DLL（IMAGE_FILE_DLL 特性未置位）")
    opt_off = e_lfanew + 24
    if size_opt_hdr < 112:
        raise DumpFormatError(
            "DLL 可选头长度 %d 小于 PE32+ 最小值 112" % size_opt_hdr
        )
    opt = _read_at(f, opt_off, 112, "PE32+ 可选头固定部分")
    if _u16(opt, 0) != _PE32_MAGIC:
        raise DumpFormatError(
            "仅支持 PE32+ 可选头（magic %#x），DLL magic 为 %#x"
            % (_PE32_MAGIC, _u16(opt, 0))
        )
    # PE32+ 可选头固定字段偏移（相对可选头起点）
    image_base = _u64(opt, 24)
    size_of_image = _u32(opt, 56)
    num_dirs = _u32(opt, 108)
    reloc_rva = reloc_size = 0
    if num_dirs > 5 and size_opt_hdr >= 112 + 6 * 8:
        d = _read_at(f, opt_off + 112 + 5 * 8, 8, "基址重定位数据目录")
        reloc_rva, reloc_size = _u32(d, 0), _u32(d, 4)

    table_off = opt_off + size_opt_hdr
    table_bytes = num_sections * 40
    if table_off + table_bytes > file_size:
        raise DumpFormatError("DLL 节表超出文件范围")
    table = _read_at(f, table_off, table_bytes, "节表")

    all_sections = []
    chosen = None
    for i in range(num_sections):
        s = i * 40
        vaddr = _u32(table, s + 12)
        vsize = _u32(table, s + 8)
        raw_size = _u32(table, s + 16)
        raw_ptr = _u32(table, s + 20)
        chars = _u32(table, s + 36)
        all_sections.append(
            _Section(vaddr, vsize, raw_size, raw_ptr, chars)
        )
        span = max(vsize, raw_size)
        if vaddr <= target_rva < vaddr + span:
            if chosen is not None:
                raise DumpFormatError(
                    "目标 RVA %#x 同时落在多个节范围内，DLL 节表存在歧义" % target_rva
                )
            chosen = (vaddr, vsize, raw_size, raw_ptr, chars)
    if chosen is None:
        raise DumpFormatError("目标 RVA %#x 不属于 DLL 的任何节" % target_rva)
    vaddr, vsize, raw_size, raw_ptr, chars = chosen
    if vaddr != target_rva:
        raise DumpFormatError(
            "目标 RVA %#x 不是节起始 RVA（所属节起始为 %#x）" % (target_rva, vaddr)
        )
    if vsize == 0:
        raise DumpFormatError("所选节虚拟大小为 0，无可核对内容")
    if raw_ptr > file_size or raw_ptr + raw_size > file_size:
        raise DumpFormatError(
            "所选节原始数据超出 DLL 文件：raw %#x+%#x，文件大小 %#x"
            % (raw_ptr, raw_size, file_size)
        )
    if not (chars & _IMAGE_SCN_CNT_INITIALIZED_DATA):
        raise DumpFormatError(
            "所选节（RVA %#x）缺少 IMAGE_SCN_CNT_INITIALIZED_DATA，不是初始化数据节"
            % target_rva
        )
    if chars & _IMAGE_SCN_MEM_DISCARDABLE:
        raise DumpFormatError(
            "所选节（RVA %#x）带 IMAGE_SCN_MEM_DISCARDABLE，不能作为核对目标"
            % target_rva
        )
    return _PeInfo(
        image_base=image_base,
        size_of_image=size_of_image,
        reloc_rva=reloc_rva,
        reloc_size=reloc_size,
        section_rva=vaddr,
        section_vsize=vsize,
        section_raw_size=raw_size,
        section_raw_ptr=raw_ptr,
        section_characteristics=chars,
        sections=all_sections,
    )


def _parse_relocations(f, pe, sec_start, sec_end):
    """返回节内 DIR64 目标 RVA 的有序列表；校验截断与跨节边界。"""
    targets = []
    if not pe.reloc_rva or not pe.reloc_size:
        return targets
    reloc_off = _rva_to_raw(pe, pe.reloc_rva, pe.reloc_size)
    if reloc_off is None:
        raise RelocationError(
            "基址重定位目录 RVA %#x+%#x 未完全映射到 DLL 文件原始数据"
            % (pe.reloc_rva, pe.reloc_size)
        )
    if reloc_off + pe.reloc_size > os.fstat(f.fileno()).st_size:
        raise RelocationError(
            "基址重定位目录超出 DLL 文件：文件偏移 %#x+%#x"
            % (reloc_off, pe.reloc_size)
        )
    data = _read_at(f, reloc_off, pe.reloc_size, "基址重定位目录 (.reloc)")
    n = len(data)
    pos = 0
    while pos < n:
        if n - pos < _RELOC_BLOCK_HEADER:
            raise RelocationError(
                "重定位块头部被截断：.reloc 文件偏移 %#x 处仅剩 %d 字节（需要 8 字节）"
                % (pe.reloc_rva + pos, n - pos)
            )
        page_rva = _u32(data, pos)
        block_size = _u32(data, pos + 4)
        page_hi = page_rva + _PAGE_SIZE
        # 块页与节相交，或块页紧邻节首（其中的 8 字节字可能跨入节内），
        # 均视为参与核对，需要完整结构校验。
        participates = page_rva < sec_end and page_hi >= sec_start
        if block_size < _RELOC_BLOCK_HEADER or (block_size - 8) % _RELOC_ENTRY != 0:
            if participates:
                raise RelocationError(
                    "参与核对的重定位块大小非法：页 RVA %#x，块大小 %#x"
                    "（.reloc 偏移 %#x）"
                    % (page_rva, block_size, pe.reloc_rva + pos)
                )
            break
        if pos + block_size > n:
            if participates:
                raise RelocationError(
                    "参与核对的重定位块被截断：页 RVA %#x 的块声明 %#x 字节，"
                    ".reloc 偏移 %#x 处仅剩 %#x 字节"
                    % (page_rva, block_size, pe.reloc_rva + pos, n - pos)
                )
            break
        end = pos + block_size
        if participates:
            p = pos + _RELOC_BLOCK_HEADER
            while p < end:
                entry = _u16(data, p)
                kind = entry >> 12
                target = page_rva + (entry & 0x0FFF)
                if kind == _REL_DIR64:
                    word_lo, word_hi = target, target + 8
                    intersects = word_lo < sec_end and word_hi > sec_start
                    if intersects:
                        # 字与节相交却不完整落在节内：跨出节首或节尾，拒绝
                        if word_lo < sec_start or word_hi > sec_end:
                            raise RelocationBoundaryError(
                                "DIR64 目标 RVA %#x 的 8 字节字 [%#x, %#x) "
                                "与节 [%#x, %#x) 相交却跨越节边界"
                                % (target, word_lo, word_hi,
                                   sec_start, sec_end)
                            )
                        targets.append(target)
                elif kind == _REL_ABSOLUTE:
                    pass
                else:
                    raise RelocationError(
                        "参与核对的重定位块含不支持的重定位项类型 %d：页 RVA %#x，"
                        "项偏移 %#x（.reloc 文件偏移 %#x）"
                        % (kind, page_rva, entry & 0x0FFF, pe.reloc_rva + p)
                    )
                p += _RELOC_ENTRY
        pos = end
    targets.sort()
    return targets


# ---------------------------------------------------------------------------
# 内存记录裁剪、重叠一致性检查与合并
# ---------------------------------------------------------------------------


def _clip_merge_records(f, records, want_lo, want_hi):
    """裁剪到 [want_lo, want_hi)，排序并合并相邻/重叠记录。

    重叠部分必须字节一致，否则抛 OverlapConflictError（报告冲突虚拟地址）。
    返回互不重叠、按地址排序的 [(va_lo, va_hi, file_offset), ...]。
    """
    clipped = []
    for start, end, foff in records:
        lo = max(start, want_lo)
        hi = min(end, want_hi)
        if lo < hi:
            clipped.append((lo, hi, foff + (lo - start)))
    clipped.sort(key=lambda r: (r[0], r[1]))

    segments = []
    for lo, hi, foff in clipped:
        if not segments or lo > segments[-1][1]:
            segments.append([lo, hi, foff])
            continue
        slo, shi, sfoff = segments[-1]
        if lo < shi:  # 真重叠（相等只是相邻）
            # 交集长度同时受两条记录自身边界约束（处理“完全包含”情形）
            ov = min(shi, hi) - lo
            a = _read_at(f, sfoff + (lo - slo), ov, "重叠内存记录 A")
            b = _read_at(f, foff, ov, "重叠内存记录 B")
            if a != b:
                k = _first_diff(a, b)
                raise OverlapConflictError(
                    "重叠内存记录在虚拟地址 %#x（模块 RVA %#x）处给出不同字节："
                    "%#04x 与 %#04x"
                    % (lo + k, lo + k - want_lo, a[k], b[k])
                )
        if hi > shi:
            new_lo = max(lo, shi)
            segments.append([new_lo, hi, foff + (new_lo - lo)])
    return [(a, b, c) for a, b, c in segments]


def _first_diff(a: bytes, b: bytes) -> int:
    """两个等长 bytes 的首个不同字节下标（全程 C 层，无 Python 逐字节循环）。"""
    # 用整数 XOR 定位非零字节，再换算为字节下标；块大小受 block 约束，开销有界。
    n = len(a)
    x = int.from_bytes(a, "little") ^ int.from_bytes(b, "little")
    if x == 0:
        return -1
    # 最低的非零字节：找到最低置位所在字节
    low_bit = x & -x
    bit_index = low_bit.bit_length() - 1
    return bit_index // 8 if n else -1


# ---------------------------------------------------------------------------
# 块内分类的字节掩码工具（大整数运算在 C 层完成）
# ---------------------------------------------------------------------------

# 字节值 -> 标记值 的转换表
_PRESENT_TABLE = bytes([0xFF if i == 1 else 0 for i in range(256)])
_MISSING_TABLE = bytes([0 if i == 1 else 1 for i in range(256)])
# XOR 字节 -> 1 表示有差异、0 表示一致（未采集字节已先与 present 掩码清零）
_DIFF_TABLE = bytes(1 if i else 0 for i in range(256))


def _runs_of_mark(mark_bytes, mark, base_rva):
    """在 mark_bytes 中找出值 == mark 的连续区间，返回 [(rva, size), ...]。

    全程使用 bytes.find（C 层），Python 层迭代次数仅与区间数成正比。
    """
    runs = []
    n = len(mark_bytes)
    needle = bytes((mark,))
    other = bytes((1 - mark,))
    i = mark_bytes.find(needle)
    while i >= 0:
        j = mark_bytes.find(other, i)
        if j < 0:
            j = n
        runs.append((base_rva + i, j - i))
        i = mark_bytes.find(needle, j)
    return runs


def _append_merged(out, cls, runs):
    """把 (rva, size) 区间追加到 out，相邻则合并为一条连续区间。"""
    for rva, size in runs:
        if out and out[-1].rva + out[-1].size == rva:
            out[-1] = cls(out[-1].rva, out[-1].size + size)
        else:
            out.append(cls(rva, size))


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------


def verify_section(
    dump_path,
    dll_path,
    load_base,
    section_rva,
    *,
    block: int = 1 << 20,
):
    """核对转储中某模块的只读数据节与同版 DLL 重定位后的预期内容。

    参数
    ----
    dump_path:    Minidump (.dmp) 路径
    dll_path:     同版 AMD64 PE32+ DLL 路径
    load_base:    转储模块表中该模块的实际装载基址
    section_rva:  目标只读数据节的起始 RVA
    block:        分块大小（字节），控制常驻内存上界，默认 1 MiB

    返回
    ----
    SectionVerification；mismatch_runs / missing_runs 按模块 RVA 从低到高排列。
    节内其余字节即“已采集且匹配”。

    异常
    ----
    DumpFormatError 的各可区分子类。失败不残留全局状态，可继续核对其他输入。
    """
    if not isinstance(load_base, int) or not (0 <= load_base <= 0xFFFFFFFFFFFFFFFF):
        raise ValueError("load_base 必须是 64 位无符号整数")
    if block < 8192:
        raise ValueError("block 至少为 8192 字节")

    dump_path = os.fspath(dump_path)
    dll_path = os.fspath(dll_path)
    dump_size = os.path.getsize(dump_path)
    dll_size = os.path.getsize(dll_path)

    with open(dump_path, "rb") as df, open(dll_path, "rb") as pf:
        streams = _parse_directory(df, dump_size)
        _base, image_size = _find_module(df, streams, load_base)
        records = _parse_memory_streams(df, streams, dump_size)

        pe = _parse_pe(pf, dll_size, section_rva)
        sec_start = pe.section_rva
        sec_vs = pe.section_vsize
        sec_end = sec_start + sec_vs
        if sec_end > image_size:
            raise ModuleTableError(
                "模块 SizeOfImage=%#x 容纳不下所选节 [%#x, %#x)"
                % (image_size, sec_start, sec_end)
            )

        want_lo = load_base + sec_start
        want_hi = load_base + sec_end
        if want_hi < want_lo:
            raise DumpFormatError("节虚拟地址在 64 位空间回绕")

        reloc_targets = _parse_relocations(pf, pe, sec_start, sec_end)
        delta = struct.unpack(
            "<q", struct.pack("<Q", (load_base - pe.image_base) & 0xFFFFFFFFFFFFFFFF)
        )[0]

        segments = _clip_merge_records(df, records, want_lo, want_hi)

        mismatch_runs: list = []
        missing_runs: list = []

        exp = bytearray(block)
        got = bytearray(block)
        present = bytearray(block)

        rva = sec_start
        remaining = sec_vs
        seg_idx = 0
        seg_count = len(segments)

        while remaining > 0:
            n = min(block, remaining)
            blk_lo = want_lo + (rva - sec_start)
            blk_hi = blk_lo + n

            # --- 构造预期块：零填充 + 文件字节 + DIR64 重定位 ---
            exp[:n] = b"\x00" * n
            local = rva - sec_start
            mapped = min(n, max(0, pe.section_raw_size - local))
            if mapped:
                pf.seek(pe.section_raw_ptr + local)
                raw = pf.read(mapped)
                if len(raw) != mapped:
                    raise DumpFormatError(
                        "DLL 节原始数据读取不足：文件偏移 %#x 需要 %d 字节，实际 %d"
                        % (pe.section_raw_ptr + local, mapped, len(raw))
                    )
                exp[:mapped] = raw
            if delta:
                # 取字起点落在本块内的重定位；跨块的字按落在块内的字节部分写入
                li = bisect.bisect_left(reloc_targets, rva)
                ri = bisect.bisect_left(reloc_targets, rva + n)
                word = struct.pack("<q", delta)
                for t in reloc_targets[li:ri]:
                    wlo, whi = t, t + 8
                    clo, chi = max(rva, wlo), min(rva + n, whi)
                    if clo < chi:
                        exp[clo - rva:chi - rva] = word[
                            clo - wlo:chi - wlo
                        ]

            # --- 采集块：覆盖到的段写入 got，present 记录采集状态 ---
            got[:n] = b"\x00" * n
            present[:n] = b"\x00" * n
            while seg_idx < seg_count and segments[seg_idx][1] <= blk_lo:
                seg_idx += 1
            si = seg_idx
            while si < seg_count and segments[si][0] < blk_hi:
                slo, shi, sfoff = segments[si]
                lo = max(slo, blk_lo)
                hi = min(shi, blk_hi)
                dst = lo - blk_lo
                length = hi - lo
                df.seek(sfoff + (lo - slo))
                data = df.read(length)
                if len(data) != length:
                    raise MemoryRecordError(
                        "内存记录数据读取不足：文件偏移 %#x 需要 %d 字节，实际 %d"
                        % (sfoff + (lo - slo), length, len(data))
                    )
                got[dst:dst + length] = data
                present[dst:dst + length] = b"\x01" * length
                si += 1

            # --- 分类（整数按字节 XOR/与 + C 层查表，逐字节精确无跨字节污染） ---
            xor = int.from_bytes(got[:n], "little") ^ int.from_bytes(exp[:n], "little")
            present_ff = int.from_bytes(
                present[:n].translate(_PRESENT_TABLE), "little"
            )
            xor &= present_ff  # 未采集字节不参与差异判定
            mismatch_mask = xor.to_bytes(n, "little").translate(_DIFF_TABLE)
            _append_merged(
                mismatch_runs, MismatchRun,
                _runs_of_mark(mismatch_mask, 1, rva),
            )
            missing_mask = present[:n].translate(_MISSING_TABLE)
            _append_merged(
                missing_runs, MissingRun,
                _runs_of_mark(missing_mask, 1, rva),
            )

            rva += n
            remaining -= n

        return SectionVerification(
            section_rva=sec_start,
            virtual_size=sec_vs,
            load_base=load_base,
            preferred_base=pe.image_base,
            mismatch_runs=mismatch_runs,
            missing_runs=missing_runs,
        )
