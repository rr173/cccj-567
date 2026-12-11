"""dmpcheck.redact -- Minidump 脱敏发布。

入口
----
redact_dump(dump_path, output_path, redacted_ranges, *, block=1 << 20)
    -> RedactionResult

读入一份标准 AMD64 Minidump（仅处理 SystemInfoStream / ThreadListStream /
MemoryListStream 三种流），按给定的虚拟地址半开区间把所有内存视图（线程栈与
全局内存记录）中已采集的对应字节清零，重写出一份普通读取器可独立打开的新
Minidump：

* 系统信息、线程身份（ThreadId 等）、线程上下文、每个线程栈的虚拟地址范围、
  全局内存记录采集到的地址集合全部保留；
* 落在遮盖区间的已采集字节在全部视图中均为零，其余字节原样保留；未采集的
  地址在输出中依旧不存在；
* 同一虚拟地址的多份采集字节不一致时拒绝发布并报告冲突地址；
* 输出只包含所保留流及其引用的数据，不携带源文件的尾部或空隙内容；
* 先在临时文件上完整构建，成功后以“目标不存在才提交”的原子方式落盘；任何
  失败都不会留下半成品，也不会覆盖已存在的目标（抛 FileExistsError），且不
  保留全局状态。
"""

from __future__ import annotations

import bisect
import os
import struct
import tempfile
from dataclasses import dataclass, field

__all__ = [
    "DumpFormatError",
    "DumpMagicError",
    "StreamDirectoryError",
    "SystemInfoError",
    "ThreadTableError",
    "MemoryRecordError",
    "OverlapConflictError",
    "RedactionRangeError",
    "RedactionResult",
    "redact_dump",
]

# ---------------------------------------------------------------------------
# 错误类型：彼此可区分，消息携带流 / 线程 / 记录 / 虚拟地址信息
# ---------------------------------------------------------------------------


class DumpFormatError(Exception):
    """所有可区分格式错误的基类。"""


class DumpMagicError(DumpFormatError):
    """转储不是 Minidump（签名 / 版本 / 实现判定字段不对，或头部被截断）。"""


class StreamDirectoryError(DumpFormatError):
    """流目录被截断，或目录条目指向文件之外。"""


class SystemInfoError(DumpFormatError):
    """SystemInfoStream 缺失、被截断或不是 AMD64 系统信息。"""


class ThreadTableError(DumpFormatError):
    """ThreadListStream 缺失 / 截断，或线程栈、线程上下文引用的数据不完整。"""


class MemoryRecordError(DumpFormatError):
    """MemoryListStream 缺失 / 截断，或内存记录地址回绕、指向文件之外。"""


class OverlapConflictError(DumpFormatError):
    """多个内存视图在同一虚拟地址给出了不同的采集字节。"""


class RedactionRangeError(ValueError):
    """调用方给出的遮盖区间不合法。"""


# ---------------------------------------------------------------------------
# 结果数据结构
# ---------------------------------------------------------------------------


@dataclass
class RedactionResult:
    """脱敏结果摘要。"""

    output_path: str
    output_size: int
    thread_count: int
    memory_record_count: int
    data_segment_count: int
    redacted_bytes: int
    redacted_ranges: list = field(default_factory=list)  # 合并后的半开区间


# ---------------------------------------------------------------------------
# Minidump 常量与结构尺寸
# ---------------------------------------------------------------------------

_HEADER_SIZE = 32
_SIG = b"MDMP"
_SUPPORTED_VERSION = (0xA793, 0x0000)  # (VersionLow, VersionHigh)
_DIR_ENTRY_SIZE = 12

_THREAD_LIST_STREAM = 3
_MEMORY_LIST_STREAM = 5
_MEMORY64_LIST_STREAM = 9
_SYSTEM_INFO_STREAM = 7

_MINIDUMP_THREAD_SIZE = 48
_MEMORY_DESCRIPTOR_SIZE = 16
# MINIDUMP_THREAD 内的字段偏移
_T_THREAD_ID = 0
_T_STACK_VA = 24
_T_STACK_SIZE = 32
_T_STACK_RVA = 36
_T_CONTEXT_SIZE = 40
_T_CONTEXT_RVA = 44
# MINIDUMP_MEMORY_DESCRIPTOR 内的字段偏移
_M_VA = 0
_M_SIZE = 8
_M_RVA = 12

_IMAGE_FILE_MACHINE_AMD64 = 0x8664
_U32_MAX = 0xFFFFFFFF
_U64_MAX = 0xFFFFFFFFFFFFFFFF
_ALIGN = 4


def _u16(b, off):
    return struct.unpack_from("<H", b, off)[0]


def _u32(b, off):
    return struct.unpack_from("<I", b, off)[0]


def _u64(b, off):
    return struct.unpack_from("<Q", b, off)[0]


def _read_exact(f, offset, size, what):
    f.seek(offset)
    data = f.read(size)
    if len(data) != size:
        raise DumpFormatError(
            "%s 被截断：文件偏移 %#x 处需要 %d 字节，实际读到 %d 字节"
            % (what, offset, size, len(data))
        )
    return data


# ---------------------------------------------------------------------------
# 输入校验
# ---------------------------------------------------------------------------


def _normalize_ranges(redacted_ranges):
    """校验并合并遮盖区间，返回按地址排序、互不重叠、相邻合并的半开区间。"""
    if redacted_ranges is None:
        raise RedactionRangeError("redacted_ranges 不能为空")
    normalized = []
    for index, item in enumerate(redacted_ranges):
        try:
            lo, hi = item
        except (TypeError, ValueError) as exc:
            raise RedactionRangeError(
                "第 %d 个遮盖区间必须是 (start, end) 二元组，实际为 %r"
                % (index, item)
            ) from exc
        if not isinstance(lo, int) or not isinstance(hi, int):
            raise RedactionRangeError(
                "第 %d 个遮盖区间端点必须是整数，实际为 %r" % (index, item)
            )
        if not (0 <= lo <= hi <= _U64_MAX):
            raise RedactionRangeError(
                "第 %d 个遮盖区间越界或倒置：[%#x, %#x)，"
                "要求 0 <= start <= end <= 2^64" % (index, lo, hi)
            )
        if lo < hi:
            normalized.append((lo, hi))
    normalized.sort()
    merged = []
    for lo, hi in normalized:
        if not merged or lo > merged[-1][1]:
            merged.append([lo, hi])
        elif hi > merged[-1][1]:
            merged[-1][1] = hi
    return [(lo, hi) for lo, hi in merged]


# ---------------------------------------------------------------------------
# Minidump 解析（全部结构性校验在此完成）
# ---------------------------------------------------------------------------


def _parse_header_and_directory(f, file_size):
    f.seek(0)
    hdr = f.read(_HEADER_SIZE)
    if len(hdr) != _HEADER_SIZE:
        raise DumpMagicError(
            "minidump 头部被截断：文件偏移 0 处需要 %d 字节，实际读到 %d 字节"
            % (_HEADER_SIZE, len(hdr))
        )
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
        raise StreamDirectoryError(
            "流目录条目数 %d 超出文件容量（计数位于文件偏移 0xc）" % stream_count
        )
    dir_size = stream_count * _DIR_ENTRY_SIZE
    if dir_rva > file_size or dir_rva + dir_size > file_size:
        raise StreamDirectoryError(
            "流目录读不全：目录位置 %#x+%#x 超出文件大小 %#x"
            % (dir_rva, dir_size, file_size)
        )
    dir_data = _read_exact(f, dir_rva, dir_size, "minidump 流目录")
    entries = []
    for i in range(stream_count):
        e = i * _DIR_ENTRY_SIZE
        stream_type = _u32(dir_data, e)
        size = _u32(dir_data, e + 4)
        rva = _u32(dir_data, e + 8)
        if rva > file_size or rva + size > file_size:
            raise StreamDirectoryError(
                "流目录第 %d 项（流类型 %d）指向文件外：位置 %#x+%#x，"
                "文件大小 %#x" % (i, stream_type, rva, size, file_size)
            )
        entries.append((stream_type, rva, size))
    return hdr, entries


def _locate_stream(entries, stream_type):
    found = [e for e in entries if e[0] == stream_type]
    if not found:
        return None
    if len(found) > 1:
        raise StreamDirectoryError(
            "流目录中流类型 %d 出现 %d 次，标准 Minidump 每种流至多一份"
            % (stream_type, len(found))
        )
    return found[0][1], found[0][2]


def _parse_system_info(f, entries):
    loc = _locate_stream(entries, _SYSTEM_INFO_STREAM)
    if loc is None:
        raise SystemInfoError(
            "转储缺少 SystemInfoStream（流类型 %d），无法保留系统信息"
            % _SYSTEM_INFO_STREAM
        )
    rva, size = loc
    if size < 2:
        raise SystemInfoError(
            "SystemInfoStream 被截断：流位置 %#x，长度 %#x（至少 2 字节）"
            % (rva, size)
        )
    blob = _read_exact(f, rva, size, "SystemInfoStream")
    arch = _u16(blob, 0)
    if arch != _IMAGE_FILE_MACHINE_AMD64:
        raise SystemInfoError(
            "仅支持 AMD64 Minidump：SystemInfoStream（流位置 %#x）的"
            "ProcessorArchitecture 为 %#x，预期 %#x"
            % (rva, arch, _IMAGE_FILE_MACHINE_AMD64)
        )
    return blob


@dataclass
class _View:
    """一个内存视图：线程栈或全局内存记录引用的一段已采集字节。"""

    va: int
    size: int
    src_off: int
    kind: str          # "stack" / "memory"
    owner: str         # 诊断用标识（线程 id / 记录序号）
    seg_va: int = 0
    seg_off: int = 0   # 输出文件中所属数据段的文件偏移


@dataclass
class _Thread:
    thread_id: int
    index: int
    struct: bytes
    stack: _View
    context_size: int
    context_rva: int
    context_blob: bytes


def _parse_threads(f, entries, file_size):
    loc = _locate_stream(entries, _THREAD_LIST_STREAM)
    if loc is None:
        raise ThreadTableError(
            "转储缺少 ThreadListStream（流类型 %d），无法保留线程身份、"
            "线程上下文与线程栈" % _THREAD_LIST_STREAM
        )
    rva, size = loc
    if size < 4:
        raise ThreadTableError(
            "ThreadListStream 被截断：流位置 %#x 处连线程计数（4 字节）都不完整"
            % rva
        )
    data = _read_exact(f, rva, size, "ThreadListStream")
    count = _u32(data, 0)
    need = 4 + count * _MINIDUMP_THREAD_SIZE
    if size < need:
        raise ThreadTableError(
            "线程表被截断：流位置 %#x 声明 %d 个线程，需要 %#x 字节，"
            "流实际 %#x 字节" % (rva, count, need, size)
        )
    threads = []
    for i in range(count):
        off = 4 + i * _MINIDUMP_THREAD_SIZE
        struct_bytes = data[off:off + _MINIDUMP_THREAD_SIZE]
        tid = _u32(struct_bytes, _T_THREAD_ID)
        owner = "线程 %d（表序号 %d，ThreadId=%d）" % (i, i, tid)

        stack_va = _u64(struct_bytes, _T_STACK_VA)
        stack_size = _u32(struct_bytes, _T_STACK_SIZE)
        stack_rva = _u32(struct_bytes, _T_STACK_RVA)
        if stack_size == 0:
            raise ThreadTableError(
                "%s 没有栈数据（MINIDUMP_MEMORY_DESCRIPTOR.Size 为 0）" % owner
            )
        if stack_va + stack_size < stack_va:
            raise ThreadTableError(
                "%s 栈虚拟地址回绕：%#x+%#x" % (owner, stack_va, stack_size)
            )
        if stack_rva > file_size or stack_rva + stack_size > file_size:
            raise ThreadTableError(
                "%s 栈指向文件外：文件偏移 %#x+%#x，文件大小 %#x"
                % (owner, stack_rva, stack_size, file_size)
            )

        ctx_size = _u32(struct_bytes, _T_CONTEXT_SIZE)
        ctx_rva = _u32(struct_bytes, _T_CONTEXT_RVA)
        if ctx_size == 0:
            raise ThreadTableError("%s 没有线程上下文（Context.Size 为 0）" % owner)
        if ctx_rva > file_size or ctx_rva + ctx_size > file_size:
            raise ThreadTableError(
                "%s 线程上下文指向文件外：文件偏移 %#x+%#x，文件大小 %#x"
                % (owner, ctx_rva, ctx_size, file_size)
            )
        ctx_blob = _read_exact(
            f, ctx_rva, ctx_size, "%s 的线程上下文" % owner
        )
        threads.append(
            _Thread(
                thread_id=tid,
                index=i,
                struct=bytearray(struct_bytes),
                stack=_View(stack_va, stack_size, stack_rva, "stack", owner),
                context_size=ctx_size,
                context_rva=ctx_rva,
                context_blob=ctx_blob,
            )
        )
    if not threads:
        raise ThreadTableError(
            "ThreadListStream（流位置 %#x）声明 0 个线程，没有可保留的线程栈"
            % rva
        )
    return threads


def _parse_memory_records(f, entries, file_size):
    loc = _locate_stream(entries, _MEMORY_LIST_STREAM)
    if loc is None:
        if _locate_stream(entries, _MEMORY64_LIST_STREAM) is not None:
            raise MemoryRecordError(
                "转储只含 Memory64ListStream（流类型 %d）；本次仅支持 "
                "MemoryListStream（流类型 %d）"
                % (_MEMORY64_LIST_STREAM, _MEMORY_LIST_STREAM)
            )
        raise MemoryRecordError(
            "转储缺少 MemoryListStream（流类型 %d），没有可保留的全局内存记录"
            % _MEMORY_LIST_STREAM
        )
    rva, size = loc
    if size < 4:
        raise MemoryRecordError(
            "MemoryListStream 被截断：流位置 %#x 处连记录计数（4 字节）都不完整"
            % rva
        )
    data = _read_exact(f, rva, size, "MemoryListStream")
    count = _u32(data, 0)
    need = 4 + count * _MEMORY_DESCRIPTOR_SIZE
    if size < need:
        raise MemoryRecordError(
            "MemoryListStream 被截断：流位置 %#x 声明 %d 条记录，需要 %#x 字节，"
            "流实际 %#x 字节" % (rva, count, need, size)
        )
    views = []
    descriptors = []
    for i in range(count):
        off = 4 + i * _MEMORY_DESCRIPTOR_SIZE
        va = _u64(data, off + _M_VA)
        length = _u32(data, off + _M_SIZE)
        loc_rva = _u32(data, off + _M_RVA)
        owner = "内存记录 %d（虚拟地址 %#x）" % (i, va)
        if length == 0:
            # 零长记录不采集任何字节，输出时直接丢弃，不占地址集合
            continue
        if va + length < va:
            raise MemoryRecordError(
                "%s 虚拟地址回绕：%#x+%#x" % (owner, va, length)
            )
        if loc_rva > file_size or loc_rva + length > file_size:
            raise MemoryRecordError(
                "%s 指向文件外：文件偏移 %#x+%#x，文件大小 %#x"
                % (owner, loc_rva, length, file_size)
            )
        view = _View(va, length, loc_rva, "memory", owner)
        views.append(view)
        descriptors.append((va, length, view))
    if not descriptors:
        raise MemoryRecordError(
            "MemoryListStream（流位置 %#x）没有任何非零内存记录，"
            "无法保留全局内存记录采集到的地址集合" % rva
        )
    return descriptors


# ---------------------------------------------------------------------------
# 视图合并：重叠一致性校验 + 物理段规划
# ---------------------------------------------------------------------------


@dataclass
class _Segment:
    """输出文件中的一个数据段：若干相邻/重叠视图合并出的连续虚拟区间。"""

    va: int
    size: int
    out_off: int = 0
    # 源文件切片，按虚拟地址顺序无缝铺满 [va, va+size)
    spans: list = field(default_factory=list)  # [(span_va, src_off, length), ...]
    span_starts: list = field(default_factory=list)  # 与 spans 同步，供 bisect


def _read_span_bytes(f, seg, addr, length, block):
    """从铺满某段的 spans 中读取虚拟地址 [addr, addr+length) 对应的源字节。"""
    parts = []
    remaining = length
    cur = addr
    idx = bisect.bisect_right(seg.span_starts, cur) - 1
    if idx < 0:
        raise DumpFormatError(
            "内部错误：虚拟地址 %#x 不在任何已采集源切片内" % cur
        )
    spans = seg.spans
    while remaining:
        while idx < len(spans) and spans[idx][0] + spans[idx][2] <= cur:
            idx += 1
        if idx >= len(spans):
            raise DumpFormatError(
                "内部错误：虚拟地址 %#x 不在任何已采集源切片内" % cur
            )
        span_va, src_off, span_len = spans[idx]
        local = cur - span_va
        take = min(remaining, span_len - local, block)
        parts.append(_read_exact(
            f, src_off + local, take, "重叠内存记录数据"
        ))
        cur += take
        remaining -= take
    return b"".join(parts)


def _merge_views(f, views, block):
    """按虚拟地址合并全部视图，重叠处逐字节校验一致性。

    返回互不重叠、按地址排序的 _Segment 列表；同时回填每个视图的归属段。
    """
    ordered = sorted(views, key=lambda v: (v.va, v.size, v.src_off))
    segments: list[_Segment] = []
    for view in ordered:
        v_lo, v_hi = view.va, view.va + view.size
        if not segments or v_lo > segments[-1].va + segments[-1].size:
            seg = _Segment(
                v_lo, view.size,
                spans=[(v_lo, view.src_off, view.size)],
                span_starts=[v_lo],
            )
            segments.append(seg)
            view.seg_va = seg.va
            continue
        seg = segments[-1]
        seg_hi = seg.va + seg.size
        if v_lo < seg_hi:  # 真重叠：同一虚拟地址的采集字节必须一致
            ov_hi = min(seg_hi, v_hi)
            ov_len = ov_hi - v_lo
            done = 0
            while done < ov_len:
                take = min(block, ov_len - done)
                addr = v_lo + done
                a = _read_span_bytes(f, seg, addr, take, block)
                b = _read_exact(
                    f, view.src_off + (addr - v_lo), take,
                    "%s 的重叠数据" % view.owner,
                )
                if a != b:
                    x = int.from_bytes(a, "little") ^ int.from_bytes(b, "little")
                    low_bit = x & -x
                    k = (low_bit.bit_length() - 1) // 8
                    raise OverlapConflictError(
                        "多个内存视图在虚拟地址 %#x 处给出不同字节："
                        "%#04x 与 %#04x（%s 与该地址的其他采集记录冲突）"
                        % (addr + k, a[k], b[k], view.owner)
                    )
                done += take
        if v_hi > seg_hi:  # 相邻或延伸部分作为新的源切片接入
            ext_lo = max(v_lo, seg_hi)
            seg.spans.append(
                (ext_lo, view.src_off + (ext_lo - v_lo), v_hi - ext_lo)
            )
            seg.span_starts.append(ext_lo)
            seg.size = v_hi - seg.va
        view.seg_va = seg.va
    return segments


# ---------------------------------------------------------------------------
# 输出布局与写入
# ---------------------------------------------------------------------------


def _align4(value):
    return (value + _ALIGN - 1) & ~(_ALIGN - 1)


def _write_zeros(out, length, block):
    remaining = length
    chunk = b"\x00" * min(block, length or 1)
    while remaining:
        take = min(remaining, len(chunk))
        out.write(chunk[:take])
        remaining -= take


def _copy_range(src, out, src_off, length, block):
    remaining = length
    src.seek(src_off)
    while remaining:
        chunk = src.read(min(block, remaining))
        if not chunk:
            raise DumpFormatError(
                "源内存数据读取不足：文件偏移 %#x 起还需 %d 字节"
                % (src_off, length)
            )
        out.write(chunk)
        remaining -= len(chunk)


def _write_segment_data(src, out, seg, redacts, redact_idx, block):
    """写入一个数据段，落在遮盖区间内的字节写零，其余从源复制。

    spans 无缝铺满段内虚拟地址；redacts 为全局有序遮盖区间，redact_idx 为
    已消费到的区间下标（随段顺序单调推进）。
    """
    idx = redact_idx
    for span_va, span_src, span_len in seg.spans:
        cur = span_va
        span_end = span_va + span_len
        src_cursor = span_src
        while cur < span_end:
            while idx < len(redacts) and redacts[idx][1] <= cur:
                idx += 1
            if idx < len(redacts) and redacts[idx][0] < span_end:
                r_lo, r_hi = redacts[idx]
                if r_lo > cur:
                    keep = min(r_lo, span_end) - cur
                    _copy_range(src, out, src_cursor, keep, block)
                    src_cursor += keep
                    cur += keep
                    continue
                zero_end = min(r_hi, span_end)
                _write_zeros(out, zero_end - cur, block)
                src_cursor += zero_end - cur
                cur = zero_end
                if r_hi <= cur:
                    idx += 1
            else:
                keep = span_end - cur
                _copy_range(src, out, src_cursor, keep, block)
                cur = span_end
    return idx


def _count_redacted(segments, redacts):
    total = 0
    idx = 0
    for seg in segments:
        lo, hi = seg.va, seg.va + seg.size
        while idx < len(redacts) and redacts[idx][1] <= lo:
            idx += 1
        j = idx
        while j < len(redacts) and redacts[j][0] < hi:
            total += min(hi, redacts[j][1]) - max(lo, redacts[j][0])
            j += 1
    return total


def _build(
    src,
    out,
    header,
    sysinfo_blob,
    threads,
    mem_descriptors,
    segments,
    redacts,
    block,
):
    # ---- 布局计算（全部 4 字节对齐） ----
    cursor = _align4(_HEADER_SIZE)
    dir_off = cursor
    cursor += 3 * _DIR_ENTRY_SIZE

    sysinfo_off = _align4(cursor)
    cursor = sysinfo_off + len(sysinfo_blob)

    thread_list_size = 4 + len(threads) * _MINIDUMP_THREAD_SIZE
    thread_list_off = _align4(cursor)
    cursor = thread_list_off + thread_list_size

    mem_list_size = 4 + len(mem_descriptors) * _MEMORY_DESCRIPTOR_SIZE
    mem_list_off = _align4(cursor)
    cursor = mem_list_off + mem_list_size

    context_offs = []
    for th in threads:
        off = _align4(cursor)
        context_offs.append(off)
        cursor = off + th.context_size

    for seg in segments:
        seg.out_off = _align4(cursor)
        cursor = seg.out_off + seg.size
    file_end = cursor
    # MINIDUMP 的 RVA 是 32 位无符号整数，成品整体不得超过 4 GiB
    if file_end > _U32_MAX:
        raise MemoryRecordError(
            "脱敏后成品逻辑大小 %#x 超过 4 GiB，32 位 RVA 无法表达；"
            "MemoryListStream 无法承载该规模的采集数据" % file_end
        )

    seg_by_va = {seg.va: seg for seg in segments}
    for th in threads:
        seg = seg_by_va[th.stack.seg_va]
        th.stack.seg_off = seg.out_off
    for _va, _length, view in mem_descriptors:
        seg = seg_by_va[view.seg_va]
        view.seg_off = seg.out_off

    # ---- 头部与流目录 ----
    new_header = bytearray(header)
    struct.pack_into("<I", new_header, 8, 0)          # ImplementationVersion
    struct.pack_into("<I", new_header, 12, 3)         # NumberOfStreams
    struct.pack_into("<I", new_header, 16, dir_off)   # StreamDirectoryRva
    struct.pack_into("<I", new_header, 20, 0)         # CheckSum 不使用
    out.write(bytes(new_header))

    directory = bytearray()
    for stream_type, rva, size in (
        (_SYSTEM_INFO_STREAM, sysinfo_off, len(sysinfo_blob)),
        (_THREAD_LIST_STREAM, thread_list_off, thread_list_size),
        (_MEMORY_LIST_STREAM, mem_list_off, mem_list_size),
    ):
        directory += struct.pack("<III", stream_type, size, rva)
    out.seek(dir_off)
    out.write(bytes(directory))

    # ---- SystemInfoStream（原样保留） ----
    out.seek(sysinfo_off)
    out.write(sysinfo_blob)

    # ---- ThreadListStream（身份字段原样，仅改栈 / 上下文定位） ----
    blob = bytearray()
    blob += struct.pack("<I", len(threads))
    for i, th in enumerate(threads):
        st = bytearray(th.struct)
        stack_rva = th.stack.seg_off + (th.stack.va - th.stack.seg_va)
        struct.pack_into("<I", st, _T_STACK_RVA, stack_rva)
        struct.pack_into("<I", st, _T_CONTEXT_SIZE, th.context_size)
        struct.pack_into("<I", st, _T_CONTEXT_RVA, context_offs[i])
        blob += st
    out.seek(thread_list_off)
    out.write(bytes(blob))

    # ---- MemoryListStream（虚拟地址与大小原样，仅改文件定位） ----
    blob = bytearray()
    blob += struct.pack("<I", len(mem_descriptors))
    for va, length, view in mem_descriptors:
        rva = view.seg_off + (va - view.seg_va)
        blob += struct.pack("<QII", va, length, rva)
    out.seek(mem_list_off)
    out.write(bytes(blob))

    # ---- 线程上下文（原样保留） ----
    for i, th in enumerate(threads):
        out.seek(context_offs[i])
        out.write(th.context_blob)

    # ---- 数据段（复制源字节，遮盖区间写零） ----
    redact_idx = 0
    for seg in segments:
        out.seek(seg.out_off)
        redact_idx = _write_segment_data(
            src, out, seg, redacts, redact_idx, block
        )

    out.flush()
    os.fsync(out.fileno())
    return file_end


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------


def redact_dump(dump_path, output_path, redacted_ranges, *, block=1 << 20):
    """按虚拟地址半开区间脱敏一份 AMD64 Minidump 并写到 output_path。

    参数
    ----
    dump_path:        源 Minidump (.dmp) 路径
    output_path:      脱敏后 Minidump 的目标路径
    redacted_ranges:  要遮盖的虚拟地址半开区间可迭代对象，每项为 (start, end)
    block:            分块大小（字节），控制常驻内存上界，默认 1 MiB

    返回
    ----
    RedactionResult 摘要。

    异常
    ----
    DumpFormatError 的各可区分子类（见模块文档字符串）；参数错误抛
    RedactionRangeError；目标路径已存在抛 FileExistsError。失败不残留临时
    文件、不覆盖已有目标，也不保留全局状态，同一进程随后可继续处理合法转储。
    """
    if block < 8192:
        raise ValueError("block 至少为 8192 字节")
    redacts = _normalize_ranges(redacted_ranges)

    dump_path = os.fspath(dump_path)
    output_path = os.fspath(output_path)
    if os.path.exists(output_path):
        raise FileExistsError(
            "目标路径 %r 已存在；为避免覆盖已有文件，拒绝发布，请更换目标路径"
            % output_path
        )
    file_size = os.path.getsize(dump_path)

    # ---- 阶段一：全部解析与校验，此阶段绝不触碰目标路径 ----
    with open(dump_path, "rb") as src:
        header, entries = _parse_header_and_directory(src, file_size)
        sysinfo_blob = _parse_system_info(src, entries)
        threads = _parse_threads(src, entries, file_size)
        mem_descriptors = _parse_memory_records(src, entries, file_size)

        views = [th.stack for th in threads]
        views.extend(view for _va, _length, view in mem_descriptors)
        segments = _merge_views(src, views, block)
        redacted_bytes = _count_redacted(segments, redacts)

        # ---- 阶段二：在同目录临时文件上构建，成功后原子替换 ----
        out_dir = os.path.dirname(os.path.abspath(output_path)) or "."
        tmp_fd, tmp_path = tempfile.mkstemp(
            dir=out_dir,
            prefix=".%s." % os.path.basename(output_path),
            suffix=".tmp",
        )
        try:
            with os.fdopen(tmp_fd, "wb") as out:
                file_end = _build(
                    src,
                    out,
                    header,
                    sysinfo_blob,
                    threads,
                    mem_descriptors,
                    segments,
                    redacts,
                    block,
                )
            if os.path.getsize(tmp_path) != file_end:
                raise DumpFormatError(
                    "内部错误：临时文件大小 %#x 与布局预期 %#x 不一致"
                    % (os.path.getsize(tmp_path), file_end)
                )
            # 原子且不覆盖：link 在目标已存在时失败（O_EXCL 语义），
            # 也兜底前置检查之后的并发创建。
            try:
                os.link(tmp_path, output_path)
            except FileExistsError:
                raise FileExistsError(
                    "目标路径 %r 在发布期间被创建；拒绝覆盖" % output_path
                ) from None
        except BaseException:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass
            raise

    return RedactionResult(
        output_path=output_path,
        output_size=file_end,
        thread_count=len(threads),
        memory_record_count=len(mem_descriptors),
        data_segment_count=len(segments),
        redacted_bytes=redacted_bytes,
        redacted_ranges=redacts,
    )
