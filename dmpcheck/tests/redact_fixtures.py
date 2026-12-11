"""redact 测试夹具：手工构造含 SystemInfo / ThreadList / MemoryList 的 AMD64 Minidump。

只实现 redact 测试所需的最小结构，不依赖第三方库；可精确制造各种截断与
越界损坏，以及让多个视图在文件中共享同一段物理字节。
"""

from __future__ import annotations

import struct

SYSTEM_INFO_STREAM = 7
THREAD_LIST_STREAM = 3
MEMORY_LIST_STREAM = 5
MEMORY64_LIST_STREAM = 9

THREAD_STRUCT_SIZE = 48
MEMORY_DESCRIPTOR_SIZE = 16
DIR_ENTRY_SIZE = 12
HEADER_SIZE = 32


class _Cursor:
    def __init__(self):
        self.pos = HEADER_SIZE  # 头部固定 32 字节

    def take(self, size, align=4, override=None):
        if override is not None:
            self.pos = max(self.pos, override + size)
            return override
        self.pos = (self.pos + align - 1) & ~(align - 1)
        off = self.pos
        self.pos += size
        return off


def build_thread_dump(
    path,
    *,
    threads,
    records,
    sysinfo_size=56,
    arch=0x8664,
    bad_sig=False,
    bad_version=False,
    bad_impl=False,
    truncate_at=None,
    dir_rva_override=None,
    dir_count_override=None,
    thread_list_size_override=None,
    thread_count_overflow=False,
    memory_list_size_override=None,
    memory_count_overflow=False,
    record_out_of_range=False,
    stack_out_of_range=False,
    context_out_of_range=False,
    zero_stack=False,
    zero_context=False,
    include_memory64=False,
    omit_thread_stream=False,
    omit_memory_stream=False,
    omit_sysinfo=False,
    extra_unknown_stream=False,
):
    """构造最小 AMD64 Minidump。

    threads: [{"tid": int, "stack": (va, bytes, rva_override|None),
               "context": (bytes, rva_override|None), "teb": int}, ...]
    records: [(va, bytes, rva_override|None), ...]
    """
    cur = _Cursor()

    # ---- 先排流元数据，再排上下文与数据，得到全部偏移 ----
    n_streams = 3 - int(omit_thread_stream) - int(omit_memory_stream) - int(
        omit_sysinfo
    )
    if include_memory64:
        n_streams += 1
    if extra_unknown_stream:
        n_streams += 1
    dir_off = cur.take(n_streams * DIR_ENTRY_SIZE)

    sysinfo_off = cur.take(sysinfo_size) if not omit_sysinfo else None
    thread_list_size = 4 + len(threads) * THREAD_STRUCT_SIZE
    thread_list_off = (
        cur.take(thread_list_size_override or thread_list_size)
        if not omit_thread_stream
        else None
    )
    mem_list_size = 4 + len(records) * MEMORY_DESCRIPTOR_SIZE
    mem_list_off = (
        cur.take(memory_list_size_override or mem_list_size)
        if not omit_memory_stream
        else None
    )
    mem64_off = cur.take(32) if include_memory64 else None
    unknown_off = cur.take(64) if extra_unknown_stream else None

    # 上下文
    ctx_layout = []
    for th in threads:
        _ctx_va, ctx_blob, ctx_override = th["context"]
        off = cur.take(len(ctx_blob), override=ctx_override)
        ctx_layout.append((ctx_blob, off))

    # 栈与内存记录的数据块
    stack_layout = []
    for th in threads:
        va, data, override = th["stack"]
        off = cur.take(len(data), override=override)
        stack_layout.append((va, data, off))
    record_layout = []
    for i, (va, data, override) in enumerate(records):
        off = cur.take(len(data), override=override)
        record_layout.append((va, data, off))

    file_end = cur.pos

    def out_of_range(off):
        return file_end + 0x100000 + off

    buf = bytearray(file_end)

    # ---- 头部 ----
    buf[0:4] = b"XXXX" if bad_sig else b"MDMP"
    struct.pack_into("<H", buf, 4, 0x0000 if bad_version else 0xA793)
    struct.pack_into("<H", buf, 6, 0x1234 if bad_version else 0x0000)
    struct.pack_into("<I", buf, 8, 1 if bad_impl else 0)
    struct.pack_into("<I", buf, 12, dir_count_override if dir_count_override is not None else n_streams)
    struct.pack_into(
        "<I",
        buf,
        16,
        out_of_range(0) if dir_rva_override == "oor" else (dir_rva_override or dir_off),
    )

    # ---- 流目录 ----
    d = dir_off
    directory = []
    if not omit_sysinfo:
        directory.append((SYSTEM_INFO_STREAM, sysinfo_size, sysinfo_off))
    if not omit_thread_stream:
        directory.append(
            (THREAD_LIST_STREAM, thread_list_size_override or thread_list_size,
             thread_list_off)
        )
    if not omit_memory_stream:
        directory.append(
            (MEMORY_LIST_STREAM, memory_list_size_override or mem_list_size,
             mem_list_off)
        )
    if include_memory64:
        directory.append((MEMORY64_LIST_STREAM, 32, mem64_off))
    if extra_unknown_stream:
        directory.append((999, 64, unknown_off))
    for st, sz, rva in directory:
        struct.pack_into("<III", buf, d, st, sz, rva)
        d += DIR_ENTRY_SIZE

    # ---- SystemInfo ----
    if not omit_sysinfo:
        struct.pack_into("<H", buf, sysinfo_off, arch)
        struct.pack_into("<H", buf, sysinfo_off + 2, 0x000F)  # ProcessorLevel
        struct.pack_into("<H", buf, sysinfo_off + 4, 0x7A06)  # ProcessorRevision
        buf[sysinfo_off + 6] = 8        # NumberOfProcessors
        buf[sysinfo_off + 7] = 1        # ProductType
        struct.pack_into("<I", buf, sysinfo_off + 8, 10)   # MajorVersion
        struct.pack_into("<I", buf, sysinfo_off + 12, 0)   # MinorVersion
        struct.pack_into("<I", buf, sysinfo_off + 16, 19045)  # BuildNumber

    # ---- ThreadList ----
    if not omit_thread_stream:
        declared = len(threads) + 1 if thread_count_overflow else len(threads)
        struct.pack_into("<I", buf, thread_list_off, declared)
        for i, th in enumerate(threads):
            o = thread_list_off + 4 + i * THREAD_STRUCT_SIZE
            va, data, _override = th["stack"]
            stack_rva = stack_layout[i][2]
            ctx_size = len(th["context"][1])
            ctx_rva = ctx_layout[i][1]
            if zero_stack:
                data = b""
                stack_rva = 0
            if zero_context:
                ctx_size = 0
                ctx_rva = 0
            if stack_out_of_range:
                stack_rva = out_of_range(i * 0x100)
            if context_out_of_range:
                ctx_rva = out_of_range(i * 0x200)
            struct.pack_into("<I", buf, o + 0, th["tid"])
            struct.pack_into("<I", buf, o + 4, 0)      # SuspendCount
            struct.pack_into("<I", buf, o + 8, 32)     # PriorityClass
            struct.pack_into("<I", buf, o + 12, 8)     # Priority
            struct.pack_into("<Q", buf, o + 16, th.get("teb", 0))
            struct.pack_into("<Q", buf, o + 24, va)                 # Stack.Start
            struct.pack_into("<I", buf, o + 32, len(data))          # Stack.Size
            struct.pack_into("<I", buf, o + 36, stack_rva)          # Stack.Rva
            struct.pack_into("<I", buf, o + 40, ctx_size)           # Context.Size
            struct.pack_into("<I", buf, o + 44, ctx_rva)            # Context.Rva

    # ---- MemoryList ----
    if not omit_memory_stream:
        declared = len(records) + 1 if memory_count_overflow else len(records)
        struct.pack_into("<I", buf, mem_list_off, declared)
        for i, (va, data, _override) in enumerate(record_layout):
            o = mem_list_off + 4 + i * MEMORY_DESCRIPTOR_SIZE
            rva = record_layout[i][2]
            if record_out_of_range and i == len(record_layout) - 1:
                rva = out_of_range(0x300)
            struct.pack_into("<Q", buf, o + 0, va)
            struct.pack_into("<I", buf, o + 8, len(data))
            struct.pack_into("<I", buf, o + 12, rva)

    # ---- 上下文与数据落盘 ----
    for ctx_blob, off in ctx_layout:
        buf[off:off + len(ctx_blob)] = ctx_blob
    for va, data, off in stack_layout:
        buf[off:off + len(data)] = data
    for va, data, off in record_layout:
        buf[off:off + len(data)] = data
    if extra_unknown_stream:
        buf[unknown_off:unknown_off + 64] = b"\xAB" * 64
    if include_memory64:
        struct.pack_into("<Q", buf, mem64_off, 0)
        struct.pack_into("<Q", buf, mem64_off + 8, 0)

    if truncate_at is not None:
        buf = buf[:truncate_at]
    with open(path, "wb") as f:
        f.write(buf)
    return file_end
