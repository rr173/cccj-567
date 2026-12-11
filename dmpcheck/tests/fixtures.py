"""测试夹具：手工构造 AMD64 PE32+ DLL 与 Windows Minidump。

只实现 dmpcheck 测试所需的最小结构，不依赖 pefile。
大文件通过 seek 制造稀疏洞，实际不占磁盘数据块。
"""

from __future__ import annotations

import os
import struct

# Minidump 流类型
MODULE_LIST_STREAM = 4
MEMORY_LIST_STREAM = 5
MEMORY64_LIST_STREAM = 9


class Patcher:
    """对内存中的 bytearray 做定点改写的收集器；重叠写入立即报错。"""

    def __init__(self):
        self.patches = {}  # offset -> bytes

    def put(self, off, data: bytes):
        data = bytes(data)
        new_lo, new_hi = off, off + len(data)
        for o, d in self.patches.items():
            if new_lo < o + len(d) and o < new_hi:
                raise AssertionError(
                    "补丁区间重叠：%#x+%#x 与已有 %#x+%#x"
                    % (off, len(data), o, len(d))
                )
        self.patches[off] = data

    def u8(self, off, v):
        self.put(off, struct.pack("<B", v))

    def u16(self, off, v):
        self.put(off, struct.pack("<H", v))

    def u32(self, off, v):
        self.put(off, struct.pack("<I", v))

    def u64(self, off, v):
        self.put(off, struct.pack("<Q", v))

    def apply(self, buf: bytearray):
        for off, data in self.patches.items():
            buf[off:off + len(data)] = data


def build_pe_dll(
    path,
    *,
    image_base=0x180000000,
    size_of_image=0x100000,
    sections,
    reloc_entries=(),
    num_data_dirs=16,
    machine=0x8664,
    is_dll=True,
    opt_magic=0x20B,
    bad_dos=False,
):
    """构造最小 PE32+ DLL。

    sections: [(name, vsize, raw_size, characteristics, raw_bytes_or_None), ...]
              raw_bytes 长度需等于 raw_size；None 时填零。
    reloc_entries: [(target_rva, kind), ...]，按 4KiB 页自动分块。
    返回 section 起始 RVA 列表。
    """
    file_align = 0x200
    sect_align = 0x1000
    num_sections = len(sections)

    # 布局：DOS 头(0x40) + PE 头 + 节表，按 FileAlignment 对齐后放原始数据
    headers_size = 0x40 + 4 + 20 + 112 + num_data_dirs * 8 + num_sections * 40
    headers_raw = ((headers_size + file_align - 1) // file_align) * file_align

    # 计算节 RVA / 原始偏移
    sec_rvas = []
    sec_raw_ptrs = []
    rva = sect_align
    raw = headers_raw
    for _name, vsize, raw_size, _ch, _data in sections:
        sec_rvas.append(rva)
        rva += ((max(vsize, 1) + sect_align - 1) // sect_align) * sect_align
        sec_raw_ptrs.append(raw)
        raw += ((max(raw_size, 1) + file_align - 1) // file_align) * file_align
    total_raw = raw

    buf = bytearray(total_raw)
    p = Patcher()

    # DOS 头
    if bad_dos:
        p.put(0, b"XX")
    else:
        p.put(0, b"MZ")
    p.u32(0x3C, 0x40)
    # PE 签名 + COFF
    pe_off = 0x40
    p.put(pe_off, b"PE\x00\x00")
    p.u16(pe_off + 4, machine)
    p.u16(pe_off + 6, num_sections)
    # TimeDateStamp / PointerToSymbolTable / NumberOfSymbols 保持零
    opt_size = 112 + num_data_dirs * 8
    p.u16(pe_off + 20, opt_size)  # SizeOfOptionalHeader
    chars = 0x2000 if is_dll else 0x0002  # IMAGE_FILE_DLL or EXECUTABLE_IMAGE
    p.u16(pe_off + 22, chars)  # Characteristics

    # 可选头（PE32+ 字段偏移）
    o = pe_off + 24
    p.u16(o + 0, opt_magic)          # Magic
    p.u8(o + 2, 14)                  # MajorLinkerVersion
    p.u8(o + 3, 0)                   # MinorLinkerVersion
    p.u32(o + 4, sum(s[2] for s in sections))  # SizeOfCode
    p.u32(o + 16, 0)                 # AddressOfEntryPoint (PE32+)
    p.u64(o + 24, image_base)        # ImageBase (PE32+)
    p.u32(o + 32, sect_align)        # SectionAlignment
    p.u32(o + 36, file_align)        # FileAlignment
    p.u32(o + 56, size_of_image)     # SizeOfImage
    p.u32(o + 60, headers_raw)       # SizeOfHeaders
    p.u32(o + 108, num_data_dirs)    # NumberOfRvaAndSizes

    # .reloc 内容与数据目录（blob 延迟到节数据写入之后再落盘，避免被覆盖）
    reloc_pages = {}
    for target_rva, kind in reloc_entries:
        reloc_pages.setdefault(target_rva & ~0xFFF, []).append(
            (target_rva & 0xFFF, kind)
        )
    reloc_blob = bytearray()
    reloc_sec_idx = None
    if reloc_pages:
        for page in sorted(reloc_pages):
            entries = reloc_pages[page]
            block_size = 8 + len(entries) * 2
            reloc_blob += struct.pack("<II", page, block_size)
            for off12, kind in entries:
                reloc_blob += struct.pack("<H", (kind << 12) | off12)
        for i, s in enumerate(sections):
            if s[0] == ".reloc":
                reloc_sec_idx = i
        if reloc_sec_idx is None:
            raise ValueError("reloc_entries 非空时 sections 必须包含 .reloc 节")
        if sections[reloc_sec_idx][2] < len(reloc_blob):
            raise ValueError(".reloc 节原始空间不足")
        p.u32(o + 112 + 5 * 8 + 0, sec_rvas[reloc_sec_idx])
        p.u32(o + 112 + 5 * 8 + 4, len(reloc_blob))

    # 节表
    t = o + opt_size
    for i, (name, vsize, raw_size, ch, data) in enumerate(sections):
        e = t + i * 40
        nb = name.encode("ascii")[:8]
        p.put(e, nb.ljust(8, b"\x00"))
        p.u32(e + 8, vsize)                 # VirtualSize
        p.u32(e + 12, sec_rvas[i])          # VirtualAddress
        p.u32(e + 16, raw_size)             # SizeOfRawData
        p.u32(e + 20, sec_raw_ptrs[i])      # PointerToRawData
        p.u32(e + 36, ch)                   # Characteristics
        if data is not None:
            if len(data) != raw_size:
                raise ValueError("节 %s 原始数据长度 %d != raw_size %d"
                                 % (name, len(data), raw_size))
            buf[sec_raw_ptrs[i]:sec_raw_ptrs[i] + raw_size] = data

    if reloc_sec_idx is not None:
        buf[sec_raw_ptrs[reloc_sec_idx]:
            sec_raw_ptrs[reloc_sec_idx] + len(reloc_blob)] = reloc_blob

    p.apply(buf)
    with open(path, "wb") as f:
        f.write(buf)
    return sec_rvas


def build_minidump(
    path,
    *,
    modules,
    records,
    use64=True,
    bad_sig=False,
    bad_version=False,
    bad_impl=False,
    truncate_at=None,
    stream_dir_out_of_range=False,
    module_count_overflow=False,
    memory_count_overflow=False,
    record_out_of_range=False,
    module_list_size=None,
    memory_list_size=None,
):
    """构造最小 Minidump。

    modules: [(base, size_of_image, name_rva_placeholder)]
    records: [(va_start, data_bytes, file_offset_override_or_None), ...]
             同 va 的数据按给定顺序写入；可乱序、相邻、重叠。
    truncate_at: 若给定，最终文件截断到该长度。
    """
    # 1) 先确定内存数据布局
    if use64:
        # Memory64: 数据紧跟描述符表，按描述符顺序排布（我们按 records 顺序）
        header_size = 32
        # 目录条目数：模块 + 内存
        n_streams = 2
        dir_size = n_streams * 12
        dir_off = header_size
        cursor = dir_off + dir_size
        # 模块名（每个给一个 MINIDUMP_STRING：u32 len + utf16 字节），随便给个短名
        name_blob = "t.dll\x00".encode("utf-16-le")
        mod_list_off = cursor
        mod_count = len(modules)
        mod_list_size = 4 + mod_count * 108
        if module_list_size is not None:
            mod_list_size = module_list_size
        cursor += mod_list_size
        # 模块名放在模块表后
        name_off = cursor
        name_total = 4 + len(name_blob)
        cursor += name_total * mod_count if mod_count else 0

        mem64_off = cursor
        mem_count = len(records)
        declared_mem_count = mem_count + 1 if memory_count_overflow else mem_count
        # 流的实际大小按真实条目数；计数虚增时库应检测到截断
        desc_size = 16 + mem_count * 16
        if memory_list_size is not None:
            desc_size = memory_list_size
        cursor += 16 + declared_mem_count * 16
        data_base = cursor

        # 排布数据
        layout = []
        dcur = data_base
        if record_out_of_range:
            # 让最后一条记录指向文件尾之后（文件不扩大到该偏移）
            for va, data, ov in records[:-1]:
                layout.append((va, data, dcur))
                dcur += len(data)
            va, data, _ = records[-1]
            layout.append((va, data, dcur + 0x100000))
        else:
            for va, data, ov in records:
                off = ov if ov is not None else dcur
                layout.append((va, data, off))
                if ov is None:
                    dcur += len(data)
        # 文件只覆盖到真实数据末尾；越界偏移不计入
        real_end = max(
            (off + len(data)
             for i, (_va, data, off) in enumerate(layout)
             if not (record_out_of_range and i == len(layout) - 1)),
            default=cursor,
        )
        file_end = real_end

        buf = bytearray(file_end)
        ph = Patcher()
        # 头部
        ph.put(0, b"XXXX" if bad_sig else b"MDMP")
        ph.u16(4, 0x0000 if bad_version else 0xA793)
        ph.u16(6, 0x1234 if bad_version else 0x0000)
        ph.u32(8, 1 if bad_impl else 0)
        ph.u32(12, n_streams)
        ph.u32(16, file_end + 0x1000 if stream_dir_out_of_range else dir_off)
        # 目录
        ph.u32(dir_off + 0, MODULE_LIST_STREAM)
        ph.u32(dir_off + 4, mod_list_size)
        ph.u32(dir_off + 8, mod_list_off)
        ph.u32(dir_off + 12, MEMORY64_LIST_STREAM)
        ph.u32(dir_off + 16, desc_size)
        ph.u32(dir_off + 20, mem64_off)
        # 模块表
        declared_mod_count = mod_count + 1 if module_count_overflow else mod_count
        ph.u32(mod_list_off, declared_mod_count)
        for i, (base, img_size, _name) in enumerate(modules):
            mo = mod_list_off + 4 + i * 108
            ph.u64(mo + 0, base)
            ph.u32(mo + 8, img_size)
            # ModuleNameRva (MINIDUMP_STRING 位置)
            ph.u32(mo + 16 + 8, name_off + i * (4 + len(name_blob)))
            ns = name_off + i * (4 + len(name_blob))
            ph.u32(ns, len(name_blob))
            ph.put(ns + 4, name_blob)
        # Memory64 描述符
        ph.u64(mem64_off + 0, declared_mem_count)
        ph.u64(mem64_off + 8, data_base)
        for i, (va, data, off) in enumerate(layout):
            doff = mem64_off + 16 + i * 16
            ph.u64(doff + 0, va)
            ph.u64(doff + 8, len(data))
        ph.apply(buf)
        for i, (va, data, off) in enumerate(layout):
            if record_out_of_range and i == len(layout) - 1:
                continue  # 越界记录的数据不写入文件
            buf[off:off + len(data)] = data
        if truncate_at is not None:
            buf = buf[:truncate_at]
        with open(path, "wb") as f:
            f.write(buf)
        return

    # ---- MemoryList 版本 ----
    header_size = 32
    n_streams = 2
    dir_off = header_size
    dir_size = n_streams * 12
    cursor = dir_off + dir_size

    mod_list_off = cursor
    mod_count = len(modules)
    mod_list_size = 4 + mod_count * 108
    if module_list_size is not None:
        mod_list_size = module_list_size
    cursor += mod_list_size
    name_blob = "t.dll\x00".encode("utf-16-le")
    name_off = cursor
    cursor += (4 + len(name_blob)) * mod_count

    mem_list_off = cursor
    mem_count = len(records)
    declared_mem_count = mem_count + 1 if memory_count_overflow else mem_count
    # 流的实际大小按真实条目数；计数虚增时库应检测到截断
    mem_list_size = 4 + mem_count * 16
    if memory_list_size is not None:
        mem_list_size = memory_list_size
    cursor += 4 + declared_mem_count * 16

    layout = []
    dcur = cursor
    if record_out_of_range:
        for va, data, ov in records[:-1]:
            layout.append((va, data, ov if ov is not None else dcur))
            if ov is None:
                dcur += len(data)
        va, data, _ = records[-1]
        layout.append((va, data, dcur + 0x100000))
    else:
        for va, data, ov in records:
            off = ov if ov is not None else dcur
            layout.append((va, data, off))
            if ov is None:
                dcur += len(data)
    # 文件只覆盖到真实数据末尾；越界偏移不计入
    file_end = max(
        (off + len(data)
         for i, (_va, data, off) in enumerate(layout)
         if not (record_out_of_range and i == len(layout) - 1)),
        default=cursor,
    )

    buf = bytearray(file_end)
    ph = Patcher()
    ph.put(0, b"XXXX" if bad_sig else b"MDMP")
    ph.u16(4, 0x0000 if bad_version else 0xA793)
    ph.u16(6, 0x1234 if bad_version else 0x0000)
    ph.u32(8, 1 if bad_impl else 0)
    ph.u32(12, n_streams)
    ph.u32(16, file_end + 0x1000 if stream_dir_out_of_range else dir_off)
    ph.u32(dir_off + 0, MODULE_LIST_STREAM)
    ph.u32(dir_off + 4, mod_list_size)
    ph.u32(dir_off + 8, mod_list_off)
    ph.u32(dir_off + 12, MEMORY_LIST_STREAM)
    ph.u32(dir_off + 16, mem_list_size)
    ph.u32(dir_off + 20, mem_list_off)

    declared_mod_count = mod_count + 1 if module_count_overflow else mod_count
    ph.u32(mod_list_off, declared_mod_count)
    for i, (base, img_size, _name) in enumerate(modules):
        mo = mod_list_off + 4 + i * 108
        ph.u64(mo + 0, base)
        ph.u32(mo + 8, img_size)
        ns = name_off + i * (4 + len(name_blob))
        ph.u32(mo + 24, ns)
        ph.u32(ns, len(name_blob))
        ph.put(ns + 4, name_blob)

    ph.u32(mem_list_off, declared_mem_count)
    for i, (va, data, off) in enumerate(layout):
        doff = mem_list_off + 4 + i * 16
        ph.u64(doff + 0, va)
        ph.u32(doff + 8, len(data))
        ph.u32(doff + 12, off)
    ph.apply(buf)
    for i, (va, data, off) in enumerate(layout):
        if record_out_of_range and i == len(layout) - 1:
            continue  # 越界记录的数据不写入文件
        buf[off:off + len(data)] = data
    if truncate_at is not None:
        buf = buf[:truncate_at]
    with open(path, "wb") as f:
        f.write(buf)


def build_sparse_minidump64(
    path,
    *,
    modules,
    sparse_records,
    fill_writer,
):
    """构造大尺寸稀疏 Memory64 转储。

    sparse_records: [(va_start, length, file_offset_or_None), ...]
    fill_writer(f, va_start, file_off, length): 向已 seek 的文件写入该段内容，
                    未写入的区域依赖稀疏洞读为零。
    """
    header_size = 32
    n_streams = 2
    dir_off = header_size
    dir_size = n_streams * 12
    cursor = dir_off + dir_size

    name_blob = "t.dll\x00".encode("utf-16-le")
    mod_list_off = cursor
    mod_count = len(modules)
    mod_list_size = 4 + mod_count * 108
    cursor += mod_list_size
    name_off = cursor
    cursor += (4 + len(name_blob)) * mod_count

    mem64_off = cursor
    mem_count = len(sparse_records)
    desc_size = 16 + mem_count * 16
    cursor += desc_size
    data_base = cursor

    layout = []
    dcur = data_base
    for va, length, ov in sparse_records:
        off = ov if ov is not None else dcur
        layout.append((va, length, off))
        if ov is None:
            dcur += length
    file_end = max((off + length for _va, length, off in layout), default=cursor)

    with open(path, "wb") as f:
        # 不在开头 truncate：未写入的区域靠末尾 ftruncate 成为稀疏洞（读为零），
        # 避免在文件中段写入时把前面的洞补成已分配块。
        ph = Patcher()
        # 头部与目录写到临时缓冲再写出
        hdr = bytearray(mem64_off + desc_size)
        ph.put(0, b"MDMP")
        ph.u16(4, 0xA793)
        ph.u16(6, 0x0000)
        ph.u32(8, 0)
        ph.u32(12, n_streams)
        ph.u32(16, dir_off)
        ph.u32(dir_off + 0, MODULE_LIST_STREAM)
        ph.u32(dir_off + 4, mod_list_size)
        ph.u32(dir_off + 8, mod_list_off)
        ph.u32(dir_off + 12, MEMORY64_LIST_STREAM)
        ph.u32(dir_off + 16, desc_size)
        ph.u32(dir_off + 20, mem64_off)
        ph.u32(mod_list_off, mod_count)
        for i, (base, img_size, _name) in enumerate(modules):
            mo = mod_list_off + 4 + i * 108
            ph.u64(mo + 0, base)
            ph.u32(mo + 8, img_size)
            ns = name_off + i * (4 + len(name_blob))
            ph.u32(mo + 24, ns)
            ph.u32(ns, len(name_blob))
            ph.put(ns + 4, name_blob)
        ph.u64(mem64_off + 0, mem_count)
        ph.u64(mem64_off + 8, data_base)
        for i, (va, length, off) in enumerate(layout):
            doff = mem64_off + 16 + i * 16
            ph.u64(doff + 0, va)
            ph.u64(doff + 8, length)
        ph.apply(hdr)
        f.seek(0)
        f.write(hdr)
        for va, length, off in layout:
            fill_writer(f, va, off, length)
        f.flush()
        f.truncate(file_end)  # 末尾之后才设逻辑大小，中间保留稀疏洞
    return file_end
