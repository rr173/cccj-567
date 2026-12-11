# dmpcheck

归档核对工具：把 Windows Minidump（`.dmp`）中某模块的一个只读数据节，与同版
AMD64 PE32+ DLL 按**实际装载基址重定位后**的预期内容逐字节核对。

## 安装与依赖

仅使用 Python 3.9+ 标准库（`struct`、`os`、`bisect`、`dataclasses`），无第三方依赖。

## 接口

```python
from dmpcheck import verify_section

result = verify_section(
    dump_path="crash.dmp",      # Minidump 路径
    dll_path="app.dll",         # 同版 AMD64 PE32+ DLL
    load_base=0x7FF9_00000000,  # 转储模块表中的实际装载基址
    section_rva=0x2000,         # 目标只读数据节的起始 RVA
    block=1 << 20,              # 可选，分块大小，默认 1 MiB
)
```

### 返回值 `SectionVerification`

| 字段 | 含义 |
| --- | --- |
| `section_rva` / `virtual_size` | 所核对节的起始 RVA 与虚拟大小（核对范围） |
| `load_base` / `preferred_base` | 实际装载基址与 DLL 首选基址 |
| `mismatch_runs` | 已采集且与预期不同的连续区间（`MismatchRun(rva, size)`） |
| `missing_runs` | 转储未采集的连续区间（`MissingRun(rva, size)`） |
| `matched_size` | 其余“已采集且匹配”的字节数 |

两类区间均按**模块 RVA 从低到高**排列，且相邻区间已合并。
恒有 `mismatch 字节 + missing 字节 + matched_size == virtual_size`。

### 错误类型（彼此可区分，消息携带文件位置或地址）

| 异常 | 触发条件 |
| --- | --- |
| `DumpMagicError` | 转储签名/版本/实现判定字段错误，或头部截断 |
| `ModuleTableError` | 模块流缺失、模块表截断、找不到指定装载基址、映像容纳不下该节 |
| `MemoryRecordError` | 内存流截断、记录地址回绕、记录指向转储文件之外 |
| `RelocationError` | 参与核对的重定位块截断/大小非法/含不支持的重定位类型 |
| `RelocationBoundaryError` | `DIR64` 字与节相交却跨出节首或节尾 |
| `OverlapConflictError` | 重叠内存记录在同一地址给出不同字节（报告冲突虚拟地址与 RVA） |

基类为 `DumpFormatError`。函数不保留任何全局状态，一次失败后同一进程可继续
核对其他合法输入。

## 语义要点

- **定位**：用模块表（ModuleListStream）按装载基址定位模块；采集数据来自
  `MemoryListStream` 或 `Memory64ListStream`。记录可乱序、相邻或重叠。
- **预期内容**：DLL 节映射到虚拟空间后的文件字节 + 零填充范围，再叠加标准
  基址重定位（仅 `DIR64`，`ABSOLUTE` 为填充项）。
- **部分采集**：重定位字横跨多条内存记录、或 8 字节只采到一部分时，已采集的
  字节照常参与比较，未采集部分计入 `missing_runs`。
- **重叠去重**：同一地址的相同采集字节只算一次；重叠区字节不一致时直接拒绝
  本次核对并报告冲突地址（即使两份记录都与 DLL 预期不同）。
- **核对范围**：所选节的**虚拟大小**，包含文件未映射的零填充尾部。

## 内存特性

分块流式处理，任意时刻常驻内存为常数个 `block` 缓冲（预期块、采集块、采集
标记各一）外加有界的大整数临时对象，与节大小无关。对 192 MiB 以上采集数据，
独立进程从“导入库后、打开输入前”到返回完整结果的 RSS 高水位增量不超过
96 MiB（实测远低于该值）。

## 测试

```sh
python3 -I tests/test_dmpcheck.py
```

测试用的 PE/DLL 与 Minidump 均由 `tests/fixtures.py` 手工构造（不依赖 pefile），
大尺寸转储通过稀疏文件生成；PE/重定位解析另与工作区中的 pefile 做了交叉验证。
