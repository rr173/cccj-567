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

---

# 脱敏发布：`dmpcheck.redact`

把一份标准 AMD64 Minidump 按虚拟地址半开区间遮盖后，重写成普通读取器可独立
打开的新 Minidump。本次只处理 `SystemInfoStream`、`ThreadListStream` 与
`MemoryListStream` 三种流；其余流（如 `Memory64ListStream`、模块表等）不会
进入成品。

## 接口

```python
from dmpcheck import redact_dump

result = redact_dump(
    "crash.dmp",                       # 源 Minidump
    "crash.redacted.dmp",              # 目标路径（已存在则拒绝覆盖）
    [(0x7FF9_1234_0000, 0x7FF9_1234_1000),  # 遮盖区间，半开 [start, end)
     (0x0000_0001_0000_2000, 0x0000_0001_0000_2080)],
    block=1 << 20,                     # 可选，分块大小，默认 1 MiB
)
```

### 返回值 `RedactionResult`

| 字段 | 含义 |
| --- | --- |
| `output_path` / `output_size` | 成品路径与字节数 |
| `thread_count` / `memory_record_count` | 保留的线程数与全局内存记录数 |
| `data_segment_count` | 合并后输出文件中的物理数据段数（重叠视图共享） |
| `redacted_bytes` | 落在遮盖区间内的已采集字节总数 |
| `redacted_ranges` | 校验、合并后的遮盖区间（有序、互不重叠、相邻合并） |

### 保留与遮盖语义

- **完整保留**：系统信息、线程身份（ThreadId/Teb/优先级等）、线程上下文、
  每个线程栈的虚拟地址范围，以及全局内存记录采集到的地址集合。
- **遮盖**：所有内存视图（线程栈 + 全局记录）中，落在遮盖区间内的已采集字节
  一律写零；区间外字节原样保留；源文件未采集的地址在成品中依旧不存在。
- **按虚拟地址判定**：物理位置相同但虚拟地址不同的记录，各自按自身虚拟地址
  决定是否遮盖。
- **冲突拒绝**：多份记录对同一未遮盖（实际上对任意）虚拟地址给出的字节不
  一致时拒绝发布，错误消息指出冲突的虚拟地址。
- **去重存储**：重叠/相邻视图在成品中合并为同一段物理字节，栈与全局记录可
  共享同一文件区间，因此重复副本不会放大成品体积。
- **无残留**：成品只含三种保留流及其引用的数据，不携带源文件尾部、空隙或未被
  保留记录引用的内容；被遮盖地址的原始字节在成品任何位置都不存在。

### 错误类型（`dmpcheck.redact` 命名空间，彼此可区分）

| 异常 | 触发条件 |
| --- | --- |
| `DumpMagicError` | MDMP 签名/版本/实现判定字段错误，或头部读不全 |
| `StreamDirectoryError` | 流目录读不全、计数越界或目录条目指向文件外 |
| `SystemInfoError` | SystemInfoStream 缺失/截断，或不是 AMD64 |
| `ThreadTableError` | 线程表缺失/截断，或某线程的栈、上下文引用数据不完整（消息带线程序号与 ThreadId） |
| `MemoryRecordError` | MemoryListStream 缺失/截断、记录地址回绕或指向文件外（消息带记录序号与虚拟地址） |
| `OverlapConflictError` | 多视图在同一虚拟地址给出不同字节（消息带冲突虚拟地址） |
| `RedactionRangeError` | 调用方遮盖区间不合法（端点非整数、倒置、越界） |

基类为 `DumpFormatError`。函数无全局状态：先在目标同目录的临时文件上完整
构建，成功后以“目标不存在才提交”的原子方式（硬链接）落盘；目标已存在时抛
`FileExistsError` 且原文件不变。任何失败都删除临时文件、不触碰已存在的
目标，同一进程随后可继续处理合法转储。

## 测试

```sh
python3 -I tests/test_dmpcheck.py
python3 -I tests/test_redact.py
```

测试用的 PE/DLL 与 Minidump 均由 `tests/fixtures.py`、
`tests/redact_fixtures.py` 手工构造（不依赖 pefile 或第三方 minidump 库）；
`test_redact.py` 内置一个与实现无关的 Minidump 读取器对成品做独立交叉验证，
并包含 8 MiB 全局记录 + 三个互相重叠的 4 MiB 线程栈、成品不超过 12 MiB 的
验收场景。大尺寸转储通过稀疏文件生成；PE/重定位解析另与工作区中的 pefile
做了交叉验证。
