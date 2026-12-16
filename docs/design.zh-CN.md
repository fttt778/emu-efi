# 设计

各模块怎么拼在一起，写给准备读代码或改代码的人。只想**用** `emuefi` 的话，
看 [README.zh-CN.md](../README.zh-CN.md) 就够了；这一页解释代码为什么切成现在这样。

English: [design.md](design.md)

## 1. 整体形状

`emuefi` 只回答一个问题：**给定一个 PE32+ UEFI 应用，它发出了哪些固件调用——
什么顺序、什么参数、什么结果？** 不需要真固件，用户态运行，毫秒级返回。

同一套核心有两个入口：

| 层 | 入口 | 什么时候用 |
|---|---|---|
| Python 库 | `from emuefi import Emulator, FakeVolume` | 写测试、写工具 |
| 命令行 | `python -m emuefi ...`（安装后也可用 `uefi ...`） | 查看镜像、偏移、结构体 |

一切都围绕一份数据文件：`emuefi/api.py`——**目录（catalogue）**。假固件的函数表、
生成的 C 头文件、`uefi api` 的输出、反汇编器标注的调用名，全部来自它。

```mermaid
flowchart LR
    subgraph sources[程序来源]
        ASM["x86-64 汇编<br/>pebuild.py"]
        CSRC["C 源码 + uefi.h<br/>cbuild.py"]
        EXIST["已有的 .efi<br/>pe.py"]
    end

    CAT[("emuefi/api.py<br/>目录")]
    EMU["Emulator<br/>emulator.py"]
    VOL["FakeVolume<br/>volumes.py"]
    UC[("Unicorn<br/>x86-64 CPU")]
    OUT["emu.trace<br/>emu.screen / display<br/>emu.report()"]

    ASM --> IMG["PE32+ 镜像"]
    CSRC --> IMG
    IMG --> EMU
    EXIST --> EMU
    VOL --> EMU
    CAT --> EMU
    CAT --> HDR["cheader.py -> uefi.h"]
    CAT --> DIS["disasm.py<br/>标注 BS.* / RT.* / ConOut.*"]
    CAT --> CLI["cli.py<br/>uefi api / inspect / build / run / ..."]
    CLI --> EMU
    EMU --> UC
    EMU --> OUT
```

## 2. 一次运行里发生了什么

```mermaid
sequenceDiagram
    participant Caller
    participant PE as pe.py
    participant Emu as Emulator
    participant Uc as Unicorn
    Caller->>PE: load(image)
    PE-->>Caller: PEImage（节、入口、ImageBase、.reloc）
    Caller->>Emu: Emulator(image, volumes=[...])
    Emu->>Emu: 映射镜像、栈、堆、shim 页、数据页
    Emu->>Emu: 每个 shim 槽写一条 `ret`
    Emu->>Emu: 构建 SystemTable、BootServices、RuntimeServices、<br/>各协议——全部来自 api.py
    Emu->>Emu: 映射各节、应用重定位、构建 LoadedImage
    Caller->>Emu: run()
    Emu->>Uc: emu_start(entry, HALT_ADDR)
    loop 每条指令
        Uc-->>Emu: UC_HOOK_CODE——指令预算
        Uc-->>Emu: UC_HOOK_CODE 命中 shim 页
        Emu->>Emu: 按 MS x64 ABI 读参数、跑处理器、<br/>写 RAX、记入 trace
        Emu-->>Uc: ret
    end
    Uc-->>Emu: 到达 HALT_ADDR（或因 fault 停止）
    Emu-->>Caller: screen、trace、fault、notes、volumes
```

用文字说：

1. **解析。** `pe.py` 读 PE32+ 头：各节、入口 RVA、`ImageBase`、`SizeOfImage`、
   `.reloc` 重定位目录。
2. **选布局。** 默认把镜像映射到 `0x100000`，装置自己的区域放在固定地址。
   `--firmware`（`honour_image_base=True`）则把镜像放到它自己的 `ImageBase`，
   并把装置的区域搬到 `0x7000_...` 以上——真实 Windows 二进制链接在高地址，
   用的是绝对地址。
3. **搭假固件。** 每张表都分配在堆区，每个函数槽指向 shim 页里独立的
   16 字节槽位，槽位里只有一条 `ret`（`0xC3`）。
4. **挂住 shim 页。** 一个 `UC_HOOK_CODE` 覆盖整页。guest 执行到某个槽位时，
   Python 查出这个地址代表哪个方法，从 `RCX/RDX/R8/R9` 和栈上读参数，跑处理器，
   把状态码写进 `RAX`，把 `(名字, 状态)` 追加到 `emu.trace`，再让 `ret` 回到 guest。
5. **运行。** 入口以 `RCX = ImageHandle`、`RDX = SystemTable` 调用，返回地址是
   `HALT_ADDR`。入口正常 `ret` 就会落到 `HALT_ADDR` 并停止。
6. **报告。** `run()` 之后读 `emu.screen`、`emu.trace`、`emu.fault`、`emu.notes`、
   `emu.exit_code`，或调用 `emu.report()`。

### 内存布局（默认）

| 区域 | 基址 | 大小 | 用途 |
|---|---|---|---|
| 镜像 | `0x00100000` | 1 MiB | PE 镜像 |
| 栈 | `0x10000000` | 1 MiB | `RSP` 从顶部附近开始 |
| 堆 | `0x20000000` | 16 MiB | 表、缓冲区、`AllocatePool`/`Pages` 的 bump 分配器 |
| Shim | `0x30000000` | 4 KiB | 256 个 16 字节槽位，各一条 `ret` |
| 数据 | `0x40000000` | 64 KiB | 基址处是 `HALT_ADDR`，其余是暂存区 |

除此之外不映射任何内存。访问这些区域之外会触发 `UC_HOOK_MEM_UNMAPPED`，
记进 `emu.fault`——野跳转会被看见，而不是悄悄当零执行。

带 `--firmware` 时，栈、堆、shim、数据区搬到 `0x7000_0000_0000` 及以上，
给镜像让它待在自己链接的基址。

## 3. 模块地图

### 核心

| 模块 | 职责 | 主要入口 |
|---|---|---|
| `api.py` | UEFI 目录，纯数据：44 个 Boot Services 方法、14 个 Runtime Services 方法、10 个结构体、9 个协议 GUID、6 张协议接口表、22 个状态码 | `BOOT_SERVICES`、`RUNTIME_SERVICES`、`STRUCTS`、`PROTOCOLS`、`INTERFACES`、`method_at()`、`struct_for()`、`interface_of()` |
| `emulator.py` | 假固件：布局、shim 页、表、处理器、钩子、运行循环、可观测性 | `Emulator`、`GraphicsOutput`、`SimpleNetwork`、`FileHandle` |
| `pe.py` | PE32+ 解析、映射进 Unicorn、基址重定位 | `PEImage`、`load()`、`map_into()`、`apply_relocations()` |
| `volumes.py` | Simple File System 背后的内存文件系统（路径大小写不敏感） | `FakeVolume`、`FNode` |
| `devpath.py` | 构造和解析设备路径节点（file path、hard drive、PCI、end） | `build()`、`parse()`、`filepath_node()`、`harddrive_node()` |
| `constants.py` | 状态码、协议 GUID、规范常量 | `EFI_SUCCESS`、`GUID_*`、`status_name()` |

### 构建与生成

| 模块 | 职责 | 主要入口 |
|---|---|---|
| `pebuild.py` | 把 x86-64 汇编编成 PE32+ EFI 应用（keystone）。`__DATA__` 是放在代码之后的标签，不是 `.equ` 常量 | `build()`、`build_ex()`、`utf16z()` |
| `cbuild.py` | 用真编译器把 C 编成 UEFI 应用。两条链接路线：支持 PE 的链接器，或 ELF + `objcopy` | `build()`、`find_compiler()`、`BuildError` |
| `cheader.py` | 从目录生成 `uefi.h`，填充字段显式写出 | `generate()` |
| `fat32.py` | 纯 Python 的 FAT32 镜像写入器（BPB、FAT、LFN 条目、`.`/`..`），无依赖 | `build()`、`bootx64()`、`describe()` |

### 核心之外的工具

| 模块 | 职责 | 主要入口 |
|---|---|---|
| `cli.py` | `uefi` 命令行：`api`、`inspect`、`disasm`、`build`、`run`、`header`、`image`、`drivers`；每条命令都支持 `--json` | `main()` |
| `disasm.py` | 反汇编 x86-64 并标注固件调用。一个很小的寄存器模型跨指令跟踪 `SystemTable`、`BootServices`、`RuntimeServices`、`ConOut` 和协议指针；拿不准时留空，不猜 | `annotate()`、`describe()`、`parse_bytes()` |
| `drivers.py` | 静态清点 Windows 内核驱动：PE 节形状、从服务数据库读加载顺序，以及总体普查（节名、整节/分块熵、导入表）。只读文件，不加载任何东西 | `scan()`、`early_loaders()`、`report()`、`survey()` |

### 依赖方向

```mermaid
flowchart TD
    api
    constants
    devpath --> constants
    volumes --> constants
    pe
    pebuild
    fat32
    cheader --> api
    disasm --> api
    emulator --> api
    emulator --> constants
    emulator --> devpath
    emulator --> pe
    emulator --> volumes
    cbuild --> pe
    drivers --> pe
    cli --> api
    cli -.-> emulator
    cli -.-> pebuild
    cli -.-> cbuild
    cli -.-> cheader
    cli -.-> fat32
    cli -.-> disasm
    cli -.-> drivers
```

叶子模块（`api`、`constants`、`pe`、`pebuild`、`fat32`）不依赖任何内部模块，
可以单独使用。`cli.py` 在用到哪个重模块时才在命令函数里导入，所以
`uefi api tables` 不需要 keystone、capstone 或编译器。

## 4. 设计取舍

这些决定容易被质疑，每条都写清为什么最后选它。

**shim 页是一页 `ret`，不是模拟出来的函数体。** 固件通过函数表里的指针调用。
guest 只需要一个可调用地址，且这个地址能标识是哪个函数；不需要那里有真正的
机器码。一页 `ret` 加一个代码钩子，就给每个方法一个独立地址、运行 Python
处理器，并且把调用约定完全留给 guest：guest 的 ABI 错了，就会像在真机上一样坏掉。
详见 [architecture.md](architecture.md#the-shim-mechanism)。

**一份目录，多个消费者。** 仿真器的表、`uefi api`、`uefi header`、`uefi disasm`
都读 `emuefi/api.py`。如果各留一份偏移，迟早会悄悄漂移——错误偏移不会崩，
它会调到隔壁函数并返回一个看起来合理的状态码。`Emulator.__init__` 会调用
`_check_table_against_catalogue`，装上的处理器和目录不一致就抛异常，
所以不一致在第一次构造 `Emulator` 时就暴露，而不是在 guest 里隔了三层才发现。

**故障显式化，外加指令预算。** Unicorn 自带的超时在某些平台上不抛异常就返回，
这会让「跑完了」和「放弃了」看起来一样。`emulator.py` 用 `UC_HOOK_CODE` 自己数
指令，超过 `max_instructions`（默认 50,000,000）时写入 `emu.fault`；没到达
`HALT_ADDR` 也写入。每次运行要么停机、要么退出、要么给出 fault 字符串——
不会悄无声息。

**ABI 用数据描述，不用散文。** 偏移、参数表、字段布局、GUID 都是 `api.py` 里的
记录。这样 `uefi api` 能打印它们，C 头文件能从同一处生成，更重要的是——
`tests/speccheck.py` 能从 vendored 的 EDK2 头文件独立推算布局来做对比。

**外部裁判。** 拿自己跟自己比不算检查。这个项目曾经在自测全绿的情况下错了好几处，
所以 ABI 的每一部分都要和仓库之外的东西对表：EDK2 头文件、真实的 Windows EFI
二进制、gcc、真实 Linux 内核。几篇教训（[02](02-real-binaries.md)、
[03](03-header-under-a-compiler.md)、[04](04-local-linux.md)）记录了各自抓到了什么。

**可复现的 C 构建。** PE 头里有 `TimeDateStamp`；ld 会把当前时间写进去，于是同一份
源码隔一秒构建两次，产物在 `0x88` 处不同。`cbuild.py` 传了
`-Wl,--no-insert-timestamp`（0 表示「无时间戳」，是合法值）；测试会跨过一个
秒边界再比，另外直接断言 `TimeDateStamp == 0`。

## 5. 怎么测的

测试套件是设计的一部分，不是事后补的。每一层都有一个用「不是它自己生产的东西」
来检查的测试：

| 层 | 位置 | 证明了什么 | 裁判 |
|---|---|---|---|
| 目录 vs 仿真器 | `tests/test_api_catalog.py` | 每个 `BS_*`/`RT_*` 常量都有目录条目和同偏移的处理器 | 测试里手抄的规范偏移；构造出的固件 |
| 目录 vs EDK2 头文件 | `tests/test_catalogue_against_spec.py`、`tests/speccheck.py` | 大小和字段偏移与按 C 声明推算的结果一致 | vendored EDK2 头文件（`tests/spec/`） |
| 规范引擎自身 | `tests/test_spec.py` | `speccheck.py` 算得对 | 手抄的 UEFI 2.10 数值 |
| 头文件 vs 编译器 | `tests/test_cheader.py`、`tests/test_cheader_cc.py`、`tests/ccprobe.py` | `uefi.h` 是合法 C，且 `sizeof`/`offsetof` 与目录一致 | pycparser 和 gcc |
| C 构建 | `tests/test_build_with_cc.py`、`tests/test_cbuild.py` | C 程序能编译、链接、运行、画在要求的位置；同输入产出同字节 | gcc、仿真器 |
| 仿真器行为 | `tests/test_emulator.py`、`test_bootservices.py`、`test_runtime_services.py`、`test_filesystem.py`、`test_network.py`、`test_tables.py` | 各协议的行为，包括刻意建模的怪癖（EOF 的 `Read`、空 `Receive`、两段式 `GetVariable`） | 对 trace、screen、卷状态的断言 |
| 真实二进制 | `tests/test_real_images.py` | Windows 自带的 EFI 二进制不会因为装置填的字段而 fault | 别人编译的二进制 |
| FAT32 写入器 | `tests/test_fat32.py`、`tests/fat32_reader.py` | 镜像有合法 BPB、簇链、`.`/`..` 条目 | 独立读取器，以及经 `tools/run_linux_tests.py` 的真实 Linux 内核 |

运行方式：

```bash
pip install -e ".[all]"
pytest
```

467 个测试，约 14 秒。3 个在有柔性尾的结构体上跳过（没有可测的固定大小）。
三组是有条件的，跳过时会说明原因：编译器测试需要 C 编译器（`EMUEFI_CC`，或
`tools/fetch_cc.py`），真实二进制测试需要本机有 EFI 文件（Windows，或
`UEFI_SAMPLES`），OVMF 启动测试需要带 EDK2 固件的 QEMU（`tools/fetch_qemu.py`）。

真固件启动测试在 `tests/test_ovmf.py`，驱动 `tools/run_ovmf.py`；
`emuefi drivers --survey` 是驱动分析器的总体视图。两者都记录在
[`docs/05-ovmf-and-driver-survey.md`](05-ovmf-and-driver-survey.md)。

## 6. 怎么扩展

### 加一个 Boot 或 Runtime Services 方法

1. 在 `emuefi/api.py` 的 `BOOT_SERVICES` 或 `RUNTIME_SERVICES` 里用 `_m(...)` /
   `_this(...)` 加一条，偏移按规范（从表头起算，含表头）。
2. 在 `emuefi/emulator.py` 加对应的 `BS_*` / `RT_*` 常量。
3. 在 `_build_boot_services` / `_build_runtime_services` 的 `layout` 字典里加处理器，
   并写 `h_*` 方法。
4. 跑 `pytest tests/test_api_catalog.py tests/test_catalogue_against_spec.py`。
   构造时的检查和目录测试会在 1–3 步不一致时直接指出缺了或放错了哪个偏移。
5. 在 `tests/test_bootservices.py` 或 `tests/test_runtime_services.py` 加行为测试。

### 加一个结构体

在 `api.py` 的 `STRUCTS` 里加一个 `Struct(...)`，写清每个字段的偏移和类型。
列进 `tests/test_catalogue_against_spec.py` 的 `SAME_NAME` 后，会与 EDK2 头文件
比对；`uefi header` 会把它输出；`tests/ccprobe.py` 的 gcc 探针会量它。

### 加一个协议

1. 在 `api.py` 的 `PROTOCOLS` 里加 `Protocol(name, guid, struct, note)`；
   如果是表形接口，再加进 `INTERFACES`。
2. 在 `constants.py` 加 GUID 常量——上面用注释写规范文本形式——并在测试里
   按该文本断言。
3. 接进 `Emulator._interface_for`，让 `HandleProtocol`/`LocateProtocol` 能找到它。

### 加一个示例

放 `examples/name.py`（需要汇编就再加 `name.asm`），失败时以非零码退出，
加进 `.github/workflows/ci.yml` 的 **Examples** 步骤，并在 README 的表格里加一行。

## 7. 阅读顺序

1. [README.zh-CN.md](../README.zh-CN.md)——它是干什么的、快速上手。
2. 这一页——代码的形状。
3. [architecture.md](architecture.md)——塑造了设计的那些坑（ABI、shim、汇编方言、
   GUID、目录）。
4. 教训： [01](01-ace-notes.md)、[02](02-real-binaries.md)、
   [03](03-header-under-a-compiler.md)、[04](04-local-linux.md)、
   [05](05-ovmf-and-driver-survey.md)。
5. 测试，按这个顺序：`test_api_catalog.py` → `test_emulator.py` →
   `test_real_images.py`。每个文件开头都有一段说明它是为抓哪个缺陷而写的。
6. [`AGENT.md`](../AGENT.md)——如果你要把仓库交给一个 agent。
