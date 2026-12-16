# emuefi

[![ci](https://github.com/fttt778/emu-efi/actions/workflows/ci.yml/badge.svg)](https://github.com/fttt778/emu-efi/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python](https://img.shields.io/badge/python-3.9%2B-blue)

在用户态运行 UEFI 应用程序，然后对它所发出的固件调用做断言。

`emuefi` 是一个 UEFI 模型测试装置。你给它一个 PE32+ EFI 应用；它把镜像映射
进仿真地址空间，按 UEFI 2.10 真实结构布局搭出一套假固件，并记录应用发起的
每一次协议调用——按顺序，带参数和状态码。

```python
from emuefi import Emulator, FakeVolume

app = open("app.efi", "rb").read()

vol = FakeVolume("FS0")
vol.add("\\EFI\\BOOT\\app.efi", content=app)

emu = Emulator(app, volumes=[vol]).run()

assert emu.statuses_of("File.Open") == [0]
assert emu.statuses_of("File.Read") == [0]
assert emu.screen == "loaded\r\n"
```

[English](README.md) | 简体中文

## 目录

- [为什么](#为什么)
- [安装](#安装)
- [快速上手](#快速上手)
- [它不是仿真器](#它不是仿真器)
- [命令行](#命令行)
- [真实二进制](#真实二进制)
- [用 C 写程序](#用-c-写程序)
- [工具箱](#工具箱)
- [已建模的部分](#已建模的部分)
- [可观测性](#可观测性)
- [示例](#示例)
- [测试](#测试)
- [文档](#文档)
- [贡献](#贡献)
- [许可](#许可)

## 为什么

测一个 bootloader 通常意味着重启一次。对于「文件打开了，但 `Read` 返回
`EFI_BUFFER_TOO_SMALL`」这类问题，这是个很差的反馈回路：每次尝试都要一个
电源周期，换回一张屏幕照片。

`emuefi` 把这类问题变成单元测试，十毫秒左右出结果：

```
--- firmware calls ---
  BS.LocateProtocol                        x1   [EFI_SUCCESS]
  SFS.OpenVolume                           x1   [EFI_SUCCESS]
  File.Open                                x1   [EFI_NOT_FOUND]
```

失败时给出有序调用轨迹，因此能直接看出是哪一次调用返回了什么。

## 安装

需要 x86-64 上的 Python 3.9+（Windows、Linux、macOS 均可）。

```bash
git clone https://github.com/fttt778/emu-efi
cd emu-efi
pip install -e ".[all]"
```

也可以不克隆、直接从仓库安装：

```bash
pip install "emuefi[all] @ git+https://github.com/fttt778/emu-efi.git"
```

想少装点的话，可选的 extras：

| 命令 | 增加什么 |
|---|---|
| `pip install .` | 只有 `unicorn`——仿真器和 `FakeVolume` |
| `pip install ".[build]"` | + `keystone`——用汇编写测试程序、`uefi build` |
| `pip install ".[disasm]"` | + `capstone`——`uefi disasm` |
| `pip install ".[test]"` | + `pytest`、`pycparser` |
| `pip install ".[all]"` | 以上全部 |

在源码目录里，不安装也能用 `python -m emuefi`（前提是有 `unicorn`），而且不会
误用旧的已安装版本。

## 快速上手

```bash
# 1. 跑测试套件——不需要固件镜像，大部分测试也不需要编译器
pytest

# 2. 汇编一个极小的 EFI 程序，放到假固件上执行
python -m emuefi run examples/hello.asm

# 3. 查偏移，不要靠猜
python -m emuefi api runtime
python -m emuefi api struct EFI_SYSTEM_TABLE

# 4. 反汇编字节，并标注它发起的固件调用
python -m emuefi disasm 4889d0488b4040ff5008c3
```

第 4 步的输出：

```
0x00000000  4889d0                   mov rax, rdx
0x00000003  488b4040                 mov rax, qword ptr [rax + 0x40]
0x00000007  ff5008                   call qword ptr [rax + 8]
                                  -> ConOut.OutputString
0x0000000a  c3                       ret
```

或者看一个完全跑在仿真固件上的游戏（每一帧都是一个被仿真器执行的真实 PE 镜像）：

```bash
python examples/play_snake.py --demo
```

```
SNAKE   score 0  len 3  turn 30/2000
-----------------------------------------------------------------------------
|                                                                           |
|                                                                           |
|                               oo@                                         |
|                                                                           |
|                                          *                                |
|                                                                           |
-----------------------------------------------------------------------------

arrows move   q quits
```

## 它不是仿真器

它不模拟固件。没有 CSM，没有 PEI/DXE 派发，没有 ACPI，没有中断控制器，也
不追求时序保真。QEMU 下的 OVMF 测的是**固件**；`emuefi` 测的是**你的应用
发出的协议调用序列**。两者回答不同的问题，而 CI 里要的是快的那一个。

## 命令行

`uefi` 命令（或 `python -m emuefi`）提供整套工具：

| 命令 | 作用 |
|---|---|
| `uefi api tables` | Boot Services 和 Runtime Services 表、大小、签名 |
| `uefi api boot` / `api runtime` | 每个方法的偏移、签名和备注 |
| `uefi api struct NAME` | 一个结构体的逐字段布局（`EFI_TIME`、`EFI_SYSTEM_TABLE` 等） |
| `uefi api protocols` | 协议 GUID，测试按规范文本校验 |
| `uefi api status` | `EFI_STATUS` 状态码 |
| `uefi inspect app.efi` | 各节、入口、子系统、镜像基址 |
| `uefi disasm HEX` | 反汇编并标注 UEFI 调用（也接受 `@file`） |
| `uefi build app.asm app.efi` | 把 x86-64 汇编编成 EFI 应用 |
| `uefi build app.c app.efi --cc` | 用生成的 C 头文件编译 C |
| `uefi run app.efi` | 在假固件上运行并打印报告 |
| `uefi run app.efi --firmware` | 按真实固件二进制的基址运行它 |
| `uefi header [out.h]` | 打印 / 写出生成的 C 头文件 |
| `uefi image app.efi disk.img` | 把应用包进可启动的 FAT32 磁盘镜像 |
| `uefi drivers [DIR]` | 静态清点 Windows 内核驱动 |
| `uefi drivers --survey [DIR]` | 对每个 `.sys` 做节名与熵的统计普查 |
| `python tools/run_ovmf.py app.efi` | 在真 OVMF 固件（QEMU）上启动这个 FAT32 镜像 |

每条命令都接受 `--json`，都能从裸源码目录直接运行。`uefi run` 也可以直接给
一个 `.asm` 源文件，它会先汇编。

偏移、参数表和 GUID 全部来自一份目录 `emuefi/api.py`，`tests/test_api_catalog.py`
会检查这份目录与仿真器实际构建的表一致——所以文档不会宣称固件做不到的事。

`disasm` 值得第一个试。固件调用是通过指针的间接调用，偏移就是这条指令的全部含义：

```
0x00001004  4889d0      mov rax, rdx
0x00001007  488b4040    mov rax, qword ptr [rax + 0x40]
0x00001016  ff5008      call qword ptr [rax + 8]
                        -> ConOut.OutputString
```

## 真实二进制

本项目自己没有构建的镜像，比任何针对它的测试都更能检验假固件——因为它由别
人按真规范编译，完全不在乎这个项目相信什么。

```bash
python -m emuefi run /path/to/bootmgfw.efi --firmware
```

`--firmware` 会把镜像放到它自己声明的基址，并应用基址重定位。不加它则沿用
紧凑布局，也就是 `uefi build` 生成的镜像所期望的那个。

测试套件会运行本机 Windows 上找到的七个真实 EFI 二进制（找不到就跳过）。它
们找出了 330 个测试都抓不到的七个接口缺陷，全都是同一种形状：**假固件填进去的
字段是 0，或者收下的参数被忽略**。清单与每一条的影响见
`docs/02-real-binaries.md`。

## 用 C 写程序

生成的头文件不是装饰品：它能编译，而且是被**真编译器**检查的，不只是被解析器。

```bash
python -m emuefi build app.c app.efi --cc   # 源码旁没有 uefi.h 时会自动写
python -m emuefi run app.efi
```

```c
#include "uefi.h"

EFI_STATUS EFIAPI efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE *st)
{
    static CHAR16 msg[] = L"hello from C\r\n";
    (void)image;
    st->ConOut->OutputString(st->ConOut, msg);
    return 0;
}
```

输出：

```
--- firmware calls ---
  ConOut.OutputString                      x1   [EFI_SUCCESS]

--- screen ---
  | hello from C
```

机器上没有编译器？`python tools/fetch_cc.py` 会下载一个便携版 gcc
（w64devkit），核对 GitHub 公布的 SHA-256 后解压到仓库旁边。不装东西，
不改 PATH。

头文件被三重验证：gcc 以 `-Wall -Wextra -Werror` 编译它；`sizeof`/`offsetof`
逐字段与目录比对；再拿一个用它编译出来的程序跑假固件，断言它画在了自己要求
的位置上。`docs/03-header-under-a-compiler.md` 记录了这条检查抓到了什么解析
器抓不到的东西——系统表的第一个成员是个不完整类型，pycparser 认为没问题，而
任何消费者都用不了。

## 工具箱

仿真器只是其中一部分。底层还有：

- **`emuefi.api`**——目录：偏移、参数表、结构体布局、GUID、状态码，全是数据。
- **`emuefi.pebuild`**——把 x86-64 汇编编成 PE32+ EFI 应用，不需要 C 编译器。
  源码里 `__DATA__` 是数据块的绝对地址。
- **`emuefi.cbuild`**——用真编译器把 C 编成 PE32+ subsystem 10 镜像（支持 PE
  的链接器一步到位，或者 ELF + `objcopy`）。
- **`emuefi.cheader`**——从目录生成 `uefi.h`。
- **`emuefi.fat32`**——纯 Python 生成可启动的 FAT32 磁盘镜像。
- **`emuefi.disasm`**——反汇编并标注 UEFI 调用。
- **`emuefi.drivers`**——Windows 内核驱动的静态分析。

如果你要把这个仓库交给一个 agent，让它先读 [`AGENT.md`](AGENT.md)：能力边界、
最花时间的坑、以及声称改动生效之前该检查什么。

## 已建模的部分

按 UEFI 2.10 的布局实现，所以字段偏移和状态码与规范一致，而不是近似值。

| 区域 | 覆盖 |
|---|---|
| Boot Services | `AllocatePool`/`Pages`、`GetMemoryMap`、`HandleProtocol`、`LocateProtocol`、`LocateHandleBuffer`、`OpenProtocol`、`LoadImage`、`StartImage`、`Exit`、`ExitBootServices`、`CopyMem`/`SetMem`、`SetWatchdogTimer`、事件 |
| Runtime Services | `GetVariable`、`SetVariable`、`GetNextVariableName`、`QueryVariableInfo`、`GetTime`、`SetVirtualAddressMap`、`ConvertPointer`、`ResetSystem`；依赖硬件的那些返回 `EFI_UNSUPPORTED`，而不是空槽 |
| Simple Text Output | 全部八个方法，累积进 `screen`（80x25 字符网格在 `display`） |
| Simple Text Input | `Reset`、`ReadKeyStroke`，按键从脚本队列取 |
| Simple File System | `OpenVolume` 加完整 `EFI_FILE_PROTOCOL`（open / read / write / seek / get-set info / flush / delete） |
| Graphics Output | `QueryMode`、`SetMode`、`Blt` |
| Simple Network | 全部十四个方法，收发都带真实帧字节 |
| Loaded Image | 设备路径、加载选项、父句柄 |
| 设备路径 | 解析与构造 file path、hard drive、PCI、end 节点 |

三种行为是**刻意**建模成这样的，因为真实驱动常在这里出错：

* 文件末尾的 `Read` 返回 `EFI_SUCCESS` 且 `Size = 0`。把「成功」当成「还有
  数据」的循环在真机上会挂死，在这里同样会挂死。
* 空队列上的 `Receive` 返回 `EFI_NOT_READY`，不是错误。
* `Data == NULL` 的 `GetVariable` 返回 `EFI_BUFFER_TOO_SMALL` 并写回所需大小，
  符合规范 8.2.1——不是 `EFI_SUCCESS`。两段式「先问大小再读」的写法靠的就是这个。

变量存储以 `(VendorGuid, Name)` 为键，因为名字本身并不唯一：`BootOrder` 只在
全局命名空间里有，但两个厂商都可以定义 `Setup`。`ExitBootServices` 调用之后，
仅限 Boot Services 的变量就不再可见。

## 可观测性

guest 做过的一切，从外部看：

```python
emu.screen                 # 所有写入 ConOut 的内容
emu.display                # 80x25 字符网格，渲染成文本
emu.trace                  # [(函数名, 状态), ...]，按调用顺序
emu.trace_summary()        # 分组统计，状态码已解码
emu.statuses_of("File.Read")   # 只看状态码，按顺序
emu.called("BS.Exit")      # 到底有没有被调用
emu.notes                  # 解码后的参数：模式、路径、改名、帧
emu.exit_code              # guest 传给 BS.Exit 的值
emu.fault                  # None，或提前终止的原因
emu.instructions           # 实际执行的指令数
emu.mem_writes             # 对镜像区的写入，最多留 128 条
emu.report()               # 以上全部，文本形式
```

## 示例

每个示例都会打印调用轨迹，期望不满足时以非零码退出，因此也可当冒烟测试用。

| 文件 | 展示什么 |
|---|---|
| `examples/hello.py` | 最小：汇编 `hello.asm`，一次 `ConOut.OutputString` 调用 |
| `examples/readfile.py` | locate -> open volume -> open -> read -> close |
| `examples/writefile.py` | fail-safe 写：写临时文件、flush、改名 |
| `examples/getvar.py` | `RuntimeServices->GetVariable`，存在与不存在，大小查询 |
| `examples/sysinfo.py` | 一个真实程序：固件厂商、控制台、时钟，全部经协议读取 |
| `examples/snake.py` | 游戏规则在 Python，绘制和输入走固件 |
| `examples/play_snake.py` | 在终端里玩（或 `--demo` 看它自己玩） |
| `examples/snakeplay.py` | 独立的 `snakeplay.asm`，在真固件上可交互，在这里验证 |
| `examples/wrong_slot.py` | 这个工具存在的理由：状态码对、屏幕全黑 |

```bash
python examples/hello.py
python examples/sysinfo.py
python examples/play_snake.py --demo
```

### 游戏，以及比游戏更重要的部分

`snake.py` 在仿真固件上跑一个可玩的贪吃蛇。棋盘用 `SetCursorPosition` +
`OutputString` 画，输入来自 `ConIn.ReadKeyStroke`，进入时挂上 watchdog、退出
时摘掉。规则在 Python 里，不用 CPU 就能测；生成的汇编才是经过固件的那部分。

它值得读的地方不是游戏本身。一个死等按键的 UEFI 应用会把真机挂住，而这个
错误很容易不小心写出来。有四样东西给它兜底，每一条都有测试证明：

| 边界 | 挡住什么 |
|---|---|
| 每一回合固定轮询次数 | 永远等下去的回合 |
| `MAX_TURNS` 之后结束 | 永远不结束的一局 |
| 连续空轮询就结束 | 闲置机器一直占着固件 |
| `Emulator(max_instructions=...)` | 无视以上全部的某个程序 |

最后一条是兜底，不是纸上谈兵：指向一个手写的无限轮询循环，它会在 0.27 秒、
300,000 条指令时以 `instruction budget exhausted` 停下。没有它，仿真器自己会
挂住——和真机上是同一种失败。

`sysinfo` 是理解这个仿真器作为**开发工具**（而不只是测试装置）该先读的一个。
它是一个正常的 UEFI 应用——约 150 行 x86-64，固件可以从磁盘加载它——打印机器
报告的自述信息：

```
UEFI system information
------------------------
vendor   : emuefi
revision : 1.0
mode     : 1
console  : 80 x 25

clock    : 2026-01-01 00:00:00
```

每个值都在运行时来自某个协议。写它的过程中发现了假固件里三个行为测试没碰到
的缺陷：

* `ConOut->Mode`（偏移 0x48，在九个方法之后）不存在，读当前模式的 guest
  解引用了空指针。
* `QueryMode` 只接受 mode 0，而 `Mode` 报的是 1，问自己所在的那个模式反而
  返回 `EFI_UNSUPPORTED`。
* `Mode` 结构体的字段是 `INT32`，而从来没人写过它们。

## 测试

```bash
pip install -e ".[all]"
pytest
```

467 个测试，约 14 秒，不需要固件镜像。三组是有条件的，跳过时会说明原因：真实
二进制测试需要本机有 EFI 文件，C 头文件 / C 构建测试需要编译器，OVMF 启动测试
需要带 EDK2 固件的 QEMU（`python tools/fetch_qemu.py`）。裸的 Linux CI runner
前两组都有，所以它们会跑。

环境自检：

```bash
python tools/fetch_cc.py --check     # C 头文件 / 构建测试用的编译器
python tools/run_ovmf.py --check     # 启动测试用的 QEMU + OVMF
```

OVMF 测试把 `emuefi.fat32` 构建的镜像放到真 EDK2 固件上启动，断言应用的输出
出现在串口控制台。它发现了什么——以及 `uefi drivers --survey` 在一台 Windows
机器的 629 个驱动上发现了什么——写在
[`docs/05-ovmf-and-driver-survey.md`](docs/05-ovmf-and-driver-survey.md)。

一条会浪费一下午的环境笔记：Unicorn 靠触发并捕获访问违例来探测内存，而在
Windows 上 `faulthandler` 安装的**向量化**异常处理器会抢在 Unicorn 之前运行，
为每次探测打印一整段 Python 栈。映射其实是成功的，但输出变得没法看。所以
`pyproject.toml` 里传了 `-p no:faulthandler`。在 `conftest.py` 里调
`faulthandler.disable()` **没用**，因为插件之后会重新装回来。

## 文档

先看 [`docs/design.zh-CN.md`](docs/design.zh-CN.md)（[English](docs/design.md)）：
各模块怎么拼起来、内存布局、模块地图、怎么扩展。

[`docs/README.md`](docs/README.md) 是索引。那里编号的几篇是**教训**——每一篇
都记录了一次「外部的东西不同意这个项目」以及随后怎么改的：EDK2 头文件、
Windows 自带的 EFI 二进制、gcc、一个真实的 Linux 内核。

| 文档 | 内容 |
|---|---|
| [`docs/design.zh-CN.md`](docs/design.zh-CN.md) | 设计总览、图示、模块地图、扩展指南 |
| [`docs/architecture.md`](docs/architecture.md) | 仿真器怎么工作，以及塑造了设计的那些坑 |
| [`docs/01-ace-notes.md`](docs/01-ace-notes.md) | `uefi drivers` 在一台 Windows 机器上看到了什么 |
| [`docs/02-real-binaries.md`](docs/02-real-binaries.md) | 真实 EFI 二进制找出的七个缺陷 |
| [`docs/03-header-under-a-compiler.md`](docs/03-header-under-a-compiler.md) | 生成的 C 头文件，被 gcc 编译 |
| [`docs/04-local-linux.md`](docs/04-local-linux.md) | 在 QEMU 里的真实 Linux 上跑测试套件 |
| [`docs/05-ovmf-and-driver-survey.md`](docs/05-ovmf-and-driver-survey.md) | 在真 OVMF 上启动 FAT32 镜像；629 个驱动的节/熵普查 |

## 贡献

欢迎提 issue 和 PR。简短版见 [`CONTRIBUTING.md`](CONTRIBUTING.md)：跑
`pytest` 和 `ruff check .`，修了什么就补什么测试，文档里「原来错在哪」的记录
保持诚实。

## 许可

MIT——见 [`LICENSE`](LICENSE)。`tests/spec/` 下 vendored 的 EDK2 头文件是
BSD-2-Clause-Patent；见 [`tests/spec/README.md`](tests/spec/README.md)。
