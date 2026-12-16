# emuefi

在用户态运行 UEFI 应用程序，然后对它所发出的固件调用做断言。

`emuefi` 是一个 UEFI 模型测试装置。你给它一个 PE32+ EFI 应用；它把镜像映射
进仿真地址空间，按 UEFI 2.10 真实结构布局搭出一套假固件，并记录应用发起的
每一次协议调用——按顺序，带参数和状态码。

```
pip install emuefi            # 只需 unicorn
pip install emuefi[build]     # 加 keystone，可用汇编编写测试程序
```

## 为什么

测一个 bootloader 通常意味着重启一次。对于「文件打开了，但 `Read` 返回
`EFI_BUFFER_TOO_SMALL`」这类问题，这是个很差的反馈回路：每次尝试都要一个
电源周期，换回一张屏幕照片。

`emuefi` 把这类问题变成单元测试：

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

`Emulator` 接受路径或镜像字节。你传入的卷就是 guest 看到的卷；真实的文件
系统完全不参与。

失败时给出有序调用轨迹，因此能直接看出是哪一次调用返回了什么：

```
--- firmware calls ---
  BS.LocateProtocol                        x1   [EFI_SUCCESS]
  SFS.OpenVolume                           x1   [EFI_SUCCESS]
  File.Open                                x1   [EFI_NOT_FOUND]
```

## 它不是仿真器

它不模拟固件。没有 CSM，没有 PEI/DXE 派发，没有 ACPI，没有中断控制器，也
不追求时序保真。QEMU 下的 OVMF 测的是**固件**；`emuefi` 测的是**你的应用
发出的协议调用序列**。两者回答不同的问题，而 CI 里要的是快的那一个。

## 真实二进制

本项目自己没有构建的镜像，比任何针对它的测试都更能检验假固件——因为它由别
人按真规范编译，完全不在乎这个项目相信什么。

```bash
python -m emuefi run /path/to/bootmgfw.efi --firmware
```

`--firmware` 会把镜像放到它自己声明的基址，并应用基址重定位。不加它则沿用
紧凑布局，也就是 `uefi build` 生成的镜像所期望的那个。

测试套件会运行本机 Windows 上找到的七个真实 EFI 二进制（找不到就跳过）。它
们找出了 330 个测试都抓不到的接口缺陷，全都是同一种形状：**假固件填进去的
字段是 0，或者收下的参数被忽略**。清单与每一条的影响见
`docs/02-real-binaries.md`。

## 用 C 写程序

生成的头文件不是装饰品：它能编译，而且是被**真编译器**检查的，不只是被解析器。

```bash
python -m emuefi build app.c app.efi --cc   # uefi.h 不存在时会自动写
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

机器上没有编译器？`python tools/fetch_cc.py` 会下载一个便携版 gcc，核对
GitHub 公布的 SHA-256 后解压到仓库旁边。不装东西，不改 PATH。

头文件被三重验证：gcc 以 `-Wall -Wextra -Werror` 编译它；`sizeof`/`offsetof`
逐字段与目录比对；再拿一个用它编译出来的程序跑假固件，断言它画在了自己要求
的位置上。`docs/03-header-under-a-compiler.md` 记录了这条检查抓到了什么解析
器抓不到的东西——系统表的第一个成员是个不完整类型，pycparser 认为没问题，而
任何消费者都用不了。

## 已建模的部分

按 UEFI 2.10 的布局实现，所以字段偏移和状态码与规范一致，而不是近似值。

| 区域 | 覆盖 |
|---|---|
| Boot Services | `AllocatePool`/`Pages`、`GetMemoryMap`、`HandleProtocol`、`LocateProtocol`、`LocateHandleBuffer`、`OpenProtocol`、`LoadImage`、`StartImage`、`Exit`、`ExitBootServices`、`CopyMem`/`SetMem`、`SetWatchdogTimer`、事件 |
| Simple Text Output | 全部八个方法，累积进 `screen` |
| Simple Text Input | `Reset`、`ReadKeyStroke`，按键从脚本队列取 |
| Simple File System | `OpenVolume` 加完整 `EFI_FILE_PROTOCOL`（open / read / write / seek / get-set info / flush / delete） |
| Graphics Output | `QueryMode`、`SetMode`、`Blt` |
| Simple Network | 全部十四个方法，收发都带真实帧字节 |
| Loaded Image | 设备路径、加载选项、父句柄 |
| 设备路径 | 解析与构造 file path、hard drive、PCI、end 节点 |

两种行为是**刻意**建模成这样的，因为真实驱动常在这里出错：

* 文件末尾的 `Read` 返回 `EFI_SUCCESS` 且 `Size = 0`。把「成功」当成「还有
  数据」的循环在真机上会挂死，在这里同样会挂死。
* 空队列上的 `Receive` 返回 `EFI_NOT_READY`，不是错误。

## 可观测性

guest 做过的一切，从外部看：

```python
emu.screen                 # 所有写入 ConOut 的内容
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

## 编写测试程序

可以指向预编译的 `.efi`，这是常规用法。写测试时，汇编一个小程序往往比往
仓库里塞二进制文件更清爽，所以 `pebuild` 能把 x86-64 汇编变成 PE32+ 应用：

```python
from emuefi import pebuild

image = pebuild.build(source_asm, data=pebuild.utf16z("hello\r\n"))
```

源码里 `__DATA__` 是数据块的**绝对地址**。汇编器的一些怪癖见
`docs/architecture.md`——它是汇编器而不是链接器，指令支持范围窄到值得在动手
写长程序之前先读一遍。

## 故障是显式的

跳进未映射内存、没有返回、或者用尽指令预算的 guest，会产生一个 `fault`
字符串，而不是悄悄「正常结束」：

```python
emu = Emulator(image, max_instructions=1_000_000).run()
assert emu.fault is None, emu.fault
```

指令预算之所以必要，是因为 Unicorn 自带的超时在此平台上**不抛异常就返回**，
否则「跑完了」和「放弃了」看起来完全一样。

## 示例

```
python examples/hello.py       # 最小：一次 ConOut 调用
python examples/readfile.py    # locate -> open volume -> open -> read -> close
python examples/writefile.py   # fail-safe 写：写临时文件、flush、改名
python examples/wrong_slot.py  # 这个工具存在的理由：状态码对、屏幕全黑
```

每个都会打印调用轨迹，期望不满足时以非零码退出，因此也可当冒烟测试用。

## 测试

```
pip install -e .[all]
pytest
```

441 个测试，约 9 秒，不需要固件镜像。两组是有条件的，跳过时会说明原因：真实
二进制测试需要本机有 EFI 文件，C 头文件测试需要编译器。裸的 Linux CI runner
两者都有，所以整套会跑满。

编译器自检：

```bash
python tools/fetch_cc.py --check   # 报告有没有编译器、C 检查会不会被跳过
```

没有编译器时 C 相关测试会跳过，其余照跑——但那种绿灯不代表头文件被编译器验
证过。`--check` 就是用来把这两种状态区分开的。

一条会浪费一下午的环境笔记：Unicorn 靠触发并捕获访问违例来探测内存，而在
Windows 上 `faulthandler` 安装的**向量化**异常处理器会抢在 Unicorn 之前运行，
为每次探测打印一整段 Python 栈。映射其实是成功的，但输出变得没法看。所以
`pyproject.toml` 里传了 `-p no:faulthandler`。在 `conftest.py` 里调
`faulthandler.disable()` **没用**，因为插件之后会重新装回来。

## 文档

`docs/README.md` 是索引。那里编号的几篇是**教训**——每一篇都记录了一次
「外部的东西不同意这个项目」以及随后怎么改的：EDK2 头文件、Windows 自带
的 EFI 二进制、gcc、一个真实的 Linux 内核。

## 许可

MIT。
