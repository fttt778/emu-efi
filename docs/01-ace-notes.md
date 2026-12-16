# 关于 ACE 的静态观察

这份文件记录的是**观察**，不是评价。工具是 `uefi drivers`，读的是这台机器上的文件和服务数据库，没有加载、调用或触碰任何运行中的驱动。

写它的起因是一个念头：既然手上有能解析 PE 的工具链，能不能用它看看这台机器上跑着的反作弊。

## 先说一条结构性的事实

ACE 和 emu-efi 不在同一层，这一点决定了能做什么、不能做什么。

| | emu-efi | ACE |
|---|---|---|
| 运行层 | UEFI（无 OS） | Windows 内核 |
| PE subsystem | 10 / 11 / 12 | **1** |
| 入口 | `EFI_STATUS(ImageHandle, SystemTable)` | `DriverEntry` |
| 依赖 | Boot / Runtime Services | `ntoskrnl`、`Io*`、`Ke*` |

仿真器里没有 `ntoskrnl`。把 `ACE-BASE.sys` 喂进去，第一条内核调用就会 fault —— 不是跑不通，是根本不在一个运行环境。所以「让仿真器跑 ACE」这条路不存在，换成了分析。

## 它怎么启动

从服务数据库读到的，是这台机器上 12 个 ACE 相关驱动的加载配置：

```
ACE-BOOT         SYSTEM_START   System Reserved
ACE-ADVT         DEMAND_START   -
ACE-BASE         DEMAND_START   -
ACE-CORE102706   DEMAND_START   -
ACE-CORE10405    DEMAND_START   -
ACE-CORE202706   DEMAND_START   -
ACE-CORE20405    DEMAND_START   -
ACE-CORE302706   DEMAND_START   -
ACE-CORE30405    DEMAND_START   -
ACE-GAME         DEMAND_START   -
ACE-SSC-DRV64    DEMAND_START   -
ace-game-0       DEMAND_START   -
```

**一个是 `SYSTEM_START` 加 `System Reserved` 组，其余十一个按需加载。**

`System Reserved` 组在文件系统可用之前就被加载。这是整个设计里最关键的一点：其余组件都可以等游戏启动再说，但引导期那个必须在任何用户态代码之前就位。

对比一下正常系统：这台机器 440 个驱动里有 75 个早于文件系统加载，绝大多数是 `SCSI Miniport`、`Boot Bus Extender` 这类磁盘和总线驱动。**ACE-BOOT 和它们同组。**

## 文件本身长什么样

`uefi drivers` 扫了 440 个驱动，按「段布局不像编译器输出」筛出 7 个：

```
ACE-ADVT.sys              8.2 MB
    largest section .tvm0      7.6 MB virtual, 7.6 MB on disk
ACE-BASE.sys              3.9 MB
    largest section .tvm0      2.9 MB virtual, 2.9 MB on disk
    .data: 8192 bytes on disk expands to 2689024 at runtime
```

`ACE-ADVT` 的 `.tvm0` 段 **7.6 MB，可执行可读，名字不在 PE 规范里**。整个文件 8.2 MB，其中 7.6 MB 是这一段。

`ACE-BASE` 除了 2.9 MB 的 `.tvm0`，还有 `.data` 段：磁盘上 8 KB，运行时 2.7 MB。**这是加载时自解密或自解压的典型形状**——文件里的字节不是最终的代码。

其余五个是 `cht4vx64.sys`（`PAGEFW`，1.3 MB）和几个正常的 `.data` 展开（`iaStorV`、`adp80xx`、`xboxgip`、`VerifierExt` —— 都是零初始化缓冲区，属正常）。

## 为什么这一条不能说明好坏

`.tvm0` 这个特征，安全软件和恶意软件**完全一样**。

混淆内部结构的目的，是让不想被读的人读不到。商业反作弊和恶意软件在这件事上的需求是重合的。区别不在文件格式里，在别的地方——签名、厂商、你装它的时候是否知情。

工具报「这个段不标准」，不报「这个文件可疑」。判断留给读的人。

## 还有一层完全读不到

```
ace-boot.dat        107,372 B
  dword[0] = 16        # 头长
  dword[1] = 128
  dword[2] = 144       # 数据起点
  dword[3] = 107228    # 数据长度
  GUID     = 4eabf37d-30b3-ad47-896d-54fe0bb968aa
  payload  = 高熵，无可读串
```

`ace-boot.dat` 是加密的，`ace-boot-*.log` 也是三兆多的密文。静态分析到这里就到底了——**这不是工具不够，是设计如此**。

## 想自己看

```bash
python -m emuefi drivers              # 这台机器上值得看的那几个
python -m emuefi drivers --verbose    # 全部 440 个
python -m emuefi drivers --json       # 机器可读
python -m emuefi drivers C:\some\dir  # 换一个目录
```

工具在 `emuefi/drivers.py`，测试在 `tests/test_drivers.py`（22 项）。

## 一句实话

我一开始写这个工具的检测规则写得很糟：它把 `INIT` 段可写可执行当成可疑，结果在标准系统上抓出 11 个，**十一个全是微软自己的存储驱动**——因为 Windows Driver Kit 给每个驱动都这么编译。

规则收到现在这个程度，标准系统上是安静的，ACE 那两个才浮出来。**一条检测规则只有在指向正常机器时仍然安静，才有意义。**
