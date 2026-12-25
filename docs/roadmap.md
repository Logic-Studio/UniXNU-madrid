# Madrid · iOS 27 移植路线图

目标是 Xiaomi 18 Pro Max（SM8975 Art v2）。当前使用 [iPhone17,1 / D93AP 的 iOS 27.0.1（24A446）配置](../os-profiles/ios-27.0.1-24A446/profile.toml)。参照[官方 arm64e 开发基线](https://unixnu.com/porting/arm64e)，保留 XNU 12377.121.6 和 Darwin 26 兼容补丁。IPSW、内核缓存和信任缓存均按手机型号核对，不能与 iPadOS 互换。默认 CPU 16 KiB、GPU 4 KiB，CPU 4 KiB 只作对照。

**[v0.5.8](kernel-runtime.md) 正在验证 iPhone17,1 的内核运行状态。** 默认 16 KiB 与 4 KiB 诊断集合均从只读 ESP 经菜单和 DarwinBoot 启动。两种配置均已观察到完整内核参数、五处地址转换和两段双核调度。严格重放仍缺四项 Image4 服务。[通用 QEMU 测试](qemu.md)和[旧 23F77 直接装载实验](ios26.md)单独保留。旧实验的 EL0、Image4 和 IOAESAccelerator 等待不计入 24A446 启动进度。真机仍限原厂 Android 只读观察。

**Stage 6 仍在验证。** [16 KiB 双卷对照](../evidence/system-volume.json)已确认 OS UUID 匹配、原厂 SystemVolume 交接和只读挂载。Apple 根认证返回 EAUTH 80，XNU 停止。分别记录 Apple 认证、UniXNU 卷策略审核、实际根卷接纳、SystemOS 挂载和来自根卷的 launchd。已安装的签名系统卷只用于后续 Apple 原生认证对照。独立核实 [Image4 初始化与 ignition_blob 返回](kernel-runtime.md#双-image4-服务对照)，不能从桌面记录反推处理函数成功。

## 按官方八步推进

按[迁移指南](https://unixnu.com/porting/migration)复核既有仓库，再按[移植步骤](https://unixnu.com/porting/steps)逐项记录结果。下表版本号是 Madrid 的计划，官网步骤与启动检查点分别验收。

| 官方步骤 | Madrid 当前证据与交付要求 |
| --- | --- |
| 1. 收集输入 | [两版 OTA](hardware.md)与[真机采样](runtime.md)确认 Art v2 和双屏合成参数。补齐动态保留区、固件内存图、启动 EL、显示扫描地址和恢复依据。缺失值保留未知。 |
| 2. 选择共享支持 | 复核 [SM8975 固定提交](../feeds.toml)、arm64e、页表、组件依赖与 24A446 ABI。先审阅 UniXNU 实现，再审阅其他移植者源码，最后处理板级差异。QEMU 的 ArmVirtPlatform 与手机的 ArmDTPlatform 分开。 |
| 3. 完成设备库 | 逐项检查 [Format 2 清单](https://unixnu.com/porting/device-repository#completion)。已有板级配置、DTS、defconfig、移植记录。仍需补齐本地配置示例、固件来源及摘要、板级 package、打包脚本与工作流。 |
| 4. 解析并检查 | 主框架直接发现设备库的 `os-profiles`。已完成 defconfig、fetch、status、tree 和 package，记录[实际锁文件](../unixnu.lock)。两组板级配置各解析 101 项补丁。 |
| 5. 硬件与固件 | 单独核对转 XNU ADT 的板级 DTS 和封装启动镜像的固件 DTB。按[固件指南](https://unixnu.com/porting/uefi-firmware)审查 Mu-Silicium DSC/FDF、UniXNU、UniXNUDxe、DarwinBoot、UniXNURamDiskDxe、DiskIoDxe、FAT 和日志导出。 |
| 6. 驱动 | 按[驱动依赖](https://unixnu.com/porting/drivers)依次验证平台、内存与页表、存储、显示与亮度、输入、GPU、Wi-Fi、蓝牙、USB、音频、视频、基带、安全与 Apple 服务、电源与热管理。每项记录编译配方、板级接入和可观测结果。主屏先行，背屏触控继续跳过。 |
| 7. 构建与启动 | 按[构建指南](https://unixnu.com/building)准备匹配的 SDK、IPSW 和本地输入。依次检查 kernel、package、firmware、根卷与 payload、bootimg 的依赖和报告。先做下方独立 QEMU 测试，再按真机条件决定后续。 |
| 8. 完成与发布 | 审查并提交实际生成的 unixnu.lock，核对文件完整性、unixnu 主题、移植记录 CI、上游目录及双语页面。同一提交记录版本、复现命令和失败项，未验证的硬件功能不列入发布能力。 |

### 步骤 4 的复核命令

从 UniXNU 主仓库根目录执行。准备方法见[引导组件工作流](../.github/workflows/boot-chain.yml)。另用 `madrid_ios27_4k_defconfig` 检查对照组。使用主框架原有的设备配置解析功能，保留上游工作树中的 profiles/os 原样。

```sh
set -e
device=../UniXNU-madrid
git rev-parse HEAD
./unixnu defconfig madrid_ios27_defconfig -D "$device"
./unixnu fetch
./unixnu status --json
./unixnu tree
./unixnu build package
python3 scripts/porting-record.py check --device "$device"
```

## 启动检查点与版本

依据[官方启动顺序](https://unixnu.com/porting/bring-up)，在每个环境独立记录输入提交、最后成功标记、失败或超时和日志。合成入口只能验证交接。GOP 菜单、XNU、完整系统与手机分别取证。

| Madrid 计划 | 检查点 | 退出条件 |
| --- | --- | --- |
| v0.5.5 重新建立基线 | QEMU 公共测试 | [六组场景和合成 DarwinBoot 交接兼容复核通过](qemu.md)。原版菜单断言和合成测试仍有差异。保留日志、截图与独立的 ArmVirt ADT。 |
| [v0.5.6 Official Boot Chain](official-boot.md) | 1 UEFI → 2 UniXNU → 3 Payload → 4 DarwinBoot → 5 XNU 入口 | QEMU 两组均命中物理入口、`_arm_init`、`_PE_init_platform`，核对参数与指令。16 KiB 缺 ADT 时返回菜单。 |
| [v0.5.7 XNU Platform Initialization](platform-init.md) | 5 XNU 平台初始化 | 双页配置通过两次 PE 返回、ArmDTPlatform、内核版本与启动参数副本、62.5 MHz 时间基准、PPI 27 及中断返回。SGI 单独测量。UART 直出、辅核持续运行与未绑定接口单列复核。 |
| [v0.5.8 Kernel Runtime Stabilization](kernel-runtime.md) | 5 内核日志和持续调度 | XNU 逐字打印版本和启动参数，验证第 17 次定时器返回、两段双核调度、逐槽重放和未绑定接口。官方 Stage 5 与项目的严格预链接结果分列。 |
| v0.6.x | 6 存储与根卷 | 分别验证模拟块设备与 Madrid UFS。对照分区容量、OS/SystemOS 窗口、根 UUID、只读挂载返回及首个进程。若复现服务等待，先核对上游驱动选择、链接与注册证据。 |
| v0.7.x | 7 用户态 | 记录来自根卷的 launchd、Data 挂载、首个可见进程与显示服务，另验 SpringBoard 和主屏输入。 |
| v0.8.x 至 RC | 硬件回归与发布 | 逐项补齐步骤 6 的驱动证据，按步骤 8 复核源码、可复现构建、启动日志、恢复路径和已知限制。 |

**真机准入单独判断。** 在[交接与恢复条件](bring-up.md)核实前只允许离线实验与原厂 Android 只读观察。禁止使用模拟地址、Linux 空洞或显示 IOVA 分配固件内存。禁止刷写 UEFI/XBL、切槽、删除或重分区、修改 persist。无法保障正常启动和下次开机时，不尝试临时启动或交付真机镜像。

## 历史证据

| 阶段 | 已有结果 | 仍缺什么 |
| --- | --- | --- |
| v0.0.1–0.0.2 | [两版 OTA](hardware.md)、[SM8975 公共树](https://github.com/Logic-Studio/UniXNU-sm8975-common/pull/1)、[手机配置](ios27.md)、五组 DTB 和模拟 ADT | 可分配的真实 RAM、iOS 驱动 ABI |
| v0.1.x–0.2.x | Mu-Silicium 最小 FD、[交接检查](https://github.com/Logic-Studio/uefi-madrid/blob/f7203dab8ee6f28ca6932908d17e6381848f0373/Probe/Handoff.md)、Android 双屏和主屏输入观察 | 固件 GOP、真实入口与退出路径 |
| v0.3.0–0.3.7 | [QEMU 菜单](https://github.com/Logic-Studio/uefi-madrid/pull/7)加载只读 FAT12，运行 UniXNU 图形菜单和诊断 | 模拟 GOP 与内存盘不能证明手机能启动 |
| v0.3.8 | [原厂 Android 采样与独立 EFI 探针](https://github.com/Logic-Studio/uefi-madrid/pull/8)分开验证。探针仅在 Unicorn 模拟服务中运行 | 真机上没有运行自编 UEFI、DarwinBoot 或 XNU |


## 上游变化与迁移判据

保留 [46e7331](https://github.com/UniXNU/UniXNU/tree/46e733132a52b16fb92f12802cfbe244814e6f2b) 作为回归基线。v0.4.0 对照版本为 [0f59c67](https://github.com/UniXNU/UniXNU/tree/0f59c6709de4cab67de1e0dc5e69942ebda2d3d5)，公共树固定为 `5176230`。

| 上游变化 | Madrid 的验证方法 |
| --- | --- |
| [新版示例](https://github.com/UniXNU/UniXNU/blob/0f59c6709de4cab67de1e0dc5e69942ebda2d3d5/examples/device/board.toml)使用 16 KiB CPU 页、4 KiB GPU SMMU 页 | 分别检查 XNU、ADT、内存分配与 DMA 对齐。Android 的 4 KiB 页只作观测记录。保留 4 KiB CPU 对照配置，先验证单核和计时器。 |
| [boot v4 与默认打包](https://github.com/UniXNU/UniXNU/pull/394)支持 UNXNFAT1 内嵌及分块压缩 | 在主机用合成数据验证解包、偏移、上限、截断拒绝及解压区重叠。单独检查默认数据初始化、身份与服务开关。原厂 header v4 不能证明兼容这种载荷。 |
| [内核与 NativeMetal 更新](https://github.com/UniXNU/UniXNU/pull/381)、DarwinBoot 和 XnuPrelink 依赖变化 | 分开记录补丁应用、编译、预链接和执行结果。先保持 ArmDTPlatform 与 ArmCpu 最小集。示例的 Adreno 740 支持不能外推到 Art v2 的 gen8-11-1。 |
| [输入指南](https://github.com/UniXNU/UniXNU/blob/0f59c6709de4cab67de1e0dc5e69942ebda2d3d5/docs/porting/input.md)拆分 GENI SPI 与触控协议 | 先核对总线、IRQ 和复位，再用已有主屏记录验证 Goodix GT9926 坐标。Novatek 协议不适用于此控制器。背屏仅保留显示与隔离验证，跳过背屏触控。 |

### v0.4.0 迁移结果

CI 跟踪上游 main，v0.5.0 补丁摘要基线为 185d7ba。沿用本仓库的 iPhone profile，采用上游 v4 内嵌载荷格式。新版本的补丁差异写入日志。按[复现说明](ios27.md)运行 check_board.py。上游 active_page_size 分别返回 16384 和 4096。模拟检查 64 KiB 区间按 4 KiB 粒度拆分，未启用 GPU 或验证真实 DMA。

[补丁清单](../evidence/patches-v2.json)按解析顺序保存文件名与换行归一化后的 SHA-256。旧版 79 条相对顺序不变，新增 14 条，包括 16K、文件系统、网络、CPU 和异常处理。另有 4 条内容更新，涉及启动容量、联合文件系统和 Darwin 26 系统调用。两种配置均逐项核对 93 条。未应用补丁或编译 XNU。

v0.4.0 仅选择 ArmCpu 和 ArmDTPlatform。DarwinBoot 和 XnuPrelink 随上游提交更新。UEFI 仓库单独验证模拟菜单与探针。新版 RAM Disk 驱动默认读取固定邮箱，QEMU 需提供对应的模拟页，同时验证 /chosen 回退路径。

## v0.4.1 · DarwinBoot 与启动载荷

设备配置加入 DarwinBoot。配套的 [uefi-madrid PR #11](https://github.com/Logic-Studio/uefi-madrid/pull/11) 使用 UniXNU 的子模块提交，未改写上游加载器。原始 FAT12 和 v4 内嵌 UNXNFAT1 两种输入都经过 UniXNU 的 xnu 菜单项。主机解开 v4 的 gzip 部分，QEMU 运行虚拟平台的 BootShim。

[首次完整回归](https://github.com/Logic-Studio/uefi-madrid/actions/runs/50478755361)中，两条路径均到达 EL1，PC 为 0x42000000，x0 为 0x42004000，ADT 和内存盘分别位于 0x42008000 与 0x4200c000。验收依据是 ExitBootServices 后的 ARM64 接收器记录。检查 EL1、x0、boot_args、GOP、ADT 中的内存记录、内存盘和交接区间。合成 Mach-O 只回报入口寄存器。v0.5.0 已对照实际编译的 XNU 头文件检查结构，iPhone 出厂 ABI 和启动要求仍待确认。模拟地址不可用于设备。

## v0.5.0 · XNU Kernel Build

[macOS 双配置构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50506372654)通过。两份原生 arm64e 内核均已完成最终链接和入口检查。[构建记录](kernel.md)包含文件摘要、八个链接符号的处理和平台限制。下一步独立验收 XnuPrelink 和运行时交接。

## 旧实验记录

以下版本保留此前的实验范围。后续验收以上方检查点为准。

| 版本 | 工作 | 验收条件 |
| --- | --- | --- |
| v0.3.9 | 原厂平台验证 | 利用自然开机后可读的早期记录，跨启动比对具名动态区、initrd、FDT 边界。分别核对 EFI 内存表、入口 EL 与 x0、主屏扫描物理地址及格式、恢复路径。缺证据时保持未知，禁止分配。 |
| v0.4.0 | 新版 UniXNU 迁移，设备配置已验证 | 比较两版补丁清单与顺序、组件和页大小。五组 DTB、模拟 ADT、缺 RAM 拒绝测试、菜单及探针回归通过后，再用独立 PR 更新依赖。 |
| v0.4.1 | DarwinBoot 与载荷离线验证 | QEMU 两条路径均通过，8 个损坏的 v4 样本被拒绝。真机环境与 XNU 待验证。 |
| v0.5.0 | [XNU Kernel Build](kernel.md) | 原生编译、boot_args 布局、双页大小、Mach-O 入口和摘要。 |
| v0.5.1 | [XnuPrelink 与 Kernel Collection](collection.md) | 24A446 最小集合双页大小严格预链接通过。扩展集合仍缺 65 / 71 处引用。 |
| v0.5.2 | 单核模拟启动 | 历史 24A446 两组均进入 CoreTrust 注册函数。扩展集合剩余 55 / 61 处引用，AppleImage4 依赖集剩两处。继续核对 Image4、AMFI 的依赖和注册，再验证时钟、中断、控制台及只读根卷交接。 |
| 26.5 迁移 | [23F77 / XNU 12377](ios26.md) | 两组主集合各 7 项、零缺失、零桩。QEMU 均经过 Image4 注册，停在 AMFI 检查。扩展集合缺失 135 / 158 处。 |
| v0.5.3 | [AMFI、时钟与根设备查询](ios26.md) | 两组 13 项实验集合均零缺失、零桩。验证真实注册顺序、虚拟中断、空白 md0 的位置和长度，跟踪至 VFS 打开设备。 |
| v0.5.4 | [APFS 与恢复环境用户态](ios26.md) | 17 项严格预链接通过。两组均以只读根卷标志请求挂载恢复盘，返回 0，观察到 EL0 调用。空白盘返回 19，缺少根快照的 AppOS 被拒绝。 |
| v0.5.5 | [Image4 与系统卷](ios26.md) | 旧模拟路径曾观察到服务等待，完整根卷和 launchd 待复核。 |
