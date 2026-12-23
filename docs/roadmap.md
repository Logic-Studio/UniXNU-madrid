# Madrid · iOS 26.5 适配路线图

当前目标为 Xiaomi 18 Pro Max（SM8975 Art v2）上的 [iOS 26.5 / 23F77](ios26.md)，iPhone17,1 / D93AP / arm64e。QEMU 已进入 23F77 恢复环境用户态。当前跟踪 Image4 初始化等待和系统卷依赖。24A446 的结果仅供历史对照。真机取证停留在 v0.3.8。没有真机可启动镜像。

## 版本与证据

| 阶段 | 已有结果 | 仍缺什么 |
| --- | --- | --- |
| v0.0.1–0.0.2 | [两版 OTA](hardware.md)、[SM8975 公共树](https://github.com/Logic-Studio/UniXNU-sm8975-common/pull/1)、[手机配置](ios27.md)、五组 DTB 和模拟 ADT | 可分配的真实 RAM、iOS 驱动 ABI |
| v0.1.x–0.2.x | Mu-Silicium 最小 FD、[交接检查](https://github.com/Logic-Studio/uefi-madrid/blob/f7203dab8ee6f28ca6932908d17e6381848f0373/Probe/Handoff.md)、Android 双屏和主屏输入观察 | 固件 GOP、真实入口与退出路径 |
| v0.3.0–0.3.7 | [QEMU 菜单](https://github.com/Logic-Studio/uefi-madrid/pull/7)加载只读 FAT12，运行 UniXNU 图形菜单和诊断 | 模拟 GOP 与内存盘不能证明手机能启动 |
| v0.3.8 | [原厂 Android 采样与独立 EFI 探针](https://github.com/Logic-Studio/uefi-madrid/pull/8)分开验证。探针仅在 Unicorn 模拟服务中运行 | 真机上没有运行自编 UEFI、DarwinBoot 或 XNU |

[上游 Madrid 页面](https://github.com/UniXNU/UniXNU/blob/0f59c6709de4cab67de1e0dc5e69942ebda2d3d5/docs/devices/madrid.md)取自设备库 main 的 `75637d2`，仍列 iPadOS 17.7.11。[设备 PR #3](https://github.com/Logic-Studio/UniXNU-madrid/pull/3) 包含 iOS 27 配置和运行时记录。设备 PR #3 和路线图 PR #4 已合入 main，后续，核对上游下一次同步的源提交、目标和证据等级。UEFI 分支的进度单独跟踪。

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

## 后续里程碑与退出条件

以下为 Madrid 的计划版本。每项记录输入提交、测试环境、结果与未决问题。模拟通过和真机通过分开登记。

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
| v0.5.5 | [Image4 初始化与系统卷](ios26.md) | 进行中。两组均观察到 IOAESAccelerator 服务等待及 ignition_blob 的 gate 等待。下一步核实 23F77 服务提供者和系统卷输入。要求观察真实 Image4 请求返回，再单独确认 launchd 主入口与服务存活。保留认证和失败路径。 |
| v0.6.x | 存储、显示、输入 | 内存根卷优先。离线验证 UFS 描述和 DMA 边界、主屏 GOP 像素格式与行距、主屏触控映射，确认背屏缓冲独立。 |
| v0.7.x | 用户空间 | 依次验证只读根卷、launchd、图形服务和 SpringBoard。每一步留可复现日志，区分内核启动和桌面可交互。 |
| v0.8.x 以后 | 外设与稳定性 | 按[上游移植顺序](https://github.com/UniXNU/UniXNU/blob/0f59c6709de4cab67de1e0dc5e69942ebda2d3d5/docs/porting/steps.md)分项验证 GPU、网络、USB、音视频、基带、安全服务与功耗。每项独立验收，记录不支持项。 |

**真机条件独立于版本号。** 在[引导与恢复条件](bring-up.md)全部满足前，仅做离线实验和原厂 Android 只读观察。Linux 空洞、显示 IOVA、FDT 大小匹配均不能授权物理地址。禁止刷写 UEFI 或 XBL、切槽、删除或重分区、改动 persist。未能保证当前、重启和下次开机正常时，不尝试临时启动，也不交付真机镜像。
