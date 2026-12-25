# 从 sheng 的移植记录复核 Madrid 启动链

对照对象是小米平板 6S Pro 12.4（sheng，SM8550）。Madrid 使用 SM8975，当前实验在 QEMU virt 上运行 iPhone17,1 的 iOS 27.0.1。两者的 24A446 版本号相同，[平板 profile](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/profiles/os/ipados-27.0.1-24A446/profile.toml#L1-L50) 选用 iPad17,3 / J820AP，[Madrid profile](../os-profiles/ios-27.0.1-24A446/profile.toml) 选用 D93AP。两者均使用 XNU 12377.121.6。设备树、内核集合、卷身份和设备端结果分别归档。

## 先确定参考版本

[官网设备页](https://unixnu.com/devices/sheng)由板仓的移植记录生成。[本次框架快照](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/docs/devices/sheng.md#L1-L13)引用板仓 `4c688195`。本次另查了板仓 `5f4c6cc0`。[README](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/README.md#L5-L10) 的维护目标为 macOS 27.3，iPadOS 近期未维护、未测试。[board.toml](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/board.toml#L1-L14) 仍以 iPadOS 27 为默认，[打包工作流](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/.github/workflows/package.yml#L11-L21)默认选 macOS。复核 iPadOS 时应同时记录系统、defconfig、板仓、框架、驱动和固件版本。

例如[当期板仓的锁文件](https://github.com/UniXNU/UniXNU-sheng/blob/1c0d9770f6b3cf8de565ba793146c8d5427b979f/unixnu.lock#L24-L28)记录 SM8550 `a9f45dc6` 与 XNU `ac9718fb`，而[本次板仓快照](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/feeds.toml)选择 SM8550 `507be685`。[混合页调整](https://github.com/UniXNU/UniXNU-sheng/commit/c04659c81920510d77195b038e61c6a4fbd96864)也有独立提交。无法用当前默认配置直接复现旧报告。

## 公开历史能确认什么

下表按公开提交和实验记录的 UTC 日期整理。早期配置提交说明已有脚本，无法由仓库首次提交确定首次点亮时间。

| 2026 年 | 公开记录与证据范围 |
| --- | --- |
| 10 月 15 至 17 日 | UEFI 引入[实验内存映射](https://github.com/UniXNU/uefi-sheng/commit/289c26de643585c502fe7e97bb251d62cec7a9ce)，随后[核对原厂保留区](https://github.com/UniXNU/uefi-sheng/commit/634c7a3db8d9365add7d33f8834ac9e761cf0302)，再由 [ShengBootMemoryDxe](https://github.com/UniXNU/uefi-sheng/commit/d315aedb3b28493d7243d536417ad1d45920e582) 读取前级交接的设备树。 |
| 10 月 19 至 21 日 | [板配置从脚本迁出](https://github.com/UniXNU/UniXNU-sheng/commit/8a0c9ddab92038a50abc07fffd4882ec4e301f45)，早期[内核集合摘要](https://github.com/UniXNU/UniXNU-sheng/blob/8a0c9ddab92038a50abc07fffd4882ec4e301f45/board.toml#L15)与 [iPadOS 17.7.11 21H461](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/profiles/os/ipados-17.7.11-21H461/profile.toml#L33) 相同。同期已在做[载荷](https://github.com/UniXNU/UniXNU-sheng/commit/c37090d5a75fd9ef7b0c307ad172252b70ea05b3)、[GPU 完成通知](https://github.com/UniXNU/UniXNU-sheng/commit/b0ccf61522383c5e4dda1091252c5534213aeba5)、[触点记录](https://github.com/UniXNU/UniXNU-sheng/commit/2a1b2f63f38984f3dee43c35e0df9cafd2044552)和 [Data 计数](https://github.com/UniXNU/UniXNU-sheng/commit/1a061527f5ffb1223620b4a667907651c7d0a8ea)。 |
| 10 月 24 至 26 日 | [固件复用公共 RAM 盘驱动](https://github.com/UniXNU/uefi-sheng/commit/34c9880631b676ba7dc6d775506cf9179a7af928)，[SM8550 公共库出现](https://github.com/UniXNU/UniXNU-sm8550-common/commit/3d9b354183160a28b5bac66523b4a154379103e9)。随后 [23F84 的最小 arm64e 组件集完成链接](https://github.com/UniXNU/UniXNU-sheng/commit/6a1fae311eed7edda93dcfe7aa8212c8c07f1123)。链接、预链接、板端启动分别需要证据。 |
| 10 月 28 日 | [acdf4810](https://github.com/UniXNU/UniXNU-sheng/commit/acdf4810a102da0807bea86dd302d5a157541298) 声明使用源码内核启动 iPadOS 27 24A446，记录了板级 profile、归档和载荷选择。该提交说明没有逐项给出 Apple 根认证和 ignition 返回。 |
| 11 月 2 日及后续 | [启动修复记录](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/reports/ipados27-startup-repair-2026-11-02.md)从显示适配器取指异常推进到挂载 OS 和 SystemCryptex，随后遇到 Data 输入缺失。恢复运行时输入后看到 SpringBoard。后续[交互记录](https://github.com/UniXNU/UniXNU-sheng/blob/c897e88ff8babd8562d69a5b408566f60fbb372b/reports/ipados27-touch-frame-gaps.md#L123-L135)才有测试者目视确认。 |
| 11 月至 12 月 | [macOS 显示工作](https://github.com/UniXNU/UniXNU-sheng/commit/2e2d9dfc8183c3de51f16d001ccf90133bf1248d)展开。UEFI 后续支持[多种内存容量](https://github.com/UniXNU/uefi-sheng/commit/e0dcc1144a02979a356271fa620bddb945475460)和[内嵌载荷交接](https://github.com/UniXNU/uefi-sheng/commit/39e7a6ea91b80941cdf9e1dafaad7264909c2d06)。板仓 [CI](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/.github/workflows/package.yml#L126-L143) 固定 UEFI 为 [f8cd5789](https://github.com/UniXNU/uefi-sheng/commit/f8cd5789f33614fabee0901fbb512b050efbaa58)。这些更新晚于早期 iPadOS 实验。 |

## 按官方七阶段复核

[官方检查顺序](https://unixnu.com/porting/bring-up)用于验收。不能用表格行序替代实际开发时间线。

| 阶段 | sheng 的实现或验证依据 | Madrid 需要独立取得的证据 |
| --- | --- | --- |
| 1 · UEFI | [Mu / Silicium 平台](https://github.com/UniXNU/uefi-sheng/blob/f8cd5789f33614fabee0901fbb512b050efbaa58/README.md#L3-L24)负责保留区、GOP 和固件卷。共享 RAM 盘、DiskIo 与 FAT 使载荷可见。 | 核对本机运行时内存、动态保留、固件交接和扫描缓冲。SM8550 地址及容量不可移用。 |
| 2 · UniXNU | [板仓配置](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/board.toml#L131-L145)区分 Android v4 引导容器、固件 DTB 和 XNU 侧设备树。菜单需能读取配置并列出目标项。 | QEMU 保存菜单日志和 ESP 摘要。真机另验按键、主屏和背屏。 |
| 3 · Payload | [系统与构建配置映射](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/board.toml#L221-L229)区分 17、26、27 与 macOS。[工作流](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/.github/workflows/package.yml#L296-L309)调用板仓打包入口。 | 按实际配置复核内核、ADT、信任缓存、卷及运行时文件的来源和配对，保留每次的清单。 |
| 4 · DarwinBoot | [固件分工](https://github.com/UniXNU/uefi-sheng/blob/f8cd5789f33614fabee0901fbb512b050efbaa58/README.md#L3-L21)把菜单和加载器留给主框架。 | 分别记录加载基址、参数地址、EL1、入口与页表转换。菜单出现不能证明已进入内核。 |
| 5 · XNU | [ArmCpu / ArmDTPlatform](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L251-L260)接入共享 SoC 拓扑。当前 [16 KiB CPU 配置](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/configs/sheng_ipados27_defconfig#L1-L9)与 GPU 映射粒度分别处理。 | 在 D93AP 单独验证定时器、双核调度、原厂组件 ABI 与严格预链接。按配置重建和复查各组件，避免混用旧归档。 |
| 6 · 存储和根卷 | [SourceStorage](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/package/SourceStorage.cpp#L286-L340)在加载存储家族后启动板级 UFS。[移植记录](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L342-L364)区分设备读取、双卷窗口、根挂载和 launchd。 | QEMU 分别追踪两个只读 VirtIO 后端、UUID、挂载、认证和 PID 1。真机 UFS 的时钟、PHY、队列、SMMU 和 DMA 需另验。 |
| 7 · 用户态 | [Data 故障](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/reports/ipados27-startup-repair-2026-11-02.md#L31-L53)和[桌面验证](https://github.com/UniXNU/UniXNU-sheng/blob/c897e88ff8babd8562d69a5b408566f60fbb372b/reports/ipados27-touch-frame-gaps.md#L123-L135)是不同阶段。 | 同一启动内确认来自目标根卷的 launchd、Data、显示服务或控制台输出，再以可见、可操作的桌面作为 Madrid 的额外目标。 |

### 显示、输入及其他外设

[固件移植记录](https://github.com/UniXNU/uefi-sheng/blob/f8cd5789f33614fabee0901fbb512b050efbaa58/Platforms/Xiaomi/shengPkg/PORTING.md#L29-L40)有一个重要反例。SimpleFbDxe 复用 ABL 交接帧缓冲时曾显示菜单，另一条厂商显示初始化路径只有背光。Madrid 应分开验收交接帧缓冲、面板初始化与用户态呈现。

- [显示](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L436-L445)先核对 GOP、行距、像素格式和背光，再验证实际呈现。[GPU](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L1015-L1024)分开检查供电、固件、SMMU、提交和完成。不能从命令完成推定画面正确。
- [输入](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L695-L704)将 Novatek 原始报告、坐标变换和 HID 事件分开验证。[帧间隔分析](https://github.com/UniXNU/UniXNU-sheng/blob/c897e88ff8babd8562d69a5b408566f60fbb372b/reports/ipados27-touch-frame-gaps.md#L25-L54)用同一次启动的触点与合成时间区分输入停顿和呈现停顿。Madrid 的 Goodix 与双屏坐标需要独立校准。
- [键盘](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L824-L829)、[蓝牙](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L1200-L1205)和 [USB](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L1302-L1307)有设备验证标记。[网络](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L1575-L1582)、[音频](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L1656-L1662)、[电源](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L1765-L1772)、[视频](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L2844-L2851)和[相机](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L2901-L2908)标为已实现。具体功能和 OS 版本还需逐条读证据。历史 [arm64e-os](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/porting.toml#L2749-L2759) 的计划项涉及 23F84，不能据此否定其他版本已有的板端记录。

## 对 Madrid 当前故障的判断

在 [24A446 图标服务报告](https://github.com/UniXNU/UniXNU-sheng/blob/c897e88ff8babd8562d69a5b408566f60fbb372b/reports/ipados27-touch-frame-gaps.md#L123-L135)中，部分启动已交付缓存，PID 1 仍退出。另一轮 `41dcdcce` 同时记录 Preferences、SpringBoard 和图标服务，完成 240 秒数据导出。测试者还用常规镜像单独确认了桌面和设置中的图标。该报告来自适配者，未取得完整原始日志。其所有者根信任环境与本项目的原生 Apple 认证要求不同。

1. [平板 24A446 预链接根列表](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/board.toml#L268-L271)显式包含 AppleImage4 和 IOCryptoAcceleratorFamily。依赖集合、驱动匹配规则、接口注册、服务启动和用户态请求需要分别核实。主框架的[回归基线](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/scripts/policies/ipados-27.0.1-24A446/prelink-regression.json#L59-L68)也列有四处 Image4 未绑定目标，不能据其数量推断 D93AP 已兼容。
2. [11 月 2 日记录](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/reports/ipados27-startup-repair-2026-11-02.md#L3-L5)来自当时的工作树。记录里的第一次 SpringBoard 观察没有目视验证，后续另一份报告才确认主屏幕图标。公开材料没有给出与 Madrid 相同条件下 Apple 原生根认证成功、magazine 成功和 `ignition_blob` 返回的同轮证据。
3. [Madrid 双卷实测](../evidence/system-services.json)已分别验证 AppleImage4 取回 NativeAES 和客户端启动。保留正式启动链，优先对照同一 D93AP 构建的安装态卷与真实交接记录。根卷通过后再确认 SystemOS、Data 和 launchd。只读记录中未进入的请求保留空值。此处没有采用 sheng 的分区、复位、刷写或持久日志流程。
