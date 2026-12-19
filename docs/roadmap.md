# Madrid · iOS 27 适配路线图

2026-12-14 更新。目标为 Xiaomi 18 Pro Max（SM8975 Art v2）上的 iOS 27.0.1，构建号 24A446，iPhone17,1 / D93AP / arm64e。当前到 **v0.3.8 的 Android 只读观察和主机模拟验证**。下一步同时推进原厂交接取证和新版框架迁移。没有真机可启动镜像。

## 版本与证据

| 阶段 | 已有结果 | 仍缺什么 |
| --- | --- | --- |
| v0.0.1–0.0.2 | [两版 OTA](hardware.md)、[SM8975 公共树](https://github.com/Logic-Studio/UniXNU-sm8975-common/pull/1)、[手机配置](ios27.md)、五组 DTB 和模拟 ADT | 可分配的真实 RAM、iOS 驱动 ABI |
| v0.1.x–0.2.x | Mu-Silicium 最小 FD、[交接检查](https://github.com/Logic-Studio/uefi-madrid/blob/f7203dab8ee6f28ca6932908d17e6381848f0373/Probe/Handoff.md)、Android 双屏和主屏输入观察 | 固件 GOP、真实入口与退出路径 |
| v0.3.0–0.3.7 | [QEMU 菜单](https://github.com/Logic-Studio/uefi-madrid/pull/7)加载只读 FAT12，运行 UniXNU 图形菜单和诊断 | 模拟 GOP 与内存盘不能证明手机能启动 |
| v0.3.8 | [原厂 Android 采样与独立 EFI 探针](https://github.com/Logic-Studio/uefi-madrid/pull/8)分开验证。探针仅在 Unicorn 模拟服务中运行 | 真机上没有运行自编 UEFI、DarwinBoot 或 XNU |

[上游 Madrid 页面](https://github.com/UniXNU/UniXNU/blob/0f59c6709de4cab67de1e0dc5e69942ebda2d3d5/docs/devices/madrid.md)取自设备库 main 的 `75637d2`，仍列 iPadOS 17.7.11。[设备 PR #3](https://github.com/Logic-Studio/UniXNU-madrid/pull/3) 包含 iOS 27 配置和运行时记录。待公共树和设备变更进入默认分支后，核对上游下一次同步的源提交、目标和证据等级。UEFI 分支的进度单独跟踪。

## 上游变化与迁移判据

保留 [46e7331](https://github.com/UniXNU/UniXNU/tree/46e733132a52b16fb92f12802cfbe244814e6f2b) 作为回归基线。候选为 [0f59c67](https://github.com/UniXNU/UniXNU/tree/0f59c6709de4cab67de1e0dc5e69942ebda2d3d5)，公共树固定为 `5176230`。

| 上游变化 | Madrid 的验证方法 |
| --- | --- |
| [新版示例](https://github.com/UniXNU/UniXNU/blob/0f59c6709de4cab67de1e0dc5e69942ebda2d3d5/examples/device/board.toml)使用 16 KiB CPU 页、4 KiB GPU SMMU 页 | 分别检查 XNU、ADT、内存分配与 DMA 对齐。Android 的 4 KiB 页只作观测记录。保留 4 KiB CPU 对照配置，先验证单核和计时器。 |
| [boot v4 与默认打包](https://github.com/UniXNU/UniXNU/pull/394)支持 UNXNFAT1 内嵌及分块压缩 | 在主机用合成数据验证解包、偏移、上限、截断拒绝及解压区重叠。单独检查默认数据初始化、身份与服务开关。原厂 header v4 不能证明兼容这种载荷。 |
| [内核与 NativeMetal 更新](https://github.com/UniXNU/UniXNU/pull/381)、DarwinBoot 和 XnuPrelink 依赖变化 | 分开记录补丁应用、编译、预链接和执行结果。先保持 ArmDTPlatform 与 ArmCpu 最小集。示例的 Adreno 740 支持不能外推到 Art v2 的 gen8-11-1。 |
| [输入指南](https://github.com/UniXNU/UniXNU/blob/0f59c6709de4cab67de1e0dc5e69942ebda2d3d5/docs/porting/input.md)拆分 GENI SPI 与触控协议 | 先核对总线、IRQ 和复位，再用已有主屏记录验证 Goodix GT9926 坐标。Novatek 协议不适用于此控制器。背屏仅保留显示与隔离验证，跳过背屏触控。 |

### 配置试验

新版上游 profiles/os 中没有对应的 iPhone profile。沿用本仓库的手机配置，不能直接套用同构建号的 iPad 示例。对照基线解析出 79 条补丁路径，新版解析出 93 条。两者都保留 `example = true`。数量差异尚未逐项归因，路径存在不代表补丁能应用。

在设备库根目录复现新版试验。准备独立的候选检出目录，保留原有 CI 固定版本。以下只在当前 Python 进程选用候选提交，调用 [配置检查](../tools/check_board.py) 的解析部分。

```python
import sys, tempfile
from pathlib import Path
sys.path.insert(0, "tools")
import check_board as board
board.UPSTREAM = "0f59c6709de4cab67de1e0dc5e69942ebda2d3d5"
with tempfile.TemporaryDirectory() as tmp:
    board.resolve(Path(tmp), Path("../out/upstream-0f59c67").resolve(),
                  Path("../UniXNU-sm8975-common").resolve())
```

## 后续里程碑与退出条件

以下为 Madrid 的计划版本。每项记录输入提交、测试环境、结果与未决问题。模拟通过和真机通过分开登记。

| 版本 | 工作 | 验收条件 |
| --- | --- | --- |
| v0.3.9 | 原厂平台验证 | 利用自然开机后可读的早期记录，跨启动比对具名动态区、initrd、FDT 边界。分别核对 EFI 内存表、入口 EL 与 x0、主屏扫描物理地址及格式、恢复路径。缺证据时保持未知，禁止分配。 |
| v0.4.0 | 新版 UniXNU 迁移，可与 v0.3.9 并行 | 比较两版补丁清单与顺序、组件和页大小。五组 DTB、模拟 ADT、缺 RAM 拒绝测试、菜单及探针回归通过后，再用独立 PR 更新依赖。 |
| v0.4.1 | DarwinBoot 与载荷离线验证 | 固定子模块，验证 v4 合成载荷往返和损坏样本拒绝。用模拟 EFI 内存表验证 ADT、boot_args、内存盘与内核区间互不重叠。 |
| v0.5.x | iOS 27 最小 XNU | 针对 24A446 复现补丁应用、arm64e 编译与 XnuPrelink，逐项解释未解析符号。另行记录模拟环境单核入口、中断、时钟与首条内核日志。 |
| v0.6.x | 存储、显示、输入 | 内存根卷优先。离线验证 UFS 描述和 DMA 边界、主屏 GOP 像素格式与行距、主屏触控映射，确认背屏缓冲独立。 |
| v0.7.x | 用户空间 | 依次验证只读根卷、launchd、图形服务和 SpringBoard。每一步留可复现日志，区分内核启动和桌面可交互。 |
| v0.8.x 以后 | 外设与稳定性 | 按[上游移植顺序](https://github.com/UniXNU/UniXNU/blob/0f59c6709de4cab67de1e0dc5e69942ebda2d3d5/docs/porting/steps.md)分项验证 GPU、网络、USB、音视频、基带、安全服务与功耗。每项独立验收，记录不支持项。 |

**真机条件独立于版本号。** 在[引导与恢复条件](bring-up.md)全部满足前，仅做离线实验和原厂 Android 只读观察。Linux 空洞、显示 IOVA、FDT 大小匹配均不能授权物理地址。禁止刷写 UEFI 或 XBL、切槽、删除或重分区、改动 persist。未能保证当前、重启和下次开机正常时，不尝试临时启动，也不交付真机镜像。
