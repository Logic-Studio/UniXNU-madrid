# SM8975 移植条件与待确认项

## 前代实现能复用到哪里

对照对象为 [SM8850P iceland 的社区重建 DTSI](https://github.com/KMUIPRO/UniXNU-sm8850-common/blob/a59737d08c1f073a60ca925d81e3c610c6f2e5d0/dts/sm8850.dtsi)，属于另一台设备。Madrid 一列来自 [八份合并树的共同字段](../evidence/hardware.json) 和 [各版本 GPU 信息](../evidence/firmware.json)。

| 子系统 | 参考板 | Madrid | 结论 |
| --- | --- | --- | --- |
| CPU | 末两核 0x10000、0x10100 | 0x600、0x700 | 重新核对 MPIDR，不能直接采用前代 SMP 补丁 |
| GIC | 4 个中断单元，stride 0x40000 | 3 个中断单元，未给出 stride | 基址相同，解析规则不同 |
| Timer | 19.2 MHz | 19.2 MHz | 可参考测试方法，复核 CNTFRQ |
| Apps SMMU | 0x15000000 | 0x02e00000 | 重新描述控制器 |
| UFS | 4 段，含分离 mcq_sqd、mcq_vs | 3 段，std、mcq、ice | 只复用接口设计，重查 DMA 和 IRQ |
| 调试 UART | 0xa9c000，4 个中断单元 | 0xa9c000，3 个中断单元 | 串口输出能力未知 |
| GPU | 参考树列 5 段 reg | 每个候选列 9 段 reg，芯片 ID 分两组 | 分别验证 GPU、固件和 SMMU |

小米 17 pudding 可参考用户空间里程碑。其 [feeds.toml](https://github.com/daisukiKaffuChino/UniXNU-pudding/blob/6571dfc1220614027e09e4a82239955628343cc5/feeds.toml) 中 SoC 版本仍是占位符，不能作为可复现的 SM8975 依赖。

## UEFI 可行性

原厂 OTA 有 android_esp、xbl、xbl_config、uefi、uefi_dtb 和 cpucp_dtb。原始文件中 android_esp 为 ELF32，uefi 和 xbl 为 ELF64。uefi_dtb 内出现 hawi、maili 等兼容串，cpucp_dtb 内出现 sm8950。它们是固件内部标识，板级身份取 Madrid DTBO。存在这些分区不能证明 Bootloader 接受临时镜像，也不能证明 Mu-Silicium 可以接管原厂显示。

可在主机上继续设计 SoC 与设备层的边界。当前禁止生成真机加载地址或交付启动镜像。所有 RAM、存储和自动路径均有待评估。以下项目完成之前，仅做离线验证及真机只读核对。

| 未决问题 | 所需证据 | 通过条件 |
| --- | --- | --- |
| 实际 DTB | 当前产品名、固件版本、运行中 FDT 根节点 compatible 与 msm-id、soc_id、revision、可用的启动索引 | 四组身份只剩一个匹配，GPU 节点交叉核实，冲突时保留未知 |
| 物理内存 | 运行中 memory/reg、保留区、固件内存表、动态分配与虚拟化边界 | 覆盖完整 DRAM，所有候选缓冲区与保留区无冲突 |
| CPU 与计时 | 每核标识与亲和性、系统页大小、计时器资料 | 映射明确，计时频率一致 |
| 显示与输入 | 当前面板名称、扫描缓冲区格式和 stride、输入绑定、触控固件版本 | 区分正背屏，确认有效输出与输入路径 |
| 引导与恢复 | 对应版本原厂引导能力、完整依赖和自动执行路径、返回原系统依据 | 正常重启和下次启动有保障，禁止猜测性试启 |
| 存储与日志 | 逐项审阅 BootShim、UEFI、DXE、DarwinBoot、内核、根卷与异常处理 | 无物理存储写入、非易失变量、持久化日志、槽位切换或自动安装。完全隔离 persist |

2026-12-14 已完成[一次开机内的两次只读采集](runtime.md)。样机为 Art v2，已核对 Linux 内存段、initrd 和双屏合成缓冲。仍缺少具名动态区地址、固件可分配内存和物理扫描输出的交接证据。原始转储、序列号、网络地址、设备密钥与个人信息均不得提交。

## 上游显示驱动主机验证

板级 CI 根据 UniXNU main 的子模块提交选取 GopFramebuffer，记录框架及驱动的实际 SHA。首次核对使用 0c125dc 和 06b3fbf。使用官方 Test 目录下五个脚本，通过 Clang 的 ASan 与 UBSan 检查控制台移交、颜色转换、缩放、同步等待和多图层逻辑。

这些测试在 Linux 主机运行。没有启用 Madrid 的显示控制器或改动启动镜像。进入图形合成前仍需分别验证固件帧缓冲交接、IOKit 显示服务、用户态图形栈和实际帧更新。QEMU 的内核文本画面只能证明早期控制台工作。
