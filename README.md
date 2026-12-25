# UniXNU-madrid

Xiaomi 18 Pro Max（`madrid`，SM8975 Art v2）社区移植。目标为 [iOS 27.0.1（24A446）与 XNU 12377.121.6](docs/official-boot.md)，使用设备库维护的 iPhone17,1 / D93AP profile。CPU 默认使用 16 KiB 页，另有 4 KiB 对照配置。当前按[官方八步与七个启动检查点](docs/roadmap.md)推进。

- [v0.5.8 内核运行验证](docs/kernel-runtime.md)沿用 [v0.5.6 正式启动链](docs/official-boot.md)和 [v0.5.7 平台验证](docs/platform-init.md)。iPhone17,1 的 16 KiB 和 4 KiB 诊断集合均在 QEMU 打印完整内核参数，通过五处地址转换、第 17 次 PPI 27 返回和两段双核调度检查。两种页大小的独立存储实验均验证了只读首扇区和 GPT 分区发布。16 KiB 存储候选首次调度观测未通过，独立复测通过。后续追踪到根挂载失败的独立冷启动中，CPU 1 第二窗再次没有定时器中断。该窗 206 对相邻设定请求均在前次期限前采样。严格预链接仍缺四项 Image4 服务。
- [16 KiB 双卷 QEMU](docs/kernel-runtime.md#原厂-systemvolume-交接)已从正式 ESP 传递原厂 SystemVolume 并只读挂载 OS。24A446 恢复包的 OS 卷无快照，封印标志未置位。根认证仍返回 EAUTH 80，尚未进入 ignition_blob，SystemOS 仅确认设备接入。
- [通用 QEMU 环境](docs/qemu.md)使用独立 AArch64 UEFI、只读 ESP 和上游测试包。记录原版测试结果与兼容复核。
- [旧恢复盘实验](docs/ios26.md)直接装载内核，曾观察到 EL0 调用与服务等待。尚未通过官方链路启动 23F77 或确认 launchd、桌面。
- [真机证据](docs/runtime.md)限于原厂 Android。已核对内存段、initrd 与双屏合成参数。尚缺动态区基址、固件交接与扫描缓冲。没有可交付的真机启动镜像。

对国行 OS4.0.31.0 和 OS4.0.36.0 的每版 11 个分区做了离线校验。每版各有一个 Madrid DTBO，可与四份 Art / ArtP 基础树合并。八份结果中的 41 个节点所选字段、六组面板时序和内存保留表一致。无法由 OTA 确定实际使用的基础树、可分配 RAM 或临时启动能力。

| 资料 | 内容 |
| --- | --- |
| [iOS 27 适配路线图](docs/roadmap.md) | 移植顺序、启动检查点、历史证据与真机限制 |
| [真机运行时核对](docs/runtime.md) | 实测内存、动态保留区推算、双屏行距与适用边界 |
| [v0.5.0 内核构建](docs/kernel.md) | 24A446 源码基线、双页大小构建、交接结构与产物验证 |
| [v0.4.0 板级配置](docs/ios27.md) | 固定依赖、五组 DTB、iOS 27 目标及验证范围 |
| [硬件报告](docs/hardware.md) | 版本差异、CPU、内存、双屏、触控及其他外设 |
| [移植条件](docs/bring-up.md) | SM8850 差异、UEFI 可行性、尚缺的运行时证据 |
| [离线复现](docs/reproduce.md) | 两版输入、校验范围、工具用法及测试 |
| [参考版本](docs/sources.md) | 上游提交和资料来源 |
| [移植记录](porting.toml) | 13 个领域的依据、限制与验收条件 |

机器可读结果包括 [固件与 DT 哈希](evidence/firmware.json)、[硬件接线](evidence/hardware.json) 和 [保留内存](evidence/memory-map.json)。原厂文件、完整 DTS 和设备标识不入库。

## 快速验证

在仓库根目录使用 Python 3.12 即可运行第一组无固件回归测试。

```sh
python3 tools/test_hardware.py -v
python3 -B tools/runtime.py
# 下列检查另需 dtc 和文档列出的上游仓库与固定的 SoC 仓库
python3 tools/check_board.py --soc ../UniXNU-sm8975-common --upstream ../unixnu-upstream
```

上游 [移植步骤](https://unixnu.com/porting/steps) 和 [设备仓库规范](https://unixnu.com/porting/device-repository) 对后续阶段有完整要求。设备端候选为 ArmCpu、ArmDTPlatform 和 DarwinBoot，尚未验证 iOS 27 驱动 ABI 或手机固件交接。禁止将这里的地址表用作固件加载配置。
