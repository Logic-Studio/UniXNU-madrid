# UniXNU-madrid

Xiaomi 18 Pro Max（`madrid`，SM8975）社区移植。目标为 **[iOS 26.5（23F77）与 XNU 12377](docs/ios26.md)**，手机身份为 iPhone17,1 / D93AP。[v0.5.4 恢复环境实验](docs/ios26.md)已在两种页大小的 QEMU 中挂载 23F77 恢复盘，进入 EL0 用户态。当前观测停在 Image4 等待，尚未确认 launchd 主入口或完整系统启动。此前的 iOS 27 预链接和模拟记录仅作历史对照。v0.4.1 已在 QEMU 验证 DarwinBoot 到合成 ARM64 入口的交接。CPU 默认使用 16 KiB 页，另有 4 KiB 对照配置。已验证 Format 2 配置、板级 DTB 与使用模拟内存的 ADT 序列化。已在 OS4.0.36.0 真机确认 Art v2、Android 内存布局、initrd 与双屏合成参数。动态区基址和固件扫描缓冲仍待核实。主机配置跟踪上游 main，使用 v4 内嵌分块载荷格式。没有可启动镜像。

对国行 OS4.0.31.0 和 OS4.0.36.0 的每版 11 个分区做了离线校验。每版各有一个 Madrid DTBO，可与四份 Art / ArtP 基础树合并。八份结果中的 41 个节点所选字段、六组面板时序和内存保留表一致。无法由 OTA 确定实际使用的基础树、可分配 RAM 或临时启动能力。

| 资料 | 内容 |
| --- | --- |
| [iOS 26.5 适配路线图](docs/roadmap.md) | v0.5.0 证据、上游迁移差异、下一阶段验收与真机限制 |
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

上游 [移植步骤](https://unixnu.com/porting/steps) 和 [设备仓库规范](https://unixnu.com/porting/device-repository) 对后续阶段有完整要求。v0.4.1 选用 ArmCpu 和 ArmDTPlatform 作为内核候选，DarwinBoot 用于模拟固件加载，尚未验证 iOS 26.5 驱动 ABI 或手机固件交接。禁止将这里的地址表用作固件加载配置。
