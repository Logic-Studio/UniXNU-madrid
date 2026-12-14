# UniXNU-madrid

Xiaomi 18 Pro Max（`madrid`，SM8975）社区移植的 **v0.0.1 硬件调查**。本仓库只提供主机离线分析，尚无可构建的 UEFI、XNU 或启动镜像。设备配置保留 `example = true`，iPadOS 17.7.11 是拟议目标。

对国行 OS4.0.31.0 和 OS4.0.36.0 的每版 11 个分区做了离线校验。每版各有一个 Madrid DTBO，可与四份 Art / ArtP 基础树合并。八份结果中的 41 个节点所选字段、六组面板时序和内存保留表一致。无法由 OTA 确定实际使用的基础树、可分配 RAM 或临时启动能力。

| 资料 | 内容 |
| --- | --- |
| [硬件报告](docs/hardware.md) | 版本差异、CPU、内存、双屏、触控及其他外设 |
| [移植条件](docs/bring-up.md) | SM8850 差异、UEFI 可行性、尚缺的运行时证据 |
| [离线复现](docs/reproduce.md) | 两版输入、校验范围、工具用法及测试 |
| [参考版本](docs/sources.md) | 上游提交和资料来源 |
| [移植记录](porting.toml) | 13 个领域的依据、限制与验收条件 |

机器可读结果包括 [固件与 DT 哈希](evidence/firmware.json)、[硬件接线](evidence/hardware.json) 和 [保留内存](evidence/memory-map.json)。原厂文件、完整 DTS 和设备标识不入库。

## 快速验证

在仓库根目录使用 Python 3.12 即可运行无固件回归测试。

```sh
python3 tools/test_hardware.py -v
```

上游 [移植步骤](https://unixnu.com/porting/steps) 和 [设备仓库规范](https://unixnu.com/porting/device-repository) 对后续阶段有完整要求。当前仅完成硬件调查，无已选驱动、已验证 SoC 源、镜像打包流程或官方收录声明。禁止将这里的地址表用作固件加载配置。
