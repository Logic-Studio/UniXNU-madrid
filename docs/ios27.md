# v0.4.0 · Madrid 板级配置

> 此页记录 iOS 27 历史实验。当前构建见 [iOS 26.5](ios26.md)。

本阶段的验收对象是主机配置、设备树和 ADT 转换。没有真机启动验证，也没有下载、解包或分发 Apple 系统镜像。

## 目标与依赖

| 输入 | 版本或用途 |
| --- | --- |
| [UniXNU](https://github.com/UniXNU/UniXNU/tree/185d7baba4d5402c680982607f5dc7d68f119336) | `185d7baba4d5402c680982607f5dc7d68f119336` |
| [SM8975 公共仓库](https://github.com/Logic-Studio/UniXNU-sm8975-common/tree/5176230be635d8ea5c54af475d7ab642c3f2717e) | `5176230be635d8ea5c54af475d7ab642c3f2717e`，由 feeds.toml 固定 |
| [手机配置](../profiles/os/ios-27.0.1-24A446/profile.toml) | iOS 27.0.1，24A446，arm64e，iPhone17,1，D93AP |
| [板级树](../dts/madrid.dts) | 单核配置、双屏、Goodix、供电、音频、无线与外设禁用策略 |
| [内存保留描述](../dts/madrid-reserved.dtsi) | 64 个定址区域和 12 个动态区域，均从 v0.0.1 记录生成 |

[上游系统要求](https://unixnu.com/guide/requirements)列出 iPhone 16 Pro。该版上游只随附 iPadOS 27 的移动系统配置，直接指定 `--os 27` 会选到 iPadOS。这里随设备仓库提供独立的 `ios-27.0.1-24A446` 目录。手机身份和固件摘要来自 [设备元数据](https://api.ipsw.me/v4/device/iPhone17,1?type=ipsw) 与 [版本元数据](https://api.ipsw.me/v4/ipsw/iPhone17,1/24A446)。摘要为来源记录，未对完整 IPSW 实测。Apple 的 chip ID 0x8140 与 board ID 12 仅用于目标身份，不描述高通芯片。

内核源码与 Darwin 26 补丁清单参考上游同构建号的 [arm64e 研发基线](https://github.com/UniXNU/UniXNU/tree/185d7baba4d5402c680982607f5dc7d68f119336/profiles/os/ipados-27.0.1-24A446)。未复用 iPad 的机型、内核缓存摘要或预链接参数。上游组件列出的 iPadOS ABI 不等于 iPhone 实机验证。手机内核缓存、预链接、驱动 ABI、PAC 与板级 CPU 支持均待评估。原生构建不含 Apple 系统。

## 复现方式

使用 Git、Python 3.12 和 PATH 中的 dtc。从 Madrid 仓库根目录运行。若两个依赖已签出并位于指定提交，跳过克隆步骤。公共仓库分支尚在审查时请确保本地有指定提交。

```sh
git clone https://github.com/UniXNU/UniXNU.git ../unixnu-upstream
git -C ../unixnu-upstream switch --detach 185d7baba4d5402c680982607f5dc7d68f119336
git clone https://github.com/Logic-Studio/UniXNU-sm8975-common.git ../UniXNU-sm8975-common
git -C ../UniXNU-sm8975-common switch --detach 5176230be635d8ea5c54af475d7ab642c3f2717e
python3 ../UniXNU-sm8975-common/tools/check.py
python3 tools/test_hardware.py -v
python3 tools/check_board.py --upstream ../unixnu-upstream --soc ../UniXNU-sm8975-common
python3 ../unixnu-upstream/scripts/porting-record.py check --device . --base origin/main
```

CI 使用 UniXNU main，上述提交用于复现基线。验证脚本记录上游提交，检查 SoC 版本、公共仓库工作区和 feed，在临时目录从上游提交提取主机工具、配置和补丁，再把手机配置放入上游解析器所需的 profiles/os 路径。它显式使用固定的本地 SoC 副本，不写入上游工作区，也不要求拉取内核或驱动。使用原版上游直接运行 defconfig 会缺少该手机配置。后续完整构建仍需正式集成 profile、锁定其他依赖并验证适配。

## 验收记录

1. 上游 defconfig 与 status 解析到 madrid_ios27_defconfig、SM8975、arm64e 和 iPhone17,1。同时验证 madrid_ios27_4k_defconfig，核对 99 个补丁的顺序和 SHA-256。实际应用另见[内核构建](kernel.md)。
2. 通用树与 Art、Art v2、ArtP、ArtP v2 各自叠加到 Madrid，五份 DTB 均无警告编译。检查 CPU 掩码、GIC、定时器、控制器 reg、IOMMU、GPU、触控、面板候选时序、保留区和禁用策略。显示尺寸与刷新率属性仅作离线摘要，不能替代面板初始化。
3. 默认不选择修订。CPU0 作为离线首核，其他核心与外设保持禁用。没有物理 RAM 声明。上游 make-adt.py 必须因缺失 DRAM 拒绝转换原树。fastrpc_far_region 没有物理 reg 或 size，留在调查记录中，未构造地址。
4. 独立临时测试加入人工内存和虚拟种子。主机生成 ADT 后独立解析其小端属性，确认 iPhone17,1、D93AP、芯片与板号、唯一首核、GIC 窗口和 timer。模拟值仅存在于测试，退出后不保留测试产物。上游转换器不将本仓库的 reserved-memory 自动转换为可用 RAM 边界。

[后续真机采集](runtime.md)已核对 Art v2、运行树和 Linux 内存边界。动态分配、固件内存图、PSCI 和临时启动条件仍待确认。维持 [启动限制](bring-up.md)。移除示例标记只开放主机构建，bootimg.image 描述 v4 封装格式。禁止将模拟数据用于真机。
