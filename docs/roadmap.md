# Madrid 重建路线 · 2026-12-25

以 [UniXNU 移植步骤](https://unixnu.com/porting/steps) 和 [分阶段验收](https://unixnu.com/porting/bring-up) 为准。沿用已核实的 Madrid 资料，启动链从空输出目录开始。主机、QEMU、真机分别记录，不沿用旧版的通过状态。

## 参考顺序

1. **小米 17 Pro Max**。核对 [popsicle 的板级描述](https://github.com/melvincarroz/ios-hyper/blob/5de16900acfbc9d8f9741a11ef50bf2f901c6cf5/arch/arm64/boot/dts/popsicle/board.dts#L1-L12)、[原机 FDT 来源](https://github.com/melvincarroz/ios-hyper/blob/5de16900acfbc9d8f9741a11ef50bf2f901c6cf5/tools/ios-hyper/phone/arrange-phone-files.py#L187-L196)和[背屏记录](https://github.com/melvincarroz/ios-hyper/blob/5de16900acfbc9d8f9741a11ef50bf2f901c6cf5/drivers/board/rear.c#L1-L12)。先追溯原厂文件、板型和显示路由，再按功能逐项验证。该项目使用 SM8850 和独立加载器，[构建脚本](https://github.com/melvincarroz/ios-hyper/blob/5de16900acfbc9d8f9741a11ef50bf2f901c6cf5/ios-hyper-build.sh#L90-L97)锁定 iPhone12,1 的 24A437。Madrid 的内存、面板、触控、加载器及 IPSW 均独立选择。
2. **小米平板 6S Pro**。对照 [sheng 历史板级配置](https://github.com/UniXNU/UniXNU-sheng/blob/6dafef94283ea6e68ccaae981476c6684fc4079d/board.toml)、[启动修复记录](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/reports/ipados27-startup-repair-2026-11-02.md#L69)和[同期上游 profile](https://github.com/UniXNU/UniXNU/blob/474cfeeb4e35b3fc91ec98cd2bb54e1ab25389b8/profiles/os/ipados-27.0.1-24A446/profile.toml)。同为 24A446，板型、内核集合和系统卷不同。参考分阶段的验收方式，保留 iPhone17,1 身份。

## 旧路线停止记录

[草稿 #23](https://github.com/Logic-Studio/UniXNU-madrid/pull/23) 停在 `c147e8f`。两轮工作均使用 D93AP 24A446 和 XNU 12377.121.6。报告、串口、客体树与 Git 对象已在本地存档。

| 实验 | 观察 | 可得结论 |
| --- | --- | --- |
| 同期根集合的严格预链接 | 历史检查只比较独立文件集入口，漏计无代码的 IOHIDEventDriver。历史子集 38 项、34 处未绑定，核心组 24 项、4 处未绑定 | [按预链接元数据复核](restore-dependencies.md)，D93AP 24A446 的 31 个起点可展开为 39 个标识。历史结果仅适用于当时的子集 |
| 从原厂输入重新提取两个缓存，核实实际 ADT 中的 D93 和 board-id 12 | 合并缓存逐字节一致。默认组挂载 disk2s1 后根认证返回 80。双匹配组在选择 BSD 根前报 magazine 7 | 两组均未进入 ignition_blob，未观察到 launchd。现有证据不能将两个错误归为同一原因 |

## 新基线

重建初次实测 [UniXNU 4a9aab7](https://github.com/UniXNU/UniXNU/tree/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a)。三份配置各解析 109 项补丁，含上游 107 项和本设备两项。24A446 的 OS 兼容序列直接引用上游路径。板级仅提供 ArmCpu 可选符号及开发版可选参数输出。保留独立链接的诊断结果，使用正式内核集合进行平台测试。详见[构建与两条 QEMU 路径](stage5.md)。

[上游提取器](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/scripts/unixnu/ipsw.py)用成员文件名查表。旧配置把整包摘要写在该表的位置。重建后将整包值单列，并给内核、设备树、OS 与 SystemOS 两份信任缓存分别固定摘要。原厂整包和四份文件都通过本地检查。旧实验已单独提供两份缓存，不能据此把配置错误认定为根认证失败的原因。

## 后续验收

| 阶段 | 需保存的证据 | 重建状态 |
| --- | --- | --- |
| 准备 | 三种配置、五份 DTB、缺少 DRAM 的负例、模拟 ADT、四个原厂成员 | 主机通过 |
| 1 · UEFI | 新建 QEMU 工作目录，记录固件版本、内存图和 UEFI 串口。Madrid 固件另验 | Mu 虚拟 FD、正负例通过，手机待验 |
| 2 · UniXNU | 双屏菜单交互、配置计数和驱动状态 | QEMU 通过。手机空载与 Advanced Logger 待验 |
| 3 · 启动载荷 | 独立构建清单、严格链接报告、正式 ESP 上各文件的摘要 | 诊断集合和 ESP 已验证。[D93AP 绑定已从缺 5 处减至 4 处](../evidence/d93-platform-rpc.json)，严格检查仍未通过 |
| 4 · DarwinBoot | 记录内核、树、内存图、启动参数和真实入口 | QEMU 已过 EL1、16 KiB 页表与 arm_init |
| 5 · XNU | 内核控制台、持续中断、时基与调度 | [QEMU 通过](../evidence/stage5.json)，八核在线。[如实描述 QEMU 后通过第 17 次中断](../evidence/qemu-vmm.json)，真机待验 |
| 6 · 存储和根卷 | 核实双卷身份，记录原厂认证结果、ignition_blob 返回和 launchd 启动 | [Mu 四次冷启动均取得同一卷的只读 APFS 根目录](stage6.md)。VFS_ROOT 返回 0，原厂根认证仍为 EAUTH 80。AppleARMPlatform 已绑定，Image4 的 4 处调用仍缺提供方，ignition_blob 和 launchd 未到达 |
| 7 · 用户态 | launchd 持续运行、Data 挂载、控制台或显示服务输出，另验桌面与双屏输入 | [原厂启动文件、库和导入名称已离线复核](userland.md)。目前只观察到 PID 0，用户态运行待验 |

### 当前优先项

[跨版本主机预检](restore-variants.md)覆盖两版 D93AP 与 J820AP。[依赖复核](restore-dependencies.md)另含 V57AP 的 24A446 原厂扩展。当前 D93AP 24A446 完整 31 起点在原版布局上遇到常量段重叠，沿用板级 16 KiB 布局后仍有 51 处未解析引用。没有从该结果生成启动镜像。

先沿用正式 ESP 和原厂双卷，按顺序区分 BSD 进程创建、init 候选文件、exec 调用与返回、dyld 栈和 launchd 首条用户指令。保留原厂根认证和各阶段独立的验收条件。Image4 四项接口的完整实现后置。launchd 和 xpcproxy 的必需库与导入名称均可定位，运行时绑定与服务启动仍需在原厂根认证通过后实测。

目前没有可交付的真机启动包。后续真机工作仍须满足 [Madrid 硬件边界](bring-up.md)。
