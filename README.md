# Madrid · UniXNU 设备仓库

目标为 Xiaomi 18 Pro Max（madrid，SM8975）与 iOS 27.0.1（24A446）。**QEMU 已通过 Stage 5，Stage 6 停在原厂根认证。** [新内核的五次标准 ESP 冷启动](docs/stage5.md)覆盖八核、时钟与线程切换。[Mu 双盘实测](docs/stage6.md)在同一次开机中经过双屏菜单、DarwinBoot、XNU 与只读存储，挂载 D93OS 后返回 EAUTH 80。未进入 ignition_blob 或 launchd。

[PMGR 停机已解决](docs/stage5.md#进入存储阶段)，[AppleARMPlatform 的 IORPC 已绑定](docs/stage5.md#d93ap-的-driverkit-客户端)。严格预链接仍缺四处 Image4 接口。诊断集合遇到任一未绑定调用会停机。没有真机启动结论或可刷写镜像。

[QEMU 用户态核验](docs/userland.md)目前优先跟踪 PID 1 和原始 `/sbin/launchd`。静态检查已定位 launchd 与 xpcproxy 的全部导入名称。正式启动链仍只见 PID 0，未发生 init 路径尝试。[独立 EL0 测试](docs/el0.md)仅验证处理器异常交接。

## 从这里开始

- [硬件调查](docs/hardware.md) 与 [Android 只读采集](docs/runtime.md) 记录原机数据。[引导条件](docs/bring-up.md) 列出缺失的固件和内存交接证据。
- [重建路线与两轮实验记录](docs/roadmap.md) 说明小米 17 Pro Max 和 sheng 的参考范围。[移植记录](porting.toml) 分项跟踪状态。
- [板级配置](board.toml) 使用 [SM8975 公共树](https://github.com/Logic-Studio/UniXNU-sm8975-common/tree/36007f910e32fad4331ccf1e4f435aaaa4af3a2c) 和 [D93AP 配置](os-profiles/ios-27.0.1-24A446/profile.toml)。[原厂输入清单](proprietary-files.txt) 仅存文件名、来源和摘要。[硬件复核步骤](docs/reproduce.md) 包括两版 OTA 的历史采集方法。

## 主机复核

使用 Python 3.12、Git 和 dtc。在本仓库根目录执行。相邻目录放置可信的 UniXNU main 和 feeds.toml 指定版本的 SM8975 公共仓库。移植记录的基准为本次变更前的远端主分支。

```sh
python3 tools/test_hardware.py -v
python3 tools/test_stage5.py -v
python3 tools/test_stage6.py -v
python3 tools/test_userland.py -v
python3 tools/test_platform_rpc.py
python3 tools/check_board.py --upstream ../UniXNU --soc ../UniXNU-sm8975-common
python3 ../UniXNU/scripts/porting-record.py check --device . --base origin/main
```

板级检查直接调用上游 defconfig、status 和 make-adt。默认 `madrid_defconfig` 使用 16 KiB 页，`madrid_4k_defconfig` 用作对照，`madrid_virt_defconfig` 用于独立内核诊断。未确认 DRAM 时必须拒绝生成真实 ADT。测试另用隔离的合成内存检查序列化，不能把地址带入固件。

## 原厂 IPSW 核对

在本地提供完整的、未修改的归档。CI 不下载固件。

```sh
python3 tools/check_inputs.py --upstream ../UniXNU --ipsw ../iPhone17,1_27.0.1_24A446_Restore.ipsw
```

工具先核对整包 SHA-256，再调用上游 Ipsw 读取清单并选取 D93AP 的 Customer Erase Install 身份。它只读取文件，不执行恢复或擦除。检查 OS 与 SystemOS 对应的缓存名称，在空临时目录提取四个成员，逐项核对 SHA-256 和清单 SHA-384。脚本不解包、挂载或认证系统卷。

请勿提交 IPSW、原始转储、设备标识、密钥、厂商固件或构建产物。真机要求见 [AGENTS.md](AGENTS.md)。
