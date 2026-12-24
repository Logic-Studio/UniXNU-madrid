# v0.5.7 · XNU Platform Initialization

**QEMU 的启动 CPU 已通过平台初始化、内核消息输出、时钟和中断返回验证。** 两组使用 iPhone17,1 / D93AP 的 iOS 27.0.1（24A446）输入与 XNU 12377.121.6。结果仅适用于虚拟机。按[官方启动检查点](https://unixnu.com/porting/bring-up)区分内核入口、平台匹配和根卷，按[平台指南](https://unixnu.com/porting/platform)记录 CPU、GIC 和时间基准。

## 首次异常与修复

v0.5.6 的原生对照曾停在无效栈异常处理函数，FAR 为 `0x150`。新实验在 `el1_sp0_synchronous_vector_long` 捕获第一次同步异常。更早的原生样本还有一个未完成绑定的 GPU 查询导入。这里选用本地保留的两份无外部导入的 24A446 DEVELOPMENT 构建，对同一份输入分别测试裸装与预链接。原生摘要、RELEASE 参考摘要及对应集合见[实测记录](../evidence/platform-init.json)。

| 裸原生对照 | 16 KiB | 4 KiB |
| --- | --- | --- |
| ELR，均为 `_static_if_init+0x40` | `0xfffffff0073726f4` | `0xfffffff00736c7b4` |
| ESR | `0x96000004` | `0x96000004` |
| FAR | `0x2000000019d230` | `0x2000000019a230` |

调用顺序为 `_arm_init → _static_if_init → EL1 同步异常`。原生镜像的链式指针仍含链接编码。屏蔽链接字的低两位标志后与 X10 相同，出错的加载指令从 X10 + 8 读内存，恰好等于 FAR。按[上游 arm64e 路线](https://unixnu.com/porting/arm64e)让 XnuPrelink 将原生链式指针转换成集合格式，交由内核在早期启动中处理。保留上游正式入口及其指针认证流程。裸 `MH_EXECUTE` 只供入口对照。

1. [预链接工具](../tools/kernel_platform.py)校验手机和同版本 iPad 参考缓存，沿用 Madrid 的导入审阅与布局逻辑，在单独的工具副本生成 D93AP 映射。使用上游指定的 AMFI 注册包装函数，通过两份镜像的函数边界、8 条包装指令、16 条本地调用边和被调函数形状核对。将注册信息写入集合元数据，保留 Image4、AMFI 及静态信任缓存检查。
2. 4 KiB 内核在保护切换时先后触发连续页提示不一致及拆分活动 L2 块的断言。沿用 4 KiB 实验参数 `use_contiguous_hint=0`，把只读常量段放入预链接只读区域末尾未满的 2 MiB 块，拒绝与保留段重叠的布局。16 KiB 不使用该参数。
3. [启动工具](../tools/platform_init.py)共用 [v0.5.6 ESP](official-boot.md) 的组装和验证函数。使用上游 QEMU ADT 选项提供虚拟化标志、临时 NVRAM、SHA-384 方法和仅平台代码策略。QEMU Cortex-A710 没有 Apple CTRR，模拟树按实际情况补充 `/chosen/kernel-ctrr-to-be-enabled = 0`。未设置时 DEVELOPMENT 内核会在 DTrace 初始化断言。TCG 下曾测得 2.619 ms 超过 1.920 ms 的抢占超时。仅在模拟启动参数中使用 XNU 的 `ml-timeout-global-scale=100`，保留超时检查。

## 五次独立启动

每种页大小各执行五次。QEMU 11.2.0 使用 virt、Cortex-A710 × 2、GICv3、1 GiB RAM 和 512 MiB 内核窗口。前四次共享只读 ESP，第五次使用带 `armcpu-self-ipi=1` 的独立 ESP。每次核对菜单、DarwinBoot 交接、散列、页表、非超时断点，监控 `_panic` 与 `_unixnu_fileset_unmapped`。

| 观测 | 16 KiB | 4 KiB |
| --- | --- | --- |
| 1. 两次 `_PE_init_platform` 的返回地址 | `0xfffffff00b4306e4`、`0xfffffff00b430ba4` | `0xfffffff00b44a47c`、`0xfffffff00b44a940` |
| 2. 首次 `_rtclock_intr` | `0xfffffff00ad7dc9c`，PPI 27 | `0xfffffff00ad8f114`，PPI 27 |
| 3. ArmCpu 回到 IOCPUInterruptController | `0xfffffff00b3021f0` | `0xfffffff00b31aa28` |
| 4. 第三次 `_rtclock_intr` 回到 ArmCpu | `0xfffffff00b3e422c` | `0xfffffff00b3fcee0` |
| 5. SGI 自测时两个逻辑槽位的累计值 | 1、4 | 2、4 |

第二次平台调用的参数为 1，返回时栈匹配。首个中断前观察到真实控制台写入、Image4、AMFI、信任缓存、机器锁定、ArmDTPlatform 和 ArmCpu。两个配置都读到平台配置完成、两个 CPU 节点、一条总线、defaults 与 NVRAM 代理。通用 ArmVirtPlatform 不是这两份手机内核的内建驱动。日志中的早期控制器探测和 ArmVirtPlatform 分配失败后，由 ArmDTPlatform 匹配设备树，再由 ArmCpu 映射并启用 GICv3。

- **控制台**　从 XNU 的 `_msgbuf` 读取版本 `Darwin Kernel Version 25.5.0` 和串口模式 3，命中 `_console_write`。启动参数从 XNU 的 `_BootArgs` 副本读取并与 ESP 和 DarwinBoot 逐字核对。尚未看到版本和完整参数直接从模拟 PL011 打印。宿主机 `console.log` 来自内核消息缓冲区，`gdb-uart.log` 记录固件交接。
- **时钟**　CNTFRQ_EL0 为 62.5 MHz。在同一运行中分别从 `_rtclock_init`、`_rtclock_intr` 和 `_timer_intr` 调用 `_mach_absolute_time` 的返回地址读取 X0。16 KiB 的三次读数为 526563356、573488506、573505437，4 KiB 为 535071712、581232443、581241662。只验证递增，未校准墙钟时间。
- **中断**　PPI 27 进入计时器处理阶段 2，读取到第三次中断计数。另起一次观测 ArmCpu 返回，阶段回到 0，最后读到 1023，表示没有待处理中断。SGI 自测的两个槽位均有计数。自测采样时 `_gCPUsRunning=1`，不能据此认定辅核持续调度。另一次等待第 17 次中断的有界观察超时，长时间运行仍需检查。
- **限制**　两组各 14 项，保留[上游 24A446 回归清单](https://github.com/UniXNU/UniXNU/blob/deffe51c6859491d8cc51e464691863a6ff01153/scripts/policies/ipados-27.0.1-24A446/prelink-regression.json)中同源的五处报告入口，AppleARMPlatform 一处、Image4 四处。它们被调用时会报告错误，本次未命中。报告的 `loadable` 和 `runtime_qualified` 保持 false。日志中还有虚拟机缺少 nonce 槽和根卷等信息。没有验证 Madrid 真机、系统卷或用户态。

## 复现

从设备库根目录执行。使用 [UniXNU deffe51](https://github.com/UniXNU/UniXNU/tree/deffe51c6859491d8cc51e464691863a6ff01153) 和 XnuPrelink `0ac4483f`。EFI 复用[已核验的构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51605724804)，由 UniXNU `0c125dc` 和 DarwinBoot `28bf7ae` 构建，两个主框架提交之间仅 macOS 工作流有变化。按[官方 QEMU 要求](https://unixnu.com/reference/qemu)和[上阶段说明](official-boot.md)准备环境。示例假定已在本地提供下列输入。

- `../inputs/D93AP.macho` 与 `../inputs/J820AP.macho` 为对应 24A446 的解压内核缓存，另需手机的 StaticTrustCache。
- 各页目录包含同一配置的 `kernel.macho`、`kernel.json` 和由上游 `scripts/build-fileset-release-reference.py --lto` 构建的 RELEASE 参考，示例命名为 `release.macho`。本次使用留存的 24A446 原生构建与配套参考。更换编译输入后需重新核对调试符号、配对结果与诊断入口。
- 使用新的输出目录。输入、映射、生成的内核与 ESP 仅留本地。

```sh
set -e
for k in 16 4; do
  page=$((k * 1024))
  src="../inputs/${k}k"
  python3 tools/kernel_platform.py --upstream ../UniXNU --page "$page" \
    --phone ../inputs/D93AP.macho --tablet ../inputs/J820AP.macho \
    --native "$src/kernel.macho" --reference "$src/release.macho" --out "../kc-$k"
  python3 tools/platform_init.py --upstream ../UniXNU --page "$page" \
    --kernel "../kc-$k/kernel.macho" --trust ../inputs/StaticTrustCache \
    --unixnu-efi ../efi/UniXNU.efi --darwinboot ../efi/DarwinBoot.efi --out "../verify-$k"
done
```

查看 `platform.json`、`console.log` 和各运行目录的 `gdb-stop.json`。复核原生异常时仅在临时 ESP 副本替换同一输入的裸内核，按上游 `gdb-stop.py --esp` 在其 `el1_sp0_synchronous_vector_long` 停止，比较 ELR、X10、FAR 与对应链接字。禁止将实验 ESP、地址和虚拟机参数用于手机。
