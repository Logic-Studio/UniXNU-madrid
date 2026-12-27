# Madrid 的两条 QEMU 启动路径

按 [UniXNU 分阶段验收](https://unixnu.com/porting/bring-up) 与 [上游 QEMU 说明](https://unixnu.com/reference/qemu) 分开记录虚拟固件和真实内核。所有模拟地址只属于 QEMU。真机条件见 [硬件交接要求](bring-up.md)。

| 项目 | Madrid Mu-Silicium | 上游 EDK II 与正式 ESP |
| --- | --- | --- |
| 固件 | [uefi-madrid 093bd1c](https://github.com/Logic-Studio/uefi-madrid/tree/093bd1cde46ffd280e6867afc0d21c8f824d6733)，2 MiB FD | QEMU 自带 edk2-aarch64-code.fd，临时变量盘 |
| 机器 | virt，8 个 Cortex-A710，GICv3，2 GiB，固件在启动核运行 | virt，TCG，8 个 Cortex-A710，GICv3，2 GiB，PSCI HVC |
| 图形 | 主屏 1208×2624、行宽 1216，背屏 596×976、行宽 640。测试图形绘制和隔离 | ramfb 800×600，32 bpp，行宽 3200 字节 |
| 入口 | 两种 RAM 卷交接，菜单交互与退出，DarwinBoot 进入 EL1 最小接收器 | 只读 FAT，UniXNU.efi 加载 DarwinBoot.efi，启动 XNU 12377.121.6 |
| 范围 | [固件工作流](https://github.com/Logic-Studio/uefi-madrid/actions/runs/51754089580)包含镜像检查、菜单帧、串口和正负例 | [构建记录](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51762265408)和[模拟结果](../evidence/stage5.json) |

两条路径分别冷启动。Mu 测试由 MadridDxe 从卷中加载菜单，未验证 UniXNUDxe 设置持久 BootOrder 或手机 Advanced Logger。没有把 XNU 在 EDK II 上的运行归给 Mu。没有调用 fastboot 或连接手机。SM8975 的 CPU 微架构、19.2 MHz 时钟、DRAM、动态保留区、物理面板、UFS、SMMU 和电源管理都不能由这些检查确认。

## 2026-12-27 在 QEMU virt 上选择 SGI

[UniXNU 988d8aff](https://github.com/UniXNU/UniXNU/tree/988d8affbe863b62a4101cef5164b8acfd1e555e) 使用 [ArmCpu 3c8744fc](https://github.com/UniXNU/ArmCpu/blob/3c8744fc103254033712706f8c45d31d4e386a72/ArmCpu.cpp#L683-L692)。该版本默认用 [1004 加逻辑核号](https://github.com/UniXNU/ArmCpu/blob/3c8744fc103254033712706f8c45d31d4e386a72/ArmCpu.cpp#L205-L210) 投递 IPI。当前八核虚拟机的 GICv3 只提供普通 INTID 0–287。用相同的 virt、GICv3、TCG 和 CPU 配置暂停一台无盘实例，QEMU 监视器的 `info qtree` 显示 `num-irq = 288`，`xp /1wx 0x08000004` 读到 GICD_TYPER 为 `0x037a0008`。这与 [QEMU virt 源码](https://github.com/qemu/qemu/blob/88504569ca0b866453260fbc01f7990bbbf40b47/hw/arm/virt.c#L1372-L1375) 一致。

[同一内核集合](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52022648810)在沿用旧参数时连续两次停在每核 IPI 验收。再复制第一份 ESP 做成对冷启动，保持 ADT 及随机种子完全相同，只在 QEMU 菜单追加 `armcpu-spi-ipi=0`。另行复跑配对实验，每组记录六个 ESP 文件的运行前后摘要、固件摘要、随机种子摘要和对应的停止点。除菜单外的五个文件逐项相同。第 9 次 `rtclock_intr` 的只读采样如下。

| 模式 | gSelfIpi | gSpiIpi | 每核接收数 |
| --- | --- | --- | --- |
| 驱动默认 | 1 | 1 | 0、0、0、0、0、0、0、0 |
| virt 显式选择 SGI | 1 | 0 | 10、1、9、2、1、1、1、1 |

[两个接收分支都累加同一计数器](https://github.com/UniXNU/ArmCpu/blob/3c8744fc103254033712706f8c45d31d4e386a72/ArmCpu.cpp#L1331-L1346)。新采样同时检查 ArmCpu 实际模式和每核投递。两次完整的 `--extended` 验证各含 5 次冷启动，八核上线、PPI 27、第 17 次时钟中断和不同线程间的上下文切换均通过。[运行记录](../evidence/qemu-ipi.json)区分固定 ADT 的成对采样和重新生成 ADT 的全流程运行。每核均收到 SGI，尚未跟踪单次跨核消息的源和目标。

此参数由 `tools/stage5.py` 生成，Stage 6 的虚拟机菜单继承该设置。手机板级启动参数和上游驱动保持原样。独立的 Stage 5 使用 QEMU 自带 EDK II，Mu 的存储测试另行记录。

### 并发负载下的早期采样

运行存储实验的同时，另一次冷启动在第 9 次全局时钟中断处只有 4 核在线，前四核都收到了 SGI，后四核的启动步骤仍为 1。该次结果是 `incomplete CPU online set`，未通过。按 [ArmCpu 处理副核队列的顺序](https://github.com/UniXNU/ArmCpu/blob/3c8744fc103254033712706f8c45d31d4e386a72/ArmCpu.cpp#L811-L843)，步骤 1 尚不足以证明已完成 CPU 注册。并发本身是否导致这次差异仍待确认。

在相同 ESP 上另做两次冷启动。用最终 KC 中 [startThread 最后一个辅助线程](https://github.com/UniXNU/ArmCpu/blob/3c8744fc103254033712706f8c45d31d4e386a72/ArmCpu.cpp#L943-L966)内直接调用 [spiSelectAffinity](https://github.com/UniXNU/ArmCpu/blob/3c8744fc103254033712706f8c45d31d4e386a72/ArmCpu.cpp#L878-L888) 的位置启动计数。此版本调用点在函数内偏移 256 字节，脚本按函数边界和 BL 目标重新定位。汇合后第 9 和 17 次命中时，全局时钟计数分别为 17 和 25，启动线程计数均为 7，预期与实际在线位图均为 `0xff`。两次均通过逐核、PSCI、自中断和调度时钟检查。不同冷启动的记录无法重建原失败样本此后的在线状态。

运行下方 Stage 5 命令时可加 `--observe-smp`。它通过[上游一次性起始断点](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/scripts/qemu-entry/gdb-stop.py#L571-L577)追加两次冷启动，在 `report.json` 的 `after_smp` 项保存结果。开机起第 9 次采样仍须独立通过，`--extended` 继续要求开机起第 17 次采样。再用这两个参数联合运行，7 次冷启动全部通过。两次汇合后采样时的全局计数分别为 18 和 24。

## 重新构建

[组件工作流](../.github/workflows/components.yml)记录编译器、工具安装和输出目录。在两个新的 UniXNU main 工作区中分别检出同一提交，设备仓库置于相邻的 madrid 目录。两端先运行以下命令。

```sh
./unixnu defconfig madrid_defconfig -D ../madrid
./unixnu fetch
./unixnu status --json
./unixnu tree
```

本次成功构建使用 macOS 26 Intel、Xcode 26.6（17F113）与 Apple Clang 21.0.0。Xcode 26.3 是候选环境，尚未完成编译验证。工作流在编译前探测驱动的警告选项，仅对不认识该选项的 Clang 移除这一项并重新探测，保留 -Werror。随后先用 `./unixnu build kernel --skip-prelink` 交付待组装的 16 KiB arm64e 原生内核，检查 chained fixups 可由 XnuPrelink 读取。用同一棵树和上游 `build-fileset-release-reference.py --lto` 生成含符号的 RELEASE 参考。Linux 用 `./unixnu build package` 与上游 `scripts/build-darwinboot.sh` 生成菜单和驱动。三份归档均记录设备和上游版本、三个 gitlink 及文件摘要。Intel 主机先实际编译 arm64e 对象，随后核实 XNU 的 CPU 子类型。

- 24A446 补丁序列依赖上游 PMGR 条件块，按顺序纳入该补丁，保持 PMGR 关闭。
- 静态链接时 [ArmCpu](https://github.com/UniXNU/ArmCpu/tree/13a27d44b1693cfe9073af6ab6264f8a307eccf7) 的七个可选导入缺少提供者。[设备补丁](../patches/xnu/virt-armcpu-optional.patch)提供六个弱变量与一个本地函数。弱函数在集合构建中留下一个不受支持的导入，因此 GPU 查询由当前虚拟板直接定义。三个函数指针为空，面板及休眠标志为零，GPU 活跃查询返回假。此补丁位于共享设备序列，三种配置都解析它。未接入相应硬件驱动。
- 在 [原生对照](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51754196960)中，`madrid_virt_defconfig` 使用上游 ld-classic 和 100 字节 `__thread_starts`。独立内核进入 arm_init，输出版本后在 kern_trustcache.c 报缺少 Image4 提供方。[失败记录](../evidence/native-control.json)保留本次原生内核的入口和 panic 证据。开发版[日志补丁](../patches/xnu/madrid-qemu-log.patch)只有在显式传入 `madrid-log-args=1` 时才打印 XNU 收到的参数。
- [参考顺序](roadmap.md)沿用 popsicle 的板型取证、双屏分开检查和 sheng 的 24A446 配置组织方式。没有复用它们的硬件地址、设备身份或启动加载器。

## 本地复验

从同一构建下载并解压 `madrid-kernel`、`madrid-package` 和 `madrid-reference`，先与 Actions 公布的归档摘要比对。准备 Python 3.12、Git、QEMU AArch64 和自带 EDK II 文件，确保 qemu-system-aarch64 在 PATH。上游工作区按构建提交检出并初始化 kits/XnuPrelink。给出从原厂 IPSW 解压的 D93AP 和 J820AP 24A446 kernelcache 文件，分别核对本板与上游平板 profile 的 SHA-256。后者只用于比对，执行的原厂组件全部来自手机集合。使用当前仓库目录和全新输出路径。

[本板输入](../tools/d93ap.py)沿用历史提交 c147e8f 中已复核的 D93AP 导入槽。比对同版 J820AP 的段长度、常量槽、上游已审查符号及指令特征，另对 20 个设备导入位置进行固定映射。仅在隔离副本的 fixtures 中写入本次生成的符号清单。通过两机型 AMFI 包装器、被调函数及 16 条本地调用边核实注册入口，再检查输出集合的注册元数据。

[布局](../tools/d93_layout.py)对 D93AP 16 KiB 的只读常量实施板级放置策略。原生 `__DATA_CONST` 与保留扩展重叠时，在同为只读的 `__PRELINK_TEXT` 中找空位，保留 `__LASTDATA_CONST` 的原区域和上游重叠检查。策略仅在本地组装进程中临时设置，退出即恢复，不改上游文件。

[组装器](../tools/collection.py)先按严格模式写出 strict.json。省略 `--report-unmapped` 时发现缺失即停止。QEMU 的诊断选项使用[上游 24A446 基线](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/scripts/policies/ipados-27.0.1-24A446/prelink-regression.json)与[不可返回的 panic 例程](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/patches/xnu-12377/fileset-unmapped-call.patch)。只允许表中有对应来源的项目，数量与原始缺口须逐项相符。没有给未实现的函数提供返回值，触达任一报告点都会中止验收。

```sh
python3 tools/test_stage5.py -v
python3 tools/collection.py --upstream ../UniXNU \
  --kernel ../madrid-kernel --package ../madrid-package \
  --phone ../D93AP/kernelcache.decompressed --tablet ../J820AP/kernelcache.decompressed \
  --reference ../madrid-reference/mach.release.bcm2837.unstripped.noctf \
  --report-unmapped --out ../collection
python3 tools/stage5.py --collection ../collection --upstream ../UniXNU \
  --kernel ../madrid-kernel --package ../madrid-package \
  --firmware ../qemu/share/qemu/edk2-aarch64-code.fd \
  --ipsw ../iPhone17,1_27.0.1_24A446_Restore.ipsw --out ../stage5-run
```

先核验本地原厂整包、四个成员和清单。只为本次 ESP 提取并合并两份信任缓存。调用上游 make-dt.py 构造 virt 树，核对八核、GICv3、HVC、时基、必要节点与 NVRAM 代理，再由 stage-esp.py 放入菜单、配置和四个载荷文件。重新读取六个文件并比对摘要。无物理磁盘、网络或外部系统卷。

虚拟树的唯一附加属性是 `/chosen/kernel-ctrr-to-be-enabled`。第一次集合启动识别了八个 CPU，随后在 `ml_unsafe_kernel_text` 断言。核对 [Apple XNU 的初始化条件](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/arm64/machine_routines.c#L3140-L3166) 后，仅给 QEMU virt 声明该机不具备 Apple CTRR。沿用上游序列化函数，写入前要求原树逐字节往返一致。

两套 Image4 注册槽应保留各自的原始指针。根据[上游 Darwin 26 KPI 适配](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/patches/xnu-12377/darwin26-kpi.patch#L387-L421)，AMFI v5 会复制到内核的 `amfi_darwin26`，须比对复制后的对象。三个注册调用均须早于 trust_cache_runtime_init。注册成功不能证明系统卷认证或用户态启动。

[启动检查](../tools/stage5.py)调用原版 gdb-stop.py。对同一 ESP 冷启动四次，分别捕获 arm_init、IOFindBSDRoot、第 9 次 rtclock_intr，以及首次时钟入口之后的首次 machine_switch_context。使用内核符号和寄存器校验启动参数、16 KiB 页、平台状态、计时器、每核 SGI 和线程指针。读取内核 msgbuf，拒绝单独的固件回显。保留每个目录下的串口和 GDB JSON，仅提交不含原始转储的精简证据。NVRAM 使用易失代理，不向手机或持久变量写入。

## 初次验证

[平台报告](../evidence/stage5.json)使用 3f070a9 构建的 arm64e 内核，进入 `arm_init` 时 PC 为 `0xfffffff00b430468`。页表为 16 KiB，计时器为 62.5 MHz。ArmDTPlatform 发布 8 个 CPU、1 条总线和 3 个设备，NVRAM 代理已配置。短时观测的在线位图为 0xff，时钟中断计数 9，SGI 总数 33。调度样本收到不同线程指针。延长运行未通过。

## 初次验收范围

- [Stage 5](https://unixnu.com/porting/bring-up#stage-5-kernel-entry)检查版本与启动参数、引导映射、平台专家、设备树节点和 NVRAM。到达 IOFindBSDRoot 证明已开始寻找根设备。未附加 iOS 系统卷。
- 项目额外验证 PPI 27、线程切换和副核。启用 `armcpu-self-ipi=1` 后每核应有 SGI 记录，不主张跨核发送或线程迁移。ArmCpu [启动辅助线程](https://github.com/UniXNU/ArmCpu/blob/13a27d44b1693cfe9073af6ab6264f8a307eccf7/ArmCpu.cpp#L942-L949)可能晚于[副核自身](https://github.com/UniXNU/ArmCpu/blob/13a27d44b1693cfe9073af6ab6264f8a307eccf7/ArmCpu.cpp#L978-L1005)写入步骤编号。以在线位图、Mach CPU 数、副核运行数、PSCI 返回码、MPIDR 和失败码联合判断。调度样本取自另一轮冷启动，可能早于副核全部上线。
- 追加 `--extended` 会在上述检查后保留原定的第 17 次时钟中断目标。它另启一轮并在早停时返回失败。未开启自发 SGI 的早期对照曾命中第 17 次，开启后连续三轮分别在第 15、12 和 15 次之后停在 [AMFI 缺少 PMGR](../evidence/pmgr-stop.json)。三轮 ESP 的 ADT 只有上游生成的 random-seed 不同，其他文件相同。没有证据证明 SGI 是原因。报告分别保留第 9 次的短时采样和第 17 次的延长结果，不将前者作为后者通过的依据。[上游组件检查](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/scripts/check-apfs-component-checkpoints.py#L55-L60)也记录过同一错误。此处没有伪造 PMGR 或修改认证策略。

## 进入存储阶段

QEMU 应按[上游说明](https://unixnu.com/reference/qemu)通过 `--qemu-vmm-present` 传递真实执行环境。脚本检查 `linux,dummy-virt` 和 `/defaults/vmm-present` 的小端 32 位值 1。Madrid 物理板、PMGR 驱动、AMFI 和启动参数均未改动。对照在 19fe642 的内核和菜单上进行，配套上游为 4a9aab7。核查到 ccd2dc1 只改动了 macOS 测试。

[同种子冷启动对照](../evidence/qemu-vmm.json)只改变上述属性。用上游 gdb-stop.py 在 panic 和未绑定调用入口设断点，限制 240 秒，从本次集合的 x0 指针读取原因。缺省组在 15 次时钟中断后报 `AMFI: No PMGR?`。声明虚拟机后出现 `Still waiting for root device`，29 次中断后报 `Failed to mount root device`。两组均未接入系统盘。这个结果只确认虚拟平台跨过 PMGR 等待。

在前述 stage5.py 命令增加 `--extended`，选新输出目录。旧实验的第 3 次调度曾出现 x0 为空，PMGR 对照当时改在第 8 次采样，仍要求两个不同的内核指针。另一次冷启动命中第 17 次时钟中断，8 核可用，调度 tick 为 44。脚本在延长检查后再次校验 ESP 并记录串口和调试报告摘要。这里的中断次数只描述采样点，不能推断长时间运行稳定。

## ARM64 线程切换

在 [D93AP 回归](../evidence/qemu-switch.json)中，首次时钟之后的第 8 次 `thread_dispatch` 也曾收到空的旧线程。Apple 的 [ARM64 首线程入口](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/arm64/cswitch.s#L303-L320)明确将首个参数清零。[调度器](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/kern/sched_prim.c#L3446-L3458)用它识别处理器首次启动。改变采样序号无法区分这种情况与常规切换。

上游 `--primary-start-address` 在首次 `rtclock_intr` 后启用 [machine_switch_context(old, continuation, new)](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/arm64/pcb.c#L457-L485) 停点。检查 x0 和 x2 的地址、对齐、互异和各 16 字节可读范围，允许 x1 为空。保留另一轮第 9 次时钟观测中的 `thread_dispatch` 记录。两个停点可以跨核，只能证明时钟入口之后发起了线程切换。

同一失败 ESP、上次 PMGR 对照 ESP 和全新 ESP 均通过首个切换检查，未跳过任何切换。全新一组完成五次独立冷启动，第 17 次时钟停点观察到 8 核在线和 66 个调度 tick。三组只保存摘要，不提交线程内存。

## D93AP 的 DriverKit 客户端

[本轮构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51931528649)使用 UniXNU `ccd2dc1`、XnuPrelink `0ac4483` 和设备代码 `1d3f3b1`，三份配置各解析 110 项补丁，其中三项在设备仓库。所有原厂输入只在本地参与组装。

1. 检查 [24A446 上游诊断清单](https://github.com/UniXNU/UniXNU/blob/ccd2dc1b4e25d518e007812f39ce375164c8cebe/scripts/policies/ipados-27.0.1-24A446/prelink-regression.json)。优先核对的 [popsicle](https://github.com/melvincarroz/ios-hyper/blob/30dead26c8b277d6cc65e01b749cef6d58bd6b08/ios-hyper-build.sh#L94-L96) 使用另一机型与构建号。[sheng](https://github.com/UniXNU/UniXNU-sheng/blob/v1.0.0/board.toml#L265-L268) 的机型也不同。进一步审查同机型 [shennong 的客户端](https://github.com/YX2748198202-lab/UniXNU-shennong/blob/4445f17c7d430432b89f8fd274a2037c80b9579b/profiles/os/ios-27.0.1-24A446-iphone16pro/patches/xnu/shennong-platform-rpc.patch)后，独立核对 D93AP、J820AP 原厂 `AppleARMPlatform` 中 `__DATA_CONST+0x18b18` 的目标。
2. 两个原厂目标的 480 字节函数去除重定位差异后相同。检查消息编号 `0xbf66f4287c60ef85`、3 个描述符以及 140 字节请求、152 字节接收空间。[设备补丁](../patches/xnu/d93-platform-rpc.patch)实现带字典参数的 IORPC 客户端，调用实际 dispatch 或 Invoke。保持 XNU 的 IOService 虚表和旧版小写接口不变。
3. 主机直接编译补丁内的代码，检查成功、错误、畸形答复和返回对象所有权。组装器要求最终 chained fixup 指向唯一的原生客户端，保留指针属性。该位置不再允许退回诊断报告点。[预链接与五次冷启动证据](../evidence/d93-platform-rpc.json)中严格报告仍缺 `com.apple.security.Image4` 的四处调用。登记两个 Image4 提供方的指针无法证明 TXM 服务可用，参见[上游 KPI 登记](https://github.com/UniXNU/UniXNU/blob/ccd2dc1b4e25d518e007812f39ce375164c8cebe/patches/xnu-12377/darwin26-kpi.patch#L438-L458)。

`python3 tools/test_platform_rpc.py` 需要 C++17 编译器。五次 QEMU 冷启动沿用上节的 `--extended`，四个报告点均未执行。没有在来宾中主动调用平台设备，未验证实际服务处理或真机供电。
