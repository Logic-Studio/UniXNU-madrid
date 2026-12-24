# Madrid · iOS 26.5 与 XNU 12377

设备为 Xiaomi 18 Pro Max（SM8975 / madrid）。[手机 profile](../profiles/os/ios-26.5-23F77/profile.toml) 使用 iPhone17,1 / D93AP 的 [iOS 26.5 正式版](https://updates.cdn-apple.com/2026SpringFCS/fullrestores/122-75601/BB8D0F8A-1430-4123-8782-563C2005AF64/iPhone17,1_26.5_23F77_Restore.ipsw)。不需要手机降级或写入任何分区。

| 用途 | 系统或来源 | XNU |
| --- | --- | --- |
| 手机内核扩展和信任缓存 | iOS 26.5 / 23F77 | 12377.122.4~1 / RELEASE_ARM64_T8140 |
| Madrid 编译源码 | [Apple 公开源码](https://github.com/apple-oss-distributions/xnu/tree/ac9718fb1af618d5ce8678d0dc6e8a58f252216f) | 12377.121.6 |
| 仅对照导入与注册入口 | 上游 iPadOS 26.5.2 / 23F84 | 12377.122.8~1 / RELEASE_ARM64_T8142 |

三者都属于 Darwin 25.5.0，补丁级别不同。编译参数沿用上游 arm64e 的 iOS 26.0 最低部署目标。手机输入固定为 23F77。按需读取 KernelCache 并核对 BuildManifest SHA-384，解压后 72,531,968 字节，302 个 fileset 条目，SHA-256 由 profile 固定。未下载或验证整个 IPSW。

## 构建与验收

从三个仓库的父目录执行。macOS 工具链见 [工作流](../.github/workflows/kernel.yml)。两个配置分别使用干净的上游副本。4 KiB 对照改用 madrid_ios26_4k_defconfig。

```bash
python3 UniXNU-madrid/tools/test_hardware.py
python3 UniXNU-madrid/tools/check_board.py --upstream unixnu-upstream --soc UniXNU-sm8975-common
config=madrid_ios26_defconfig
bash UniXNU-madrid/tools/kernel.sh unixnu-upstream UniXNU-sm8975-common "$config"
bash UniXNU-madrid/tools/kernel_collection.sh unixnu-upstream UniXNU-sm8975-common "$config"
work="unixnu-upstream/out/madrid/ios-26.5-23F77/${config%_defconfig}"
python3 UniXNU-madrid/tools/qemu_entry.py --work "$work" --upstream unixnu-upstream --soc UniXNU-sm8975-common
```

基线 UniXNU `c452a4faa60d76de661c27c9a6567e189f3bb767`。移除旧目标的 7 个补丁，保留 boot-progress 所需的条件编译上下文。两种页大小均核对 92 个补丁的顺序和摘要。

[首轮构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50580271815) 两组主集合各缺 123 处引用。根据同一导入槽的函数长度和指令检查 kprintf，核对元类指针的间接目标，并用相邻六个虚方法和七个槽描述核对 IOSubMemoryDescriptor::redirect。主集合严格要求零缺失、零桩。AppleImage4 依赖 IOCryptoAcceleratorFamily，23F77 不包含独立的 Image4 v2 扩展。

扩展诊断使用 `python3 UniXNU-madrid/tools/qemu_dependencies.py --work "$work"`。其统计与 24A446 不可直接通用。23F77 首轮 16 KiB 和 4 KiB 分别缺 561 / 584 处，v0.5.3 将未解析引用上限收紧至 68 / 78 处，并要求 AMFI 依赖零缺失。诊断命令存在任何未解析引用均返回失败。

CI 的 `--check-coretrust` 只检查 CoreTrust 执行顺序，已知 Image4 或 AMFI 初始化中止会报警。默认 QEMU 命令遇到 panic 会失败。模拟环境不验证真实固件交接、SM8975 物理内存或手机启动。

## 23F77 双配置结果

[远端构建 50595921580](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50595921580) 使用 Madrid `90372655bea0cab00673a9a28fb34633a50bc208`、UniXNU `f6d2ecbb5efb16acddbdfba6dba3b93abda0a144`、XnuPrelink `1e1e0f006da7a807e96e91f5919cff16255aa514` 和 DarwinBoot `28bf7aead2e1aa5db8433c58db5d3c9bad8bc71d`。

| CPU 页 | 主集合缺失 / 桩 | 扩展集合缺失 | 主集合 SHA-256 |
| --- | --- | ---: | --- |
| 16 KiB | 0 / 0 | 135 | `903bc76cecd69754738e28806859b8a972f25365f0e2f0f0b17c6cc8f48e4f25` |
| 4 KiB | 0 / 0 | 158 | `912f45ca8104e4cf09e63f672a9c2dfe642e16ead7336f226ef974f7b83a9f01` |

两组均通过 71 项 XnuPrelink 测试、DarwinBoot 解析、EL1 参数和 TTBR0/TTBR1 检查。主集合包含内核、Libm、corecrypto、IOStorageFamily、CoreTrust、IOCryptoAcceleratorFamily、AppleImage4。扩展集合共 20 项，AMFI 注册元数据重定位通过，尚未加入可执行主集合。

QEMU 依次观察到 CoreTrust、Image4 注册入口和信任缓存初始化，随后两组都因 `amfi interface not available` 中止。此结果保留为 7 项对照组。两组 runtime_qualified 均为 false。

## v0.5.3 · AMFI、时钟和根设备查询

[双配置构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50603055995)通过。保留主集合，另以 AMFI 为根增加依赖。13 个 fileset 条目属于 19 个依赖节点，两个页大小均无缺失和桩。组合镜像、映射与原厂数据只保留在构建环境中。

在上面的构建目录下分别运行以下两项。第一项省略 RAMDisk，第二项仅提供空白内存盘。

```sh
python3 UniXNU-madrid/tools/qemu_entry.py --amfi --seconds 12 --work "$work" --upstream unixnu-upstream --soc UniXNU-sm8975-common
python3 UniXNU-madrid/tools/qemu_entry.py --amfi --probe-md0 --seconds 12 --work "$work" --upstream unixnu-upstream --soc UniXNU-sm8975-common
```

- 两组均按顺序执行 CoreTrust、Image4、AMFI 包装函数及接口注册、核心权限注册、信任缓存初始化和静态加载，随后到达 `machine_lockdown` 和 `PE_lockdown_iokit`。注册导入槽需与原生符号对应。
- 模拟环境使用 QEMU virt 的 GICv3、19.2 MHz 计数器及虚拟机标记，声明虚拟机没有 Apple CTRR。4 KiB 实验使用 XNU 的 `use_contiguous_hint=0`，并在预链接区首个空隙放置常量段，避免收紧权限时拆分活动块。保留 XNU 断言。虚拟地址和中断资源仅用于 QEMU。
- 观察到 ArmCpu 中断、`rtclock_intr`、`bsd_init`、`IOKitBSDInit` 和 `IOFindBSDRoot`。不传盘时省略描述符，避免物理地址零被当作有效盘。
- [内存盘验证](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51287455684)使用 4 MiB 空白盘，检查 `mdevadd` 收到的地址、长度和标志，两组都按 4 KiB 单位传参。跟踪 `mdevlookup(0)`、`vfs_mountroot` 和 `mdevopen` 入口。没有文件系统，未验证挂载成功、用户空间或真机。
- 扩展集合 20 项，在 16 KiB / 4 KiB 下分别缺 68 / 78 处引用。其中 APFS 依赖分别缺 42 / 45 处，涉及 5 / 6 个不同目标，含 AppleARMWatchdogTimer 一处。仅输出汇总。

## v0.5.4 · APFS 与恢复环境用户态

[PR #13](https://github.com/Logic-Studio/UniXNU-madrid/pull/13) 在 13 项 AMFI 集合之外生成独立的 `apfs.macho`。它含 17 个条目、23 个依赖节点，包括 APFS 及 AppleFSCompression。两组均零缺失、零桩。另行统计的 20 项扩展诊断仍缺 26 / 33 处，两个集合的组件选择不同。

本地实验复用 [23F77 原生内核](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50595921580) 与[源码 RELEASE 参考](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50599786685)，采用 UniXNU `6a8a3639b16b2bae452034e3701b03d8d9a4b111` 的模拟脚本与 XnuPrelink `0ac4483f0ae82dda136c6fb831e43ddeb7924c30`。该上游新增 native-rodata-segment 补丁，板级检查各解析 93 项。[全量重建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51294129611)单独验收，不假定与复用内核的结果相同。

| 本地 QEMU virt 输入 | 16 KiB | 4 KiB |
| --- | --- | --- |
| 4 MiB 空白盘 | VFS 返回 19 | VFS 返回 19 |
| 原厂 Cryptex1,AppOS | 缺少根快照，panic | 缺少根快照，panic |
| 原厂 RestoreRamDisk | VFS 返回 0，48 次 EL0 SVC | VFS 返回 0，48 次 EL0 SVC |

在完成本页内核和集合构建后，按两种 defconfig 分别运行。恢复盘测试从同一 IPSW 按需读取，先校验 BuildManifest 和固定 SHA-384，再检查容器几何。也可使用 `--disk-component` 指向本地 IPSW 原始成员。AppOS 负例预期返回非零。临时虚拟机没有网络、手机连接或外部块设备，介质只复制到模拟内存。

```sh
python3 UniXNU-madrid/tools/qemu_entry.py --apfs --probe-md0 --seconds 12 --work "$work" --upstream unixnu-upstream --soc UniXNU-sm8975-common
python3 UniXNU-madrid/tools/qemu_entry.py --restore-md0 --seconds 20 --work "$work" --upstream unixnu-upstream --soc UniXNU-sm8975-common
```

- 核对 `vfs_fsadd` 的调用来自 APFS 可执行段，且有 `mdevstrategy` 请求。XNU 源码 `bsd/vfs/vfs_subr.c` 初始化根挂载标志为 `MNT_RDONLY | MNT_ROOTFS`。在 `bsd_init` 的直接调用点核对返回地址、同一栈指针和返回值。没有独立读取挂载后的标志。
- 原先按函数顺序匹配的两个 gate 内部函数将锁当作 gate 使用。根据 23F77 和 23F84 中经第二个参数读取 gate 标签的指令，改为 `lck_rw_gate_close` 和 `lck_rw_gate_destroy`，并验证输出集合中两个导入槽。保留锁断言。
- 加入压缩文件支持前，读取压缩启动文件时 PID 1 执行失败。加入后观察到 `load_init_program`、解压读取、Mach-O 与动态加载器路径，以及 EL1 返回 EL0 后的 SVC。CI 要求出现用户态调用，不固定次数。
- 独立定位时，在模拟器观察 EL0 的 sysctl 查询名，以及 `lck_mtx_gate_wait` 的调用方。两组最后查询 `security.mac.img4.ignition_blob`，第 48 次 SVC 后的等待调用来自 AppleImage4 可执行段。16 KiB 还读到 libignition 的启动信息。观察期内未确认该请求返回。未修改 Image4 或伪造认证输入。
- 仅验证恢复环境。未确认系统卷、launchd 主入口、持续服务或 SpringBoard。未通过真机 UEFI、固件交接或物理存储验证，`runtime_qualified` 保持 false。

### v0.5.5 进行中 · Image4 服务与恢复环境

沿用上方恢复盘命令。使用 UniXNU `6a8a3639b16b2bae452034e3701b03d8d9a4b111`、XnuPrelink `0ac4483f0ae82dda136c6fb831e43ddeb7924c30` 和 v0.5.4 的本地 17 项集合。两组各运行 20 秒。输出中的 `image4` 只报告本次启动，`null` 表示没有对应的观测，不能当作返回 0。

| QEMU 事件 | 16 KiB | 4 KiB |
| --- | --- | --- |
| 进入 IOAESAccelerator 服务等待时已发生的 EL0 SVC | 0 | 0 |
| 服务等待返回非空对象 | 未观察到返回 | 未观察到返回 |
| 进入 ignition_blob 时已发生的 EL0 SVC | 48 | 48 |
| 与 Image4 关闭时相同的锁和 gate | 是 | 是 |
| gate 等待返回、处理函数返回 | 均未观察到 | 均未观察到 |

1. 从集合中定位 AppleImage4 的字符串、sysctl_oid 重定位和处理函数。对照 XNU 原生符号和重排后的代码段，跟踪 `sysctl_root` 的间接调用。只有 OID、调用返回地址和栈指针相符才记录处理函数的 errno。该值与用户态系统调用最终返回值分开判断。
2. 对 `serviceMatching` 检查服务名指针和调用方，再把返回字典与 `waitForMatchingService` 的参数、调用点和栈指针对齐。跟踪首个匹配请求。另核对 Image4 的 gate 关闭与等待使用的两个参数、调用位置以及处理函数栈帧。两条等待同时存在，尚不能认定服务就绪足以完成整个初始化。
3. D93AP 原始集合的 `AppleS8000AESAccelerator` 由 `AppleARMIODevice` 和 `aes,s8000` 匹配。模拟集合保留 IOCryptoAcceleratorFamily，未装入该硬件驱动。QEMU virt 未提供这个硬件节点。两份原生 XNU 中均未找到 NativeAES 符号。上游 SoftwareAES `f0a7489` 的组件清单未列 23F77，23F84 参考符号表也没有 IOAESAccelerator 具名条目。下一步须核实目标接口和原生服务注册，再复测两处返回。未移植其他平台的固定地址、伪造设备或修改认证结果。
4. 根据 23F77 D93AP 的 BuildManifest 与 IPSW 目录，`OS`（8,120,172,544 字节）与 `Cryptex1,SystemOS`（2,013,265,920 字节）为独立 AEA 成员。前者对应 SystemVolume 和 StaticTrustCache，后者对应 Cryptex1,SystemTrustCache。本轮仅核对目录、清单和恢复环境使用的信任缓存，未加载这两个系统镜像。系统根卷、launchd 主入口和服务持续运行均待验证。

#### 元类构造与服务可用性

在上述两份集合的独立 QEMU 运行中，逐段核对已装入的内核内容与 `apfs.macho`。从匹配的原生符号表定位 `__ZN11OSMetaClassC2EPKcPKS_j` 并按代码段偏移重定位。仅在这个入口记录 CPU 状态，按 IOCryptoAcceleratorFamily 的 `__cstring` 内类名地址筛选 X1，核对 X30 指向该模块对应调用的下一条指令。比较 X2 父类指针和父类构造时的 X0，以 X3 读取对象大小。

| 构造函数参数 | 16 KiB | 4 KiB | 上游 SoftwareAES 的 OriginalAESABI.h |
| --- | --- | --- | --- |
| IOCryptoAccelerator 实例大小 | 136 字节 | 136 字节 | 136 字节 |
| IOAESAccelerator 实例大小 | 288 字节 | 288 字节 | 288 字节 |
| IOAESAccelerator 的父类 | IOCryptoAccelerator | IOCryptoAccelerator | IOCryptoAccelerator |

这些结果证明两组来宾都执行了相应的元类构造。尚未验证虚函数表、子类链接、服务发布或请求完成。原生构建中没有 NativeAES，不能依据对象大小相同直接启用驱动。静态注册信息与运行时服务结果分别记录。

#### v0.5.5 大卷输入和内存盘

完整 23F77 IPSW 的 SHA-256 与 profile 一致。分别核对 OS 和 Cryptex1,SystemOS 内层 DMG 的 BuildManifest SHA-384、APFS NXSB 和块数。使用 `--system-disk` 测试，需可用的裸机 AArch64 Clang 和 LLD。原始镜像只以只读 virtio-blk 打开，临时加载程序逐块读入 QEMU RAM，复位虚拟设备后才跳转到 XNU。没有真机路径。镜像和日志均保留在本地。

```sh
python3 UniXNU-madrid/tools/qemu_entry.py --system-disk "$volume" --seconds 60 --work "$work" --upstream unixnu-upstream --soc UniXNU-sm8975-common --clang clang
```

以下结果复用此前的 17 项集合，尚未包含本次源码修复。

| 只读输入 | 实测结果 |
| --- | --- |
| RestoreRamDisk 原始成员 | 16 和 4 KiB 均挂载成功，各 48 次 EL0 SVC，Image4 等待未返回 |
| Cryptex1,SystemOS（5,244,977,152 字节） | 16 KiB 详细启动输出显示 md0 注册长度正确，APFS 看到的容量为 950,009,856 字节，检查报错 92。此卷单独作为负例 |
| OS（9,439,281,152 字节） | 16 和 4 KiB 未调参时均在 kmem_scramble_ranges 中止。调参后均到达 APFS，md0 报告 849,346,560 字节，检查报错 92，挂载返回 19 |

主卷占用的 RAM 计入 max_mem。16 KiB 对照中，默认 compressor 预留超过 10 GiB，固定区域需求超过可分配的虚拟地址空间。单独限制压缩池后，在等大空盘对照中观察到 memorystatus_update_available_page_count 访存异常。仅在 QEMU 的 OS 路径按盘外 1 GiB 预算配置压缩池 256 MiB（vm_compression_limit 按内核页计数），并将 memorystatus_critical_threshold_mb 设为 64。两种页大小实测均进入 APFS。恢复盘和负例保持默认值。

XNU 12377.121.6 的 bsd/dev/memdev.c 在 32 位页数上左移 12 位。madrid-md64.patch 在移位前扩展至 64 位，覆盖读写范围、扇区数和范围查询，并限制单次 uiomove64 的长度。补丁已对原始源码做应用检查。主卷的早期虚拟地址容量和内存盘的字节数截断是两个独立问题。两项调整一起使用才进入系统卷启动测试。

#### 主系统卷启动结果

使用 5165bd7 的 CI 原生内核和完整 23F77 OS 镜像。首次复用上一轮同页大小的 RELEASE 参考文件，再用 Actions 51532812522 的配套参考文件重新预链接。两种页大小各自的 APFS 集合逐字节一致，SHA-256 也与 CI 记录一致。两组 APFS 集合各 17 项，缺失和桩均为零。QEMU 详细输出和运行轨迹如下。

| 观测 | 16 KiB | 4 KiB |
| --- | --- | --- |
| md0 扇区数（512 字节） | 18,436,096 | 18,436,096 |
| md0s1 mount-complete，vfs_mountroot 返回值 | 0 | 0 |
| /sbin/launchd 装载尝试、Darwin Ignition 输出 | 是 | 是 |
| EL0 SVC 次数 | 48 | 48 |
| IOAESAccelerator 返回、ignition_blob 返回 | 未观察到 | 未观察到 |

APFS 报告找不到命名根快照（81）后挂载了卷。另有信任缓存查询类型 3 报错。以上只证明完整 OS 容器进入用户态初始化，不证明命名快照认证、SystemOS 搭载、launchd 主入口或 SpringBoard 就绪。未修改 Image4、AMFI 或 APFS 验证。

将 Cryptex1,SystemOS 单独传给 16 KiB 模拟器作负例，APFS 识别 10,244,096 个 512 字节扇区。缺少命名根快照时该密封卷拒绝作为根卷启动。这个测试不代表联合挂载。

#### D93AP 服务接口核对

对主卷使用的 17 项 APFS 集合运行 `tools/kernel_collection.py` 时，`kernel_service.py` 检查原生 IOService 和 IOCryptoAcceleratorFamily 的派生类。按本次预链接的段布局解析元类构造、父类引用、实例大小及 getMetaClass 返回对象，随后核对继承槽的重定位属性和覆盖位置。只检查生成物，不写入方法地址。使用 5165bd7 两种页大小的原生内核，结果一致。

| 类 | 方法槽数 | 相对于父类覆盖的槽（从 0 开始） |
| --- | --- | --- |
| IOService | 168 | 基准 |
| IOCryptoAccelerator | 169 | 0、1、7 |
| IOAESAccelerator | 181 | 0、1、7、86、111、117、168 |

第 168 槽已由父类声明，子类覆盖该槽。上游 SoftwareAES f0a7489 的 OriginalAESABI.h 对 getAlgorithmName 有两种声明方式，默认分支只在子类声明。单凭槽位无法证明方法名或整个 C++ 接口兼容。当前版本未链接 NativeAES。下一步需要同版本的接口符号和编译验证，不能采用其他设备的地址表，也不能从这项检查推断服务已发布。

#### QEMU 运行时实例计数

主卷或恢复盘命令增加 `--service-snapshot`。在运行时间结束时，QEMU 通过本机临时 QMP 连接暂停，仅从当前集合映射的三个元类各读取 40 字节，随即退出。按 XNU 12377 的 OSMetaClass 布局核对父类、名称指针和实例大小，只输出 `class_instance_counts`。instanceCount 包含活跃直接子类的贡献，不能视为匹配服务数量。

本地 QEMU 11.2，UniXNU 6a8a363，XnuPrelink 0ac4483。主卷采样 25 秒，恢复盘采样 14 秒。两组页面配置的三个类大小分别为 136、136、288 字节，父类链与预链接一致。四次测试均观察到 IOService 计数 26，IOCryptoAccelerator 和 IOAESAccelerator 均为 0。IOAESAccelerator 的类已加载，采样时未见活动实例。不能由单个时刻推断整个启动期间均无实例。

上游 scripts/audit-aes-interface.py 固定检查另一份内核的来源摘要，并依赖 KDK 参考符号及 4 KiB 运行时记录。本地没有该符号文件。当前检查仅描述 D93AP 观测结果，未替代上游驱动绑定审核。

#### 服务提供者构建审查

UniXNU 6a8a363 的组件清单指定 SoftwareAES f0a7489 和 build-arm-driver.py。支持目标未列 23F77。检查官方设备记录后，对下列仓库的 board.toml 和 package/SoftwareAesProbe.cpp 做静态审查，未运行第三方代码。

| 仓库及审查版本 | 目标 | 适用性 |
| --- | --- | --- |
| [KMUIPRO/UniXNU-iceland](https://github.com/KMUIPRO/UniXNU-iceland/tree/541e892903f6f54b3ddadb331697264b7bbb3964) | macOS 26C5035r | 使用专用绑定和独立服务探针，不能复用其系统布局 |
| [jcs66/UniXNU-liuqin-ipados27](https://github.com/jcs66/UniXNU-liuqin-ipados27/tree/fe6b6f3808751a1d5d5b11ebfb5d01cca143e231) | iPadOS 24A446 | 仓库包含自有驱动副本，未采用 |
| [Mrioosts/UniXNU-fuxi](https://github.com/Mrioosts/UniXNU-fuxi/tree/f959840017b5c4c93ae399975bcb80faebe5a75c) | V57AP 24A446 | 板级探针依赖 NativeAES 类和特定编译器初始化符号 |

三份探针都会显式分配 NativeAES，检查 attach 和 start。只有父类元数据时这条路径不成立。其人工初始化顺序与目标布局未经 D93AP 验证，不引入第三方探针或地址数据。

在 macOS 完成原生构建后运行 `bash madrid/tools/kernel_provider.sh upstream "$CONFIG"`。脚本将同一上游提交对应的组件和构建工具导出到独立目录，使用本次 IOKit 编译记录。检查 arm64e 目标、入口、方法表和父类引用。失败时仍运行原有预链接和恢复盘对照，最终工作流保留失败结果。产物不进入发布集合。该步骤不能证明服务已注册。

#### 23F77 编译及运行对照

[Actions 51544659056 的 16 KiB 作业](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51544659056/job/159301708127) 使用 UniXNU 6a8a363 和 SoftwareAES f0a7489。官方工具通过 arm64e-apple-ios26.0 对象检查，nm 确认 NativeAES::start 与虚函数表均已定义，另有 11 个 IOAESAccelerator 父类导入。原生内核和现有 APFS 集合的符号表未提供这些具名定义。缺少符号名不意味着代码不存在，不能据此认定链接已完成。

复用 51532812522 的基线集合做独立 QEMU 诊断。以各自原生符号和集合段布局定位 g_crypto_funcs，在主卷运行 20 秒后仅查看指针是否非空。16 KiB 和 4 KiB 均非空，IOCryptoAccelerator 和 IOAESAccelerator 实例计数均为 0。未验证具体回调和 NativeAES 自检。16 KiB CI 恢复盘也仍在第 48 次 EL0 SVC 进入 ignition_blob 等待。

后续核对 UniXNU 0c125dcbc14713d484c1af0867b30b2981103e51。该提交只更新 GopFramebuffer 子模块，未改变 SoftwareAES 或 XnuPrelink。两组各 94 个补丁、5 个 DTB 和模拟 ADT 通过。未对显示交接作运行时认定。

#### Image4 服务验收

在主卷或恢复盘命令中追加 `--require-ignition`，仅在目标服务查询返回非空对象、观察到的同一 gate 等待已返回、首个 ignition_blob 处理函数返回 0 时通过这项检查。直接完成且没有等待 gate 的请求也可通过。不要求恰好 48 次系统调用。默认命令仍按既有挂载和 EL0 目标验收，新增的 `image4_status` 单独描述服务阶段。handler-succeeded 不代表用户态服务持续运行。

两组 23F77 主卷的 20 秒轨迹均为 waiting-for-service。第 48 次 SVC 进入处理函数，观测结束时仍未收到匹配服务。没有将对象编译、类存在或实例计数单独作为服务注册成功的证据。
