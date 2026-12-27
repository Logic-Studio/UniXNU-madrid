# D93AP 用户态与 PID 1

[Stage 6](stage6.md) 的验收条件仍包括原厂根认证、`ignition_blob` 正常返回与真实的 `/sbin/launchd` 执行。本页分开记录离线文件、BSD 初始化和 EL0 指令。真机未参与。iPhone17,1 24A446 是系统配置，模拟平台仍使用 Madrid QEMU virt。

## 两版原厂启动程序的依赖对照

从只读 OS 中读取 `SystemVersion.plist`、`/sbin/launchd`、`/usr/lib/dyld` 和 `/usr/libexec/xpcproxy`，再按该版本 SystemOS 的共享缓存索引追踪两个程序的依赖。每份磁盘先与[设备系统配置](../os-profiles/)及[独立检查点记录](../evidence/active-checkpoints.json)核对。读取期间检查原文件的身份、大小和修改时间。两版均核对了 OS 中 dyld 的 UUID 和 SystemOS 缓存头关联的 UUID。

| 原厂版本 | 缓存映像 / 子缓存 | 两个程序直接依赖的不同库 | 仅沿必需依赖追踪的库数，launchd / xpcproxy | 合并后的必需引用数 | 扩展到弱依赖后缺失的弱引用 / 名称 |
| --- | --- | --- | --- | --- | --- |
| [26.5 · 23F77](../evidence/launchd-pair-23F77.json) | 4313 / 83 | 11 | 124 / 124 | 941 | 8 / 5 |
| [27.0.1 · 24A446](../evidence/launchd-pair-24A446.json) | 4697 / 77 | 10 | 50 / 41 | 446 | 1 / 1 |

两版都找到了全部必需库。两个程序共享的依赖在合并图中只计一次。23F77 的链接编辑数据分布在 `.35`、`.72`、`.83` 三个子缓存，24A446 在 `.77`。读取器从各自的已核对索引取文件后缀。表中只统计这两个程序可达的库，下面的 52 个起点另作统计。

在本仓库目录运行下列命令。使用与选定配置相符的一对原始逻辑盘。检查另一组时同时更换配置和两份原盘。依赖工具版本见下文。

```sh
python3 tools/launchd_media.py --profile ios-26.5-23F77 --startup-pair \
  --upstream "$UP" --os "$OS_RAW" --systemos "$SYSTEMOS_RAW" \
  --sevenzip "$SEVENZIP" --libzbitmap "$LIBZBITMAP"
```

默认配置仍为 `ios-27.0.1-24A446`。省略 `--startup-pair` 保留原先的 launchd 直接依赖报告。离线解析确认文件和依赖路径可定位，未运行 dyld，也不证明内核已通过根认证或执行 PID 1。

## 原厂启动文件

[离线报告](../evidence/launchd-jobs.json)取自匹配整包摘要的原厂 IPSW 和两份完整只读磁盘。IPSW 中的 AppOS 另在临时目录按 Erase 和 Upgrade 两份清单比对原始 16 MiB 成员，并未将其接入 QEMU。

- 按 [UniXNU 的系统缓存位置](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/build-boot-runtime.py#L597-L603)读取原版 `/System/Library/xpc/launchd.plist`。以完整 plist 路径核对 5 个目录中 730 份文件。有 729 项缓存任务、724 个不同 Label。5 个重复 Label 的声明全部保留，额外的一份是 D93 jetsam 参数文件。
- 每个 Label 和程序路径都匹配。路径以 [Program 优先，缺失时采用 ProgramArguments 首项](https://github.com/apple-oss-distributions/launchd/blob/d448a1c8f70a61202f8705f94337f686b87c30c4/man/launchd.plist.5#L145-L153)。区分布尔和整数并按值比较嵌套结构，726 份完全相同。其余 3 份差异涉及包信息和网络配置，详见 `differing_keys`。只记录缓存签名文件摘要。
- 717 个不同程序路径中，OS 找到 699 个可执行文件。按明确的 Cryptex 路径在 SystemOS 找到 1 个映像头，在 AppOS 的双架构文件中找到 10 个 arm64e 切片。余下 7 条保留原路径。另用 7-Zip 递归查找三个卷中的同名条目，只在 OS 找到 `/usr/libexec/dietapplecamerad`。声明要求 `/usr/sbin/dietapplecamerad`，保留路径差异。
- 按缓存的 `RunAtLoad=true` 筛出 55 份声明，排除显式禁用项后有 50 个不同程序。未匹配的 `/usr/sbin/sntpd` 在禁用项中。此处只用于选样，无法据此推断真实调度、条件覆盖或启动顺序。
- 这 50 个程序加上 launchd 和 xpcproxy 共列出 1,924 项直接库引用，其中 1,371 项必需引用都已定位。1,914 项对应 608 个不同缓存库，逐个验证到 33 个子缓存内的可执行映射和 arm64e 库头。1 项对应 SystemOS 的独立 `/usr/lib/libramrod.dylib`，并核对安装名。另 9 项弱引用涉及 4 个未定位库名。该统计仅覆盖直接引用，递归结果见下表。

### 文件完整性

[上游检查器](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/audit-target-userspace.py)面向 iPad7,1、普通 ARM64 和 iOS 17。针对 D93AP 的[独立读取器](../tools/launchd_integrity.py)限定原厂 arm64e、iOS 27 和 16 KiB 段对齐。将上述 52 个程序及 `/usr/lib/dyld` 的 SHA-256 代码槽逐个与原始 CodeDirectory 对照。签名块粒度为 4 KiB，内核页为 16 KiB。

53 个文件的 31,814 个代码槽全部相符，含 launchd 150 个、dyld 347 个、xpcproxy 28 个。各自的 CodeDirectory 摘要在 [XNU 实际接收的 ESP 缓存](../evidence/root-handoff.json)第一模块中唯一命中。没有验收完整签名链、AMFI 运行时策略、SystemOS 挂载或卷封印。

### 复验

在 [Stage 6 复验](stage6.md#复验)基础上使用相同的原始卷、ESP 和上游检出。先在隔离的 Python 环境准备 pyfsapfs 20261030、7-Zip 26.06 和 libzbitmap 2fcb080。运行时会在临时目录读取 AppOS，结果仅含摘要、计数和未匹配的路径。

```sh
python3 tools/launchd_jobs.py --upstream "$UP" --ipsw "$IPSW" \
  --os "$OS_RAW" --systemos "$SYSTEMOS_RAW" \
  --trustcache "$WORK/esp-run/esp/EFI/UniXNU/Payloads/kernel.macho.trustcache" \
  --sevenzip "$SEVENZIP" --libzbitmap "$LIBZBITMAP"
python3 tools/test_userland.py -v
```

### 递归库依赖

在上述 launchd_jobs.py 命令末尾追加 `--transitive` 可复算[递归依赖报告](../evidence/launchd-closure.json)。工具先重做直接依赖核查，要求结果与已提交的 launchd-jobs.json 完全相符。随后核对 4,697 个缓存映像的可执行映射、类型、arm64e 架构和 iOS 平台，逐项检查动态库安装名。缓存中的 dyld 与 OS 文件具有相同的 LC_UUID。

[上游缓存审计](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/audit-target-dyld-cache.py)使用 Darwin 23 的格式参考。本次使用同一原厂 D93AP 卷的 [dyld 缓存索引与映射](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/include/mach-o/dyld_cache_format.h#L94-L165)，按 [Apple 的加载命令解析规则](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/mach_o/UnsafeHeader.cpp#L1356-L1378)处理普通引用、弱链接、重导出、向上依赖和延迟初始化。扩展命令的标记和名称偏移同时匹配才采用 flags。各标志可重叠，不能将其计数相加。

| 起点 | 仅沿必需引用可达的库 | 必需引用数 | 包括弱链接后可达的库 | 未定位的弱引用 |
|---|---:|---:|---:|---:|
| /sbin/launchd | 50 | 444 | 56 | 1 |
| /usr/libexec/xpcproxy | 41 | 410 | 42 | 1 |
| 上述两项和 50 个服务程序 | 1,841 | 33,783 | 2,049 | 34 |

先仅沿必需引用遍历，再从同一组起点纳入弱链接，每个映像在单轮中只展开一次。表中库数不含起点，最后一行对全部程序共同去重。两轮均找到了所有必需库，包括沿弱链接到达的库所需的必需依赖。

launchd 与 xpcproxy 都经 libobjc.A.dylib 弱引用 /usr/lib/libobjc-env.dylib。52 个程序共有 19 个未定位的库名。报告保留每条未定位引用的最短来源路径，在 OS、SystemOS 和 AppOS 上逐一查找原始绝对路径也未命中。此检查未重建运行时挂载覆盖关系，未校验符号绑定、版本协商或库初始化结果。弱引用缺项没有被归为启动失败原因。

### 指定库能否提供导入名称

在 launchd_jobs.py 原命令末尾追加 `--symbols` 可复验[导入名称报告](../evidence/launchd-symbols.json)。该模式重做直接依赖和递归检查，要求两份报告都与已提交证据一致。无需同时传入 `--transitive`。

[只读检查器](../tools/launchd_symbols.py)按照 [dyld 的普通导入格式](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/include/mach-o/fixup-chains.h#L299-L321)读取程序声明的名称、库序号和逐符号弱引用标记，保留各映像原始加载命令的顺序。核对 SystemOS 的共享 LINKEDIT 只读映射与每个导出表的文件范围。4,696 个缓存库和独立的 libramrod.dylib 各提供一张导出表。缓存中的 dyld 单独核对自身身份。

普通正序号从 1 开始，只在指定库中查名。按照 [Apple 的导出查询规则](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/common/MachOLoaded.cpp#L272-L316)跟随整库重导出或具名重导出。具名重导出的新名称为空时沿用原名。表中按首个库采用的方式计数，后续重命名不另计一次。无关库的同名导出不计入结果。

| 程序 | 导入记录 | 指定库直接提供 | 整库重导出 | 具名重导出 | 普通序号未定位 | 特殊序号 |
|---|---:|---:|---:|---:|---:|---:|
| /sbin/launchd | 705 | 103 | 598 | 4 | 0 | 0 |
| /usr/libexec/xpcproxy | 196 | 0 | 196 | 0 | 0 | 0 |
| 含上述两项的 52 个程序 | 42,424 | 34,930 | 7,149 | 290 | 11 | 44 |

按普通序号导入且库和符号均未标为弱引用的 40,144 条记录全部命中。11 项未命中同时具有两种弱引用标记，涉及 liblinkguard、TapToRadarKit、SecureConfigDB。另 44 条使用 [序号 -3 的动态弱查找](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/Loader.cpp#L2914-L2938)，取决于实际加载的映像和顺序，单列为运行时未决项。

本次仅核对名称可达性。检查器不遍历或改写运行时指针，不执行加载或重定位。名称相同不证明 ABI 兼容、动态绑定成功或已有用户进程运行。

## 从内核查找到 PID 1

[构建 51971178845](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51971178845) 复用本次 16 KiB DEVELOPMENT arm64e 内核的 BSD 编译记录。只向临时目标文件导出结构宽度和字段偏移，文件从未链接。启动时核对 `process-layout.json` 的构建清单、原生内核摘要、KC 输入、页大小和字段边界。本次 `proc` 长 1976 字节，`proc_ro` 长 96 字节。代码不预置这些偏移。

[只读观测器](../tools/process_trace.py)从 `allproc` 遍历至多 256 个节点，核对 `kernproc`、PID、唯一标识和 [proc_ro 回指与原父进程](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/proc_ro.h#L69-L77)。只保留 PID 0、1 的元数据，独立记录 `nprocs` 与实际链表长度。内核进程以及 exec 交接会影响两者的关系。

[initproc 是带认证的全局指针](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L225-L226)。原始存储值只用于检查是否为空。根认证通过后，观测器在 [bsd_utaskbootstrap 的 proc_find(1)](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L1173-L1211) 和 [bsdinit_task 的 current_proc()](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L1083-L1109) 两个调用点，核对现场参数、返回 PC、栈和真实结果。再与 PID 1 节点及 load_init_program 的进程参数比对。exec 前后按唯一标识核对，不假定对象地址保持不变。

正式启动复用原有 `stage6.py` 参数并附加 `--observe-processes --observe-publication --observe-queues`。认证失败时保留原始错误并非零退出。正向验收还要通过 dyld 栈、EL0、主程序映像头和首条指令执行检查。主机合成的正向测试仅覆盖协议判断逻辑。

## 同一内核两次双盘启动

[来宾记录](../evidence/userland.json)中，`mode` 表示接盘参数顺序。默认与 `--order reverse` 各一次，均使用正常并发发布。五次 ESP 冷启动通过，8 核、PPI 27、第 17 次时钟、50 次调度 tick 和不同线程切换均有记录。

两个 Mu 运行均完成双卷发布，OS 读取 199 次，SystemOS 读取 82 次。OS 只读挂载后，原始 ioctl 与审计都返回 80，随后内核 panic。三个采样点均只有 PID 0 的 kernel_task，nprocs 为 0，initproc 为空。两次都没有进入 PID 1 的查找或初始化，没有观察到 ignition_blob 返回、dyld 或 launchd。两次模拟命令均以 1 退出。

另一次启用 `--systemos-first` 的诊断运行在 IOFindBSDRoot 确认了 PID 0，随后因发布观测顺序不符而中止。它未到达根认证，未纳入上述两次运行。驱动可早于 IOFindBSDRoot 开始执行，顺序采样需要独立核对观测窗口。[后续四次冷启动](stage6.md#发布观测与根查找的先后关系)从存储入口开始观测，均捕获两个驱动入口、各自首次读取及原始认证错误。三处进程采样仍均只见 PID 0。

## 初始 dyld 入口

[两版入口记录](../evidence/dyld-entry.json)来自 D93AP 原厂 OS 的 `/usr/lib/dyld`。两版 Mach-O 头的前 32 字节相同，入口前 16 字节也相同。入口从第 17 个字节起有差异。核对时先比对完整 OS 和完整文件的 SHA-256，再按 `LC_UNIXTHREAD` 定位入口。只读取同一 16 KiB 页内的 32 字节，并检查该窗口完全位于只读可执行的 `__TEXT,__text` 中。

| 构建 | 入口相对 __TEXT 的偏移 | 页内偏移 | 使用范围 |
| --- | --- | --- | --- |
| 24A446 | `0x5a90` | `0x1a90` | 当前 QEMU 观测依据 |
| 23F77 | `0x30f0` | `0x30f0` | 离线交叉检查 |

按构建分别指定相应原始卷。命令输出应与入口记录中同构建的条目一致。

```sh
python3 tools/dyld_entry.py --upstream "$UNIXNU" --sevenzip "$SEVENZIP" --os "$OS_24A446" --profile ios-27.0.1-24A446
python3 tools/dyld_entry.py --upstream "$UNIXNU" --sevenzip "$SEVENZIP" --os "$OS_23F77" --profile ios-26.5-23F77
```

[XNU 加载动态链接器](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/mach_loader.c#L3415-L3505)后，[activate_exec_state 设置用户入口](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_exec.c#L877-L916)。观测器核对唯一直接调用的返回地址和入口页偏移。启用 `--observe-processes` 时，该调用还须发生在尚未返回的 `/sbin/launchd` 执行请求内。

两版首条指令都是顺序执行的 ADD。观测器要求入口和下一条指令均处于 EL0。第二次停下时立即读取入口窗口，因为 [dyld 切换到共享缓存后可能卸载初始映射](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/dyld/dyldMain.cpp#L1085-L1165)。`dyld_entry_confirmed` 为 true 仅说明此次入口窗口匹配。未进入用户态或调试器无法读取该窗口时该值为 null，可由 `init_trace.events` 区分。字节不符、损坏的调试回复或错误的返回地址会使观测失败。主程序的映像头、入口与执行仍独立核对。

## XNU 实际调用和 launchd 首条指令

使用 `--observe-processes` 时，[主机观测器](../tools/launchd_exec.py)从本次最终集合的函数边界、分支目标和原始 ARM64 BL 指令找调用点。两次构建的 load_init_program 内分别在相对偏移 276、348、416、512 字节调用 load_init_program_at_path。后者在偏移 292 字节处直接调用 __mac_execve。编译器内联了 [execve 包装函数](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_exec.c#L5984-L5998)。不能只观察同名的 execve 入口，也不能用四个静态调用点推断发生过四次尝试。

原始 [DEVELOPMENT 候选顺序](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_exec.c#L8029-L8131)在默认设置下先查找开发版，再查找 /sbin/launchd。本次未指定 `launchdsuffix`。在原厂 OS 的相应路径没有找到开发版和调试版，正式文件为 639,376 字节，权限 0755。文件存在无法证明 XNU 实际选择了它。

通过原生根认证、进程查找和 load_init_program 身份核对后，主机才安装以下观测点。主机不调用来宾函数，也不写入来宾寄存器和内存。

1. 读取候选路径，核对原始进程、调用位置、栈和临时用户页。只记录已知候选名称。
2. 对照 [XNU 的参数准备](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_exec.c#L7944-L8027)，核对 __mac_execve 的调用方和参数块。独立记录内外两次返回，区分准备阶段失败和已调用 exec 的失败。
3. 对照实际 dyld 栈的 argv[0] 与 /sbin/launchd。允许新线程在旧线程返回前进入 dyld。[Apple 源码说明](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/kern_exec.c#L6127-L6149)指出，单独的零返回值不能保证激活完成。仍须验证 PID 1、原始映像、LC_MAIN 对应的 EL0 PC 和首条指令完成。

[四次 Mu 观测](../evidence/launchd-exec.json)使用相同的执行观测代码。对构建 51971178845 分别运行普通双盘和逆序 SystemOS 优先发布。[主分支构建 51977619912](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51977619912)的五次 ESP 冷启动均通过。8 个处理器在线，PPI 27、第 17 次时钟中断、54 次调度 tick 和不同线程切换均有记录。随后运行单盘 SHNGROOT 与双盘对照。两者均启用 SystemOS 优先发布及读范围跟踪。

在 [Stage 6 复验](stage6.md#复验)命令上追加 `--observe-publication --observe-queues --observe-processes`。按证据文件中的次序，四次附加参数为 `--order reverse --systemos-first --observe-ranges`、默认顺序、`--guest-userdata --observe-ranges` 和 `--systemos-first --observe-ranges`。每次使用新输出目录，并分别匹配同次构建的内核、UEFI 应用和 RELEASE-LTO 参考。

四次均挂载 OS。现场交接的 94,884 字节信任缓存与核对启动文件时使用的缓存摘要一致。四次根认证均返回 80，命令均以 1 退出。每次只观察到 PID 0，init_path_attempts 为零，未进入 exec 或 EL0，未观察到 ignition_blob 返回。开发版缺失后的回退、参数准备失败、错误返回地址和成功配对的交接仅由主机合成测试覆盖。提交的证据只包含文件及日志摘要、计数、候选路径和进程元数据。

首次组装单盘容器时，跨盘复制与容器共用临时盘，分配空间失败。该次没有进入 QEMU，未计入启动次数。将输入缓存与容器放在不同临时盘后重试，详见[磁盘空间分配](stage6.md#复验方法)。

缺卷对照另用第一组内核和 `--order os --systemos-first`，保留上述进程、队列和发布观测参数。SystemOS 在槽位 30 报错 2 时还没有读到任何已验证块。运行已取得 IOFindBSDRoot 的 PID 0 采样，随后主机观测器中止，未完成整链核验。没有原始根认证调用或结果文件，该次不计入四次双卷运行。
