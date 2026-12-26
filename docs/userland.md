# D93AP 用户态与 PID 1

[Stage 6](stage6.md) 的验收条件仍包括原厂根认证、`ignition_blob` 正常返回与真实的 `/sbin/launchd` 执行。本页分开记录离线文件、BSD 初始化和 EL0 指令。真机未参与。iPhone17,1 24A446 是系统配置，模拟平台仍使用 Madrid QEMU virt。

## 原厂启动文件

[离线报告](../evidence/launchd-jobs.json)取自匹配整包摘要的原厂 IPSW 和两份完整只读磁盘。IPSW 中的 AppOS 另在临时目录按 Erase 和 Upgrade 两份清单比对原始 16 MiB 成员，并未将其接入 QEMU。

- 按 [UniXNU 的系统缓存位置](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/build-boot-runtime.py#L597-L603)读取原版 `/System/Library/xpc/launchd.plist`。以完整 plist 路径核对 5 个目录中 730 份文件。有 729 项缓存任务、724 个不同 Label。5 个重复 Label 的声明全部保留，额外的一份是 D93 jetsam 参数文件。
- 每个 Label 和程序路径都匹配。路径以 [Program 优先，缺失时采用 ProgramArguments 首项](https://github.com/apple-oss-distributions/launchd/blob/d448a1c8f70a61202f8705f94337f686b87c30c4/man/launchd.plist.5#L145-L153)。区分布尔和整数并按值比较嵌套结构，726 份完全相同。其余 3 份差异涉及包信息和网络配置，详见 `differing_keys`。只记录缓存签名文件摘要。
- 717 个不同程序路径中，OS 找到 699 个可执行文件。按明确的 Cryptex 路径在 SystemOS 找到 1 个映像头，在 AppOS 的双架构文件中找到 10 个 arm64e 切片。余下 7 条保留原路径。另用 7-Zip 递归查找三个卷中的同名条目，只在 OS 找到 `/usr/libexec/dietapplecamerad`。声明要求 `/usr/sbin/dietapplecamerad`，保留路径差异。
- 按缓存的 `RunAtLoad=true` 筛出 55 份声明，排除显式禁用项后有 50 个不同程序。未匹配的 `/usr/sbin/sntpd` 在禁用项中。此处只用于选样，无法据此推断真实调度、条件覆盖或启动顺序。
- 这 50 个程序加上 launchd 和 xpcproxy 共列出 1,924 项直接库引用，其中 1,371 项必需引用都已定位。1,914 项对应 608 个不同缓存库，逐个验证到 33 个子缓存内的可执行映射和 arm64e 库头。1 项对应 SystemOS 的独立 `/usr/lib/libramrod.dylib`，并核对安装名。另 9 项弱引用涉及 4 个未定位库名。没有推断传递依赖或动态加载结果。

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

## 从内核查找到 PID 1

[构建 51971178845](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51971178845) 复用本次 16 KiB DEVELOPMENT arm64e 内核的 BSD 编译记录。只向临时目标文件导出结构宽度和字段偏移，文件从未链接。启动时核对 `process-layout.json` 的构建清单、原生内核摘要、KC 输入、页大小和字段边界。本次 `proc` 长 1976 字节，`proc_ro` 长 96 字节。代码不预置这些偏移。

[只读观测器](../tools/process_trace.py)从 `allproc` 遍历至多 256 个节点，核对 `kernproc`、PID、唯一标识和 [proc_ro 回指与原父进程](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/proc_ro.h#L69-L77)。只保留 PID 0、1 的元数据，独立记录 `nprocs` 与实际链表长度。内核进程以及 exec 交接会影响两者的关系。

[initproc 是带认证的全局指针](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L225-L226)。原始存储值只用于检查是否为空。根认证通过后，观测器在 [bsd_utaskbootstrap 的 proc_find(1)](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L1173-L1211) 和 [bsdinit_task 的 current_proc()](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L1083-L1109) 两个调用点，核对现场参数、返回 PC、栈和真实结果。再与 PID 1 节点及 load_init_program 的进程参数比对。exec 前后按唯一标识核对，不假定对象地址保持不变。

正式启动复用原有 `stage6.py` 参数并附加 `--observe-processes --observe-publication --observe-queues`。认证失败时保留原始错误并非零退出。正向验收还要通过 dyld 栈、EL0、主程序映像头和首条指令执行检查。主机合成的正向测试仅覆盖协议判断逻辑。

## 同一内核两次双盘启动

[来宾记录](../evidence/userland.json)中，`mode` 表示接盘参数顺序。默认与 `--order reverse` 各一次，均使用正常并发发布。五次 ESP 冷启动通过，8 核、PPI 27、第 17 次时钟、50 次调度 tick 和不同线程切换均有记录。

两个 Mu 运行均完成双卷发布，OS 读取 199 次，SystemOS 读取 82 次。OS 只读挂载后，原始 ioctl 与审计都返回 80，随后内核 panic。三个采样点均只有 PID 0 的 kernel_task，nprocs 为 0，initproc 为空。两次都没有进入 PID 1 的查找或初始化，没有观察到 ignition_blob 返回、dyld 或 launchd。两次模拟命令均以 1 退出。

另一次启用 `--systemos-first` 的诊断运行在 IOFindBSDRoot 确认了 PID 0，随后因发布观测顺序不符而中止。它未到达根认证，未纳入上述两次运行。驱动可早于 IOFindBSDRoot 开始执行，顺序采样需要独立核对观测窗口。[后续四次冷启动](stage6.md#发布观测与根查找的先后关系)从存储入口开始观测，均捕获两个驱动入口、各自首次读取及原始认证错误。三处进程采样仍均只见 PID 0。
