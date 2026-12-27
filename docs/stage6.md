# Stage 6 · 只读存储与根认证

[UniXNU 的阶段验收](https://unixnu.com/porting/bring-up#stage-6-storage-and-root)要求内核能从系统卷启动 launchd。本页把存储链、原厂根认证、Image4 的 `ignition_blob` 返回和用户态入口分别记录。所有运行均在主机 QEMU 内，禁止将本页的内存窗口、VirtIO 地址或载荷用于手机。

[23F77 严格预链接对照](23f77-prelink.md)列出同机型的主机验证和剩余缺项。下文的真实 QEMU 启动记录使用 24A446。

## 根认证调用期间有没有新的设备读取

在完整双卷的 [Stage 6 复验](#复验)命令上增加 `--observe-root-io`。该选项同时开启发布、VFS 挂载和 QMP 队列观测，要求同一内核的挂载布局。它复用既有的 `FSIOC_KERNEL_ROOTAUTH` 调用和返回停点，不调用任何来宾函数。每个停点均要核对同一根 vnode、已停止的 QEMU、空闲队列、设备身份、只读状态和累计错误。

[上游 VirtioMmioBlock](https://github.com/UniXNU/VirtioMmioBlock/blob/4e1013eb8c45077b57f8d38d61b389fe899ea1c3/NativeVirtioBlock.cpp#L418-L445)可在一笔传输内逐块验证数据。[成功请求计数](https://github.com/UniXNU/VirtioMmioBlock/blob/4e1013eb8c45077b57f8d38d61b389fe899ea1c3/NativeVirtioBlock.cpp#L473-L496)与队列完成次数比对，验证块数乘 4096 与读取字节比对。来宾自行解析单盘时，物理队列还包含一笔另行验证的 4096 字节头部读取。

- `chain.json` 的 `root_io` 依次记录调用和返回。根审计被单独保存在 `audit_storage` 中。最终停点的 `counts`、`queues` 及适用的 `container` 同时进行核对。
- `result.json` 的 `root_io` 按物理端点记录调用期间新增的提交、完成和字节。增量包含同一时间窗内其他 CPU 的活动，不能从增量确定请求发起者。
- 同时指定 `--observe-buffers` 时，描述符复制断点只覆盖调用之前。观测器用两个边界及终点的独立队列计数核对全程读范围，调用前按原有标准逐笔核对复制和 BSD 完成。入口前多块复制、漏采或未完成的复制仍会失败。`buffer_scope` 单列此后传输的块数，后续数据仅核验传输、范围和驱动验证计数。单用 `--observe-buffers` 时维持原有的全程覆盖要求。

### 2026-12-27 双卷测量

[脱敏记录](../evidence/root-io.json)对应 [D93AP 24A446 存储构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52042992421) 与 [先前的卷状态样本](../evidence/volume-format.json)。三次均使用已有诊断集合、相同的 Mu 固件和正式 ESP。未启用所有者根信任。该集合仍有四处 Image4 缺项，不能作为严格链接成功的依据。

对照组使用 `--order both --observe-processes --observe-buffers --observe-mounts --observe-queues`。另两次使用 `--order both --observe-processes --observe-buffers --observe-root-io`。早先一次因 QMP 事件积压而中断，未计入。改在首次取样前发起 QMP 握手后，初次测量和增加独立终点核对后的复测如下。

| 设备 | 调用前已完成 | 返回时已完成 | 两端未完成 | 区间新增读取 |
| --- | ---: | ---: | ---: | ---: |
| OS | 199 | 199 | 0 | 0 字节 |
| SystemOS | 82 | 82 | 0 | 0 字节 |

两次的驱动计数均为 281 笔成功请求、281 个验证块，零读取错误、零完整性错误、零写入。复测的根审计和最终计数相同。调用前已核对 279 次 IOKit 复制与 100 次 BSD 完成。对照与复测的 FDT 仅随机种子属性不同，暂存 ADT 仅 `random-seed` 不同，现场核对的 ADT 项相同。未保存种子值到仓库。

三次都发布了 OS 和 SystemOS。调用与返回时的挂载表各有一条记录，均为 OS 的只读 APFS 根目录 `/`，两个时刻均未见 SystemOS 挂载。原厂认证返回 `EAUTH 80`，工具以 1 退出。未观察到 `ignition_blob` 返回、init 尝试或 PID 1 进入用户态。此次认证窗口内两个观测端点均未发起新读取。内核仍可能使用已读入的块或其他启动输入，零增量无法说明具体的拒绝原因。

### 独立的主机严格预链接

对 [d0b7da5](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52049259180) 和 [35e6fb2](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52049489495) 分别配对同次构建的内核、包和 RELEASE 参考，使用 `collection.py --storage` 严格检查。两次均有 24 个模块，未解析的四个引用全部来自 `com.apple.security.Image4`，没有生成替代入口，工具均报告 `incomplete fileset` 并拒绝输出候选内核。这两个主分支构建没有进入上述 QEMU 实验。

## QEMU 日历与系统计时

[ArmDTPlatform](https://github.com/UniXNU/ArmDTPlatform/blob/8491e9868afb0571385a875a9c1a4cb3f0dadd18/ArmDTPlatform.cpp#L119-L130) 取板级时钟的读数与内核构建时间减一天两者中的较大值。未注册实时时钟时只用这个下限。[XNU 日历](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/kern/clock.c#L1049-L1107)还单独查询 `kern.monotonicclock_usecs` 以估算休眠时间。该查询失败不说明调度计时器停止，也不能推断实时时钟状态。

在 [QEMU 存储构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52030241472)上，首次观察到开机时间为 1798245214 秒，正好等于构建时间 1798331614 减去 86400。读写回调均为空。计时器为 62.5 MHz。复验旧构建可在本页命令附加 `--observe-calendar`，在 IOFindBSDRoot 入口读取日历字段。秒数均为 Unix UTC。

[虚拟板时钟](../tools/qemu_storage/MadridQemuClock.cpp)参考 [sheng 的初始化时序](https://github.com/UniXNU/UniXNU-sheng/blob/82b9ecf61bb4509fd69581cc8e160cc4a2e81272/package/BoardClock.cpp#L179-L191)。仅在 QEMU 专用构建中链接，在 [IOKitInitializeTime](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L697-L702) 前注册原生读取回调。没有写入回调，未设置或校正时间，未复用手机的电源管理接口。

[主机](../tools/qemu_storage/clock.py)只从同一组 QEMU 参数生成的 FDT 接收唯一的 [PL031](https://github.com/qemu/qemu/blob/v11.2.0/hw/arm/virt.c#L201-L204)。检查整个 16 KiB 映射页与其他资源不重叠，向虚拟 ADT 传递 4 KiB 寄存器窗口。保留原有 IORTC 发布路径。来宾核对虚拟平台、窗口和[设备标识](https://github.com/qemu/qemu/blob/v11.2.0/hw/rtc/pl031.c#L83-L116)，只读八个标识寄存器和 RTC_DR，不使用中断或写入设备。新构建在启动时自动采样。先比较 PL031 读数和本次主机观测区间，再核对平台最终选择，保留上游时间下限。

[新构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52041079227)与旧构建使用相同的 Mu 固件、UniXNU、DarwinBoot 和 D93AP 24A446 双卷。新诊断集合仍有四处未绑定的 Image4 接口。先用 EDK II 与正式 ESP 独立冷启动七次，SMP 启动后的第 9 次和第 17 次时钟中断均见 8 核在线。再由 Mu 启动三次，按下节 [读取内容](../evidence/read-buffers.json) 的参数复验。下表列出 [实际记录](../evidence/qemu-calendar.json) 中的 2026-12-27 UTC 时刻。

| 介质 | 主机观测区间 | PL031 首次读取 | XNU 开机时间 | 原厂根认证 |
| --- | --- | --- | --- | ---: |
| 双盘 | 02:43:02 – 02:43:14 | 02:43:11 | 02:43:11 | 80 |
| 反序双盘 | 02:44:33 – 02:44:45 | 02:44:43 | 02:44:43 | 80 |
| 单盘 SHNGROOT | 02:48:09 – 02:48:21 | 02:48:18 | 02:48:18 | 80 |

三轮均注册了读回调，写回调为空，首读在本轮主机区间内。每次核对 281 个卷内块、279 次 IOKit 复制和 100 次 BSD 读完成，没有写请求。单盘另读一次封装头。每次 `VFS_ROOT` 返回 0，原厂根认证均返回 80，随后内核 panic。未观察到 `ignition_blob` 返回、PID 1 或启动路径尝试。修正实时时钟足以消除本轮的日历偏差，仍不足以通过根认证。

## 2026-12-27 核对从块设备到 BSD 的读取内容

[本轮数据](../evidence/read-buffers.json)来自 [Mu 固件](https://github.com/Logic-Studio/uefi-madrid/actions/runs/51978865311)和[新的存储构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52030241472)。两者使用 UniXNU `988d8aff`。同一诊断 KC 通过 [Stage 5](stage5.md) 的七次独立冷启动，严格预链接仍缺四处 Image4 提供方，未达到发布条件。

在本页复验的 `stage6.py` 命令后加 `--observe-buffers --observe-mounts --observe-processes`。第一项自动使用 SystemOS 先发布、QMP 计数和逐笔 QEMU 读取跟踪。对照组另加 `--order reverse` 或 `--guest-userdata`。每次使用新输出目录。只用 2 GiB 的 QEMU virt、单个请求只涉及一个 4 KiB 校验块的路径。工具遇到其他布局或多余读请求即停止核对。

[驱动](https://github.com/UniXNU/VirtioMmioBlock/blob/4e1013eb8c45077b57f8d38d61b389fe899ea1c3/NativeVirtioBlock.cpp#L417-L447)先校验 DMA 完成后的副本，再调用 [writeBytes](https://github.com/UniXNU/VirtioMmioBlock/blob/4e1013eb8c45077b57f8d38d61b389fe899ea1c3/NativeVirtioBlock.cpp#L530-L558)。[主机观察器](../tools/read_buffers.py)在驱动仍持有锁时，按同一调用栈核对读偏移、源缓冲区、[目标物理段](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/Kernel/IOMemoryDescriptor.cpp#L2896-L2949)及返回的复制长度。仅读取来宾 RAM，使用 [QEMU 的调试器物理内存视图](https://www.qemu.org/docs/master/system/gdb.html)，在恢复来宾之前切回虚拟地址。随后按读序号匹配 QEMU 的卷和扇区，并比较源、目标与原盘对应字节的 SHA-256。

在 [buf_biodone](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/vfs/vfs_bio.c#L4343) 入口，读取同轮 XNU 的 `buf_*` 访问器，核对字段位置、读标志、错误、剩余长度和数据。依靠前述请求序号及内容核对块号。单凭[逻辑块号与物理块号相同](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/buf.h#L411-L421)不能得出盘上位置。工具只输出统计值，不记录缓冲区原文、地址或单块摘要。

| 每次冷启动 | 原盘 4 KiB 读取 | IOKit 复制 | 复制字节数 | 复制覆盖的不同完整块 | BSD 完成 / 不同块 |
| --- | ---: | ---: | ---: | ---: | ---: |
| SystemOS | 82 | 81 | 314880 | 70 | 0 / 0 |
| OS | 199 | 198 | 794112 | 98 | 100 / 97 |

每卷有一次启动首扇区单独比对。其余 279 次目标内容与原盘一致，均为单物理段，没有跨 16 KiB 页的样本。每卷的 11 个活动检查点元数据块均在 IOKit 完整读取中。OS 的 11 个块也经 BSD 完成观察。SystemOS 未见 BSD 完成事件。单盘模式另读取一次 SHNGROOT 头块。

每次 `VFS_ROOT` 成功，写请求为零，原厂根认证仍返回 80 并进入 panic。没有观察到 `ignition_blob` 返回和 PID 1。结果可排除本轮已核对的卷内数据错配，不能证明恢复盘满足安装授权条件。日志另有 magazine 写入报 30 及 NVRAM 同步失败。上游提供 [CHRP 代理](https://unixnu.com/porting/device-tree#nvram-proxy)，[XNU 的同步分支](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/Kernel/IONVRAMCHRPHandler.cpp#L627-L636)在缺少控制器时返回 `kIOReturnNotReady`。现有证据无法确定这两条日志和根认证 80 的因果关系。

## 2026-12-27 认证前后的实际挂载表

[本轮记录](../evidence/vfs-root.json)使用 [Mu 构建 51978865311](https://github.com/Logic-Studio/uefi-madrid/actions/runs/51978865311) 与 [Madrid 构建 52022648810](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52022648810)。二者锁定 [UniXNU 988d8aff](https://github.com/UniXNU/UniXNU/tree/988d8affbe863b62a4101cef5164b8acfd1e555e) 和 DarwinBoot `e27fa7b0`。使用 24A446 的 D93AP 原始卷，保留原厂认证。Stage 5 在 EDK II 上独立检查同一 KC。四组存储实验各自从 Mu 进入 UniXNU 菜单、DarwinBoot 和 XNU，使用[新版 ArmCpu 的 QEMU SGI 设置](stage5.md)。

[BSD 初始化](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L916-L951)先取得文件系统根目录，再调用根认证接口。为区分这两步，工作流从同一原生内核的 `vfs_subr` 和 `kern_exec` 编译记录分别生成 `mount-layout.json` 与 `process-layout.json`。在现有 Stage 6 命令上加 `--observe-mounts --observe-processes --observe-publication --observe-queues`。串行组使用 `--systemos-first --observe-ranges`，单盘组另加 `--guest-userdata`，反序组选择 `--order reverse`。旧构建缺少对应布局时停止该项观测。

[只读观察器](../tools/root_vfs.py)在最终 KC 内查找 `bsd_init` 对 `VFS_ROOT` 的唯一直接调用，核实实际输出的根 vnode。随后在 `FSIOC_KERNEL_ROOTAUTH` 调用与返回两个断点读取挂载链表，核对双向链接、尾指针、根标志、设备号、设备 vnode、根目录和 vnode 代号。只记录已识别的名称和分类。

| 冷启动 | OS | SystemOS | APFS 挂载数，调用前后 | VFS_ROOT | 原厂根认证 |
| --- | --- | --- | --- | --- | --- |
| 双盘，SystemOS 先发布 | disk3s1 | disk1s1 | 1 → 1 | 0 | 80 |
| 双盘，并行发布 | disk2s1 | disk3s1 | 1 → 1 | 0 | 80 |
| 单盘，SHNGROOT 双窗口 | disk3s1 | disk1s1 | 1 → 1 | 0 | 80 |
| 双盘，反序接入，SystemOS 先发布 | disk3s1 | disk1s1 | 1 → 1 | 0 | 80 |

四次均按 UUID 选择 OS。盘号随枚举变化，每次进入和离开认证接口的根目录都属于同一个只读 APFS 挂载，路径为 `/`。SystemOS 已在 IOKit 发布，两次快照均未显示它作为单独文件系统挂载。快照不能排除两次观察之间的变化，也不能证明 SystemOS 应在这个时点单独挂载。

各次均核对 281 个卷内读块，单盘多读 1 个头块。写请求为 0。三组串行实验均覆盖两卷各 11 个检查点元数据块。所有来宾在认证返回 `EAUTH 80` 后进入 panic，观察器按失败退出。未见 `ignition_blob` 返回、PID 1 或执行 `/sbin/launchd` 的尝试。严格预链接仍有 4 个 Image4 引用缺少提供方，诊断 KC 不具备发布资格。

[上游 userdata 说明](https://unixnu.com/concepts/userdata)描述原盘复制和卷发布。[UniXNU 收录的社区 QEMU 启动记录](https://unixnu.com/devices/qemu)使用所有者签名根卷。该记录能说明相应环境中的 launchd 启动状态，不能证明 Madrid 当前的原厂认证通过。上述实验也没有确定错误 80 的唯一原因。

## 卷组特性和实际根挂载

在 D93AP 两版恢复包的四个已固定摘要的原盘上，先重算完整 SHA-256，再用活动检查点和对象映射找到 APSB。[Apple File System Reference 第 58–59、67–68 页](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)分别描述根事务、卷组 UUID 和系统卷的 inode 空间标志。两版 OS 的特性均为 `0x12`，其中 `0x10` 已置位，而卷组 UUID 均为零。两版 SystemOS 的特性均为 `0x2`。四个卷的 `apfs_root_to_xid`、快照数及 `apfs_snap_meta_ext_oid` 均为零。2020 年规范对未组卷的特性位有约束，这组较新的恢复输入不能仅凭该位判断安装状态。

[UniXNU 的 SystemOS](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/docs/concepts/userdata.md#L31-L68)承载 Cryptex，Data 另有来源。[Apple 的多卷说明](https://support.apple.com/guide/security/role-of-apple-file-system-seca6147599e/web)对 macOS 说明了系统快照启动，未给出适用于所有 iOS 恢复输入的相同要求。

在下方命令中使用 `--observe-mounts`。以同次编译的 `vfs_subr.c` 测量字段位置，观测 [vfs_mountroot 的自然查询](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/vfs/vfs_subr.c#L1315-L1336)。检查请求、挂载对象、CPU、栈和调用返回点。仅当查询成功、[能力字段受支持](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/mount.h#L200-L268)且相应格式位有效时，分别解析[卷组与封印标志](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/attr.h#L259-L299)。无有效值时保留 `null`。旧布局没有 `vfs_attr` 时只记录两次挂载采样中的 `MNT_SNAPSHOT`。这些标志描述文件系统，原厂根认证的返回值另行观察。

[主机复验工具](../tools/restore_format.py)只读两个普通文件，按发布版本检查长度、完整 SHA-256、卷 UUID 和活动检查点，再输出本版的两个卷头摘要。将下列路径换成相应版本的原始逻辑盘。每条命令的输出可逐字段与 [归档中的 restore](../evidence/volume-format.json) 对照。

```sh
python3 tools/restore_format.py --profile ios-27.0.1-24A446 --os "$OS24" --systemos "$SYSTEMOS24"
python3 tools/restore_format.py --profile ios-26.5-23F77 --os "$OS23" --systemos "$SYSTEMOS23"
```

| 版本 | 卷 | 活动 APSB 块号 | 事务号 | 角色 | 不兼容特性 | 封印标志 |
| --- | --- | ---: | ---: | --- | --- | --- |
| 24A446 | OS | 65536 | 497 | 0x1 | 0x8 | 无 |
| 24A446 | SystemOS | 98195 | 15 | 0x0 | 0x28 | 有 |
| 23F77 | OS | 65539 | 465 | 0x1 | 0x8 | 无 |
| 23F77 | SystemOS | 103047 | 16 | 0x0 | 0x28 | 有 |

[Apple 的说明](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web)区分系统更新时准备签名系统卷和开机时验证封印。此处检查原始恢复卷上记录的格式位，无法据此判断设备安装阶段完成了哪些工作。

[本次构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52042992421)的布局来自同一份 `vfs_subr.c` 编译记录。已在 EDK II 和正式 ESP 上完成七次冷启动。该诊断内核仍有四处 Image4 接口未绑定。复验下表时使用本次构建的三个归档，在本页末尾的 Stage 6 命令附加 `--observe-buffers --observe-processes --observe-mounts --observe-queues --observe-publication`。第二轮另加 `--order reverse`，第三轮另加 `--guest-userdata`。

三轮 D93AP 24A446 均从 Mu、UniXNU 和 DarwinBoot 进入 XNU。下表只列格式字段中与卷组及封印相关的两位。[XNU 头文件](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/attr.h#L259-L266)给出了它们的含义。按 [getattrlist 的说明](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/man/man2/getattrlist.2#L1425-L1448)，仅在有效掩码包含相应位时才判断取值。

| 介质 | vfs_getattr 返回 | 有效掩码 | 返回位 | 属于卷组 | 已封印 | 原厂根认证 |
| --- | ---: | --- | --- | --- | --- | ---: |
| 双盘 | 0 | 0x03000000 | 0x00000000 | 否 | 否 | 80 |
| 反序双盘 | 0 | 0x03000000 | 0x00000000 | 否 | 否 | 80 |
| 单盘 SHNGROOT | 0 | 0x03000000 | 0x00000000 | 否 | 否 | 80 |

三次均核对 281 个卷内块，写入为零。`VFS_ROOT` 返回 0，根认证前后的两次挂载采样均未置 `MNT_SNAPSHOT`。每次都在根认证返回 80 后进入 panic。没有看到 `ignition_blob` 返回或 PID 1。

当前挂载的 OS 已向 XNU 明确报告未加入卷组且未封印，两项均有有效返回值。该结果和主机检查到的 OS 卷头一致。它只描述本轮根卷，不涵盖未挂载的 SystemOS，不能单凭此将 80 归因为某一项标志。23F77 只检查了原始恢复介质，没有相同的运行时观测。

## 2026-12-27 核对 APFS 活动检查点

[三次冷启动记录](../evidence/active-checkpoints.json)采用同一组 [51977619912 产物](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51977619912)。这是固定旧版本的对照，固件与内核使用 UniXNU `ef97191`，主机观察工具单独记录。对照目标是核实来宾实际读取的卷是否与主机选择的 APFS 事务一致。

此前主机从块零的容器超级块直接读取对象映射。按 [Apple File System Reference 第 26 页](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf#page=26)，块零提供检查点区的位置，当前事务要在该区域内选择。[检查器](../tools/apfs_checkpoint.py)按最新事务核对超级块、映射表、临时对象、容器对象映射及卷超级块的关联和 Fletcher 校验。只支持这批只读输入的连续环形区、单映射块和单条目对象映射。已固定的输入出现损坏或不支持的布局即报告错误，不执行恢复。

| 版本及来源 | OS 事务号与槽位 | SystemOS 事务号与槽位 | 观测范围 |
| --- | --- | --- | --- |
| iOS 26.5 · 23F77 | 465 @ 5 | 16 @ 9 | D93AP 离线读取。两份逻辑盘的 SHA-384 均匹配 Erase 和 Update |
| iOS 27.0.1 · 24A446 | 497 @ 3 | 15 @ 7 | D93AP 主机核对及 QEMU 双卷选根 |

四份原盘的块零与活动超级块都存在字节差异，事务号逐盘相同。两版的 OS 均未置 sealed 标志，SystemOS 均已置位，四卷快照计数均为零。只凭恢复介质结构不能判定安装后的签名状态，也不能据此确定认证失败的原因。

在下方复验命令上加 `--observe-processes --systemos-first --observe-ranges`，分别使用默认顺序、`--order reverse` 和 `--guest-userdata`。单盘模式可另指定 `--userdata-cache-parent`。每次使用新目录。主机将同一磁盘的 `nx_mount` 搜索结果与稳定索引配对，再核对根挂载所属容器。独立以 QEMU 读取范围覆盖每个窗口的 11 个元数据块，单盘读取先扣除窗口偏移。结果在 `inputs.json` 的 `apfs.checkpoint` 和 `result.json` 的 `checkpoint_reads`。空的 `missing` 只说明读请求覆盖这些块。

三次运行中 OS 和 SystemOS 各自的 11 个块均被读取，卷内读取范围摘要相同。双盘均读取 281 次。单盘增加一次 SHNGROOT 表头读取，打包文件前后摘要相同。三次均未写盘，原厂根认证返回 80，命令退出码为 1。没有观察到 `ignition_blob` 返回、PID 1 或 `launchd` 执行。这里验证了存储交接，Stage 6 仍未通过。

## 2026-12-26 运行结果

**当前止于 EAUTH 80。** [本次采样](../evidence/qemu-storage.json)关联[固件](https://github.com/Logic-Studio/uefi-madrid/actions/runs/51935112311)和[存储构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51938040297)。两端使用 UniXNU ef97191，内核为 XNU 12377.121.6，16 KiB，执行原厂 D93AP 组件。严格预链接仍缺四处 Image4 服务。本次只运行诊断集合，未命中未绑定报告点。

| 观测 | 结果 |
| --- | --- |
| 标准 ESP | 5 次独立冷启动通过。第 17 次时钟入口采样时 8 核可用，PPI 27，调度 tick 56。另一次启动观察到线程切换 |
| Mu 冷启动 | 同一运行内从 SEC、DXE、菜单和 DarwinBoot 到 EL1、Image4、AMFI、两份信任缓存和 IOFindBSDRoot。帧缓冲 1208 × 2624，每行 4864 字节 |
| 存储 | 两个已校验设备。281 个读取请求，281 个块通过验证，读取与完整性错误均为 0。软件 AES 自测和接口检查通过，硬件密钥使用计数为 0 |
| 选根与挂载 | 观察到导入根哈希和默认快照查找错误 2。按 OS UUID 选中 disk2s1，D93OS 只读挂载完成。挂载设备号与选根设备号均为 16777220。SystemOS 已接入，未证明后续挂载 |
| 根认证 | 审计参数为 80、1、16777220。第一项是 Apple 认证错误，第二项对应只读块策略判断，第三项为挂载设备。信任替代关闭，随即命中 rootvp 未通过认证的 panic |
| 后续 | 未命中 ignition_blob 入口或返回，未命中 load_init_program。无 launchd 或桌面证据 |

系统日志另见 /chosen/asmb 初始化失败、12 项 nonce 槽读取错误 2，以及只读介质上的 magazine 写入错误 30。本次没有重现旧双匹配实验的初始化错误 7。这些现象与缺少默认快照均不能单独证明 EAUTH 的原因。后续需要适用的真实 Image4 V2 服务及具备官方安装交接依据的启动卷，分别复验严格绑定与原生认证。

### XNU 实际接收的数据与原始返回

[第二轮现场观测](../evidence/root-handoff.json)用同一个新内核做三次独立冷启动。每次都重建虚拟机输入，随机种子不跨运行复用。两组双盘分别从 VirtIO 31 和 30 选根，各验证 281 块。OS 单盘从 31 选根，验证 199 块。每次均挂载同一 OS UUID，选根和挂载设备号在该次运行内相等。BSD 盘号随枚举顺序变化，不跨运行固定。

[只读探针](../tools/root_handoff.py)在 IOFindBSDRoot 核对启动参数里的设备树地址、长度和 [SecureDTInit 设置的 DTRootNode、DTSize、DTEnd](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/pexpert/gen/device_tree.c#L236-L245)。逐项比较启动前后设备树，唯一允许的变化是已消耗的 256 字节随机种子清零，以及TrustCache 和 RootPolicies 的内存映射。检查各区域在 512 MiB 窗口内且互不重叠，再按最多 2048 字节一组读完 94884 字节信任缓存和 127026304 字节只读策略。两者的 SHA-256 均与源文件一致，活动树内的原始 208 字节载荷与 IPSW 对应内容一致。不保存随机种子或访存原文。

探针从当前内核的函数边界定位 [bsd_init](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L947-L951) 到 [VNOP_IOCTL](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/vnode_if.h#L529) 的唯一直接调用。按 [fsctl.h](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/fsctl.h#L498) 和 [ioccom.h](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/ioccom.h#L84-L96) 核对命令 0x80046833。检查根 vnode、空数据、零标志与 vfs_context0。在下一条指令比对栈指针、根 vnode 和 W0。三次 W0 都为 80，与稍后的审计参数及全局值一致。错误已经出现在原生文件系统调用返回时。该结果排除了审计代码将零改记为 80，未确定 APFS 内部拒绝的唯一原因。

复验时使用下方命令，另选全新输出目录并分别增加 `--order reverse` 和 `--order os`。三个结果都应按现场返回值判断。系统只读传输不能代替原厂卷认证。

### 同一次冷启动中的卷发布与选根

在复验命令的 `stage6.py` 后增加 `--observe-publication`。该选项仅对本次 8 核 QEMU 的 16 KiB DEVELOPMENT 内核做只读观察。对照 [IOKit 的根设备选择](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/bsddev/IOKitBSDInit.cpp#L895-L1001) 和 [IOMediaBSDClient 的媒体属性](https://github.com/apple-oss-distributions/IOStorageFamily/blob/7edb88fbae296fb7c8ce2f64e115e116e566d51c/IOMediaBSDClient.cpp#L595-L598)，[观察工具](../tools/volume_publication.py)按同一对象核对 UUID 与 BSD Name 两次属性写入成功、registerService 入口和 getState 状态。按栈指针和返回地址关联写入结果。每次只单步当前停下的虚拟 CPU，检查返回线程号。工具核对当前构建的函数指令布局，遇到变化就停止采样。

[三次新冷启动](../evidence/volume-publication.json)按 IOFindBSDRoot 到 setRootMedia 的唯一直接调用采样服务对象、BSD 名称与设备号。到原厂根认证调用之前再读各服务的[状态位](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/IOKit/IOService.h#L75-L90)。随后核对已挂载的 OS 名称和根设备号。

| 接入顺序 | 选中 OS | SystemOS 在选根时 | SystemOS 在根认证调用前 | 原厂返回 |
| --- | --- | --- | --- | --- |
| OS、SystemOS | disk2s1 | 0x0a，尚未观察到 BSD 名称 | disk3s1，0x1e | 80 |
| SystemOS、OS | disk3s1 | disk2s1，0x1e | disk2s1，0x1e | 80 |
| 仅 OS | disk1s1 | 未接入 | 未接入 | 80 |

这两个时点的差别说明选根时其他服务可能还在匹配。0x1e 包含注册、匹配、首次发布、首次匹配四个位，未置失活位。两组双盘到认证前均已发布两个卷。盘号不固定，根 UUID 始终指向 OS。仅确认 D93OS 完成只读挂载。没有 SystemOS 完成 VFS 挂载的证据。模拟器使用两个独立的 VirtIO MMIO 端点，未验证手机上的 UFS、userdata 分区方案或写入路径。

### 主分支重建与 VirtIO 只读队列

使用 [main 构建 51942033399](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51942033399) 的 kernel、reference 和 package，按下方步骤在新目录重新组装。采样命令为 `stage6.py` 配合 `--observe-publication --observe-queues`，分别运行默认双盘、`--order reverse` 和 `--order os`。构建来自 a79ed3b，上游仍为 ef97191。主分支[独立复验记录](../evidence/virtio-queues.json)含三个归档、诊断集合、严格报告、标准 ESP 测试和各次启动日志的摘要。

标准 ESP 五次冷启动通过。在第 17 次时钟入口停下时，八个 CPU 可用，中断号 27，累计定时器中断 19 次，调度计数 66。另一次启动核对不同线程的上下文切换。严格报告仍有四个 Image4 缺项。

[队列观察工具](../tools/virtio_queues.py)通过临时回环套接字接收 QEMU 发起的 QMP 连接，在内核调试断点停机时查询 [VirtIO](https://github.com/qemu/qemu/blob/master/qapi/virtio.json) 和[块设备计数](https://github.com/qemu/qemu/blob/master/qapi/block-core.json)。按设备路径关联队列、原始镜像长度与后端节点名。检查只读协商、版本 1、[驱动配置的队列深度](https://github.com/UniXNU/VirtioMmioBlock/blob/4e1013eb8c45077b57f8d38d61b389fe899ea1c3/NativeVirtioBlock.cpp#L61)及提交和完成计数。QEMU 11.2.0 支持本次使用的实验性查询。缺少相应接口时本项检查失败。默认运行不开 QMP。

| 虚拟设备 | 队列 | 已提交和已完成 | 后端读取字节 | 在途、写入、丢弃 |
| --- | --- | --- | --- | --- |
| OS | 0，深度 8 | 199 | 815104 | 均为 0 |
| SystemOS | 0，深度 8 | 82 | 335872 | 均为 0 |

两次双盘启动交换接入顺序，读数按卷保持一致。单盘只有 OS。三次读取总数分别为 281、281、199，均与 XNU 读取请求及完整性检查计数一致。三次原厂认证都拒绝，退出码 1。未观察到 ignition_blob 返回或 launchd 启动。VirtIO MMIO 环形队列没有物理 UFS 的链路档位，SM8975 的链路速率和硬件命令队列仍待验证。

### D93AP 原厂清单与双卷身份

[手机 OS 配置](../os-profiles/ios-27.0.1-24A446/profile.toml)沿用 UniXNU [同版本配置的字段](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/profiles/os/ipados-27.0.1-24A446/profile.toml)，所有值来自 iPhone17,1。配置列出两个磁盘窗口、两个 APFS 卷的 UUID、原始镜像 SHA-256 及 `payload.adt.root_match_volume_uuid`。上游 [ADT 生成器](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/unixnu/devicetree.py#L386-L390) 与 QEMU 均按同一 OS UUID 选根。未配置手机 GPT 起止扇区，不能据此构建手机分区镜像。

[本次核对](../evidence/d93-root-profile.json)区分三层输入。先执行 `python3 tools/check_inputs.py --upstream "$UP" --ipsw "$IPSW"`。工具检查整包 SHA-256、四个启动成员及两个原始 .aea 成员的 SHA-256，两个大成员通过 ZIP 流检查。再按下方步骤运行 Stage 6，两份 [raw 整盘逻辑字节](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/unixnu/udif.py#L1-L8)同时检查 SHA-256 与 SHA-384。

| 组件 | raw 字节数 | Erase 身份 Digest | Upgrade 身份 Digest |
| --- | --- | --- | --- |
| OS | 10236198912 | 相符 | 相符 |
| Cryptex1,SystemOS | 6023020544 | 相符 | 相符 |

在这两项 24A446 组件上，BuildManifest 的 SHA-384 对应完整 raw 字节。对 .aea 封装文件计算 SHA-384 得不到同一值。此结论限于这两个成员。卷与清单相符只能证明输入一致性。[Apple 的签名系统卷](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web)还要求核验签名密封值。以 a79ed3b 构建的存储集合重新启动，选中 disk3s1，读取计数为 199 和 82。原厂根认证仍返回 80。

### 官方 userdata 封装与 QEMU 窗口对照

在下方 `stage6.py` 命令增加 `--packed-userdata --observe-publication`，另选新目录再加 `--order reverse`。默认路径继续直连两个 raw 文件。启用封装后，[主机工具](../tools/packed_userdata.py)先核对原始卷，再调用 [UniXNU 的 userdata.build](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/unixnu/userdata.py#L95-L186) 进行预检和正式构建。沿用[官方双窗口格式](https://unixnu.com/concepts/userdata)，容量仅在内存中按临时文件长度计算，起点为文件字节 0。未配置手机 GPT。

系统临时目录需要超过 16260268032 字节可用空间。建议将输出目录与两个 raw 文件放在同一文件系统，便于临时缓存使用硬链接。无法创建硬链接时需要额外的副本空间。启动前检查完整 4096 字节头、保留区、对齐填充、两个磁盘窗口及整文件摘要。QEMU 使用 [raw 的 offset 和 size](https://github.com/qemu/qemu/blob/master/qapi/block-core.json#L4563-L4583) 只读映射同一文件，自动启用 QMP 检查活动文件、偏移、长度和读写计数。关机后重新计算整文件摘要，临时容器与缓存随即清理。

[三次冷启动记录](../evidence/packed-userdata.json)使用同一份 a79ed3b 存储内核、Mu 固件与 D93AP 根 UUID。两份独立构建的 SHNGROOT v1 镜像摘要相同，OS 和 SystemOS 分别起于字节 1048576 和 10237247488。

| 接入 | 实际选中 OS | OS / SystemOS 读取 | 已验证块 | 写入与丢弃 | 原厂根认证 |
| --- | --- | --- | --- | --- | --- |
| 独立 raw 文件 | disk3s1 | 199 / 82 | 281 | 0 | 80 |
| 同一容器，OS 在前 | disk3s1 | 199 / 82 | 281 | 0 | 80 |
| 同一容器，SystemOS 在前 | disk2s1 | 199 / 82 | 281 | 0 | 80 |

窗口由主机映射，来宾仍通过两个 VirtIO MMIO 端点读取。此对照验证封装与窗口内容，未验证来宾解析 SHNGROOT、手机 UFS 或安装授权。三次命令均退出 1。原厂认证继续生效，未到达 ignition_blob 和 launchd。

### SystemOS 优先发布

换盘序无法保证卷的发布顺序。使用 a79ed3b 构建，在 IOFindBSDRoot 至根认证的区间内跟踪两个块设备的首读、registerService 入口及两次 UUID 属性写入入口。两种接盘顺序下第 2 次读取时均已调用两个块设备的注册函数，第一次写 UUID 时已读取 177 或 178 次。

小米 17 Pro Max 的 [popsicle 组件分工](https://github.com/melvincarroz/ios-hyper/blob/56d2293cc3137c549457c3d5816d9dd6e5d043b4/darwin/tools/unpack.sh#L4-L6)对应不同的系统版本和机型。此次取用 sheng 的[发布顺序](https://github.com/UniXNU/ShengUfs/blob/d9cdb02ce0f9a601224612cbbc791dc71c101801/RootPublication.h#L9-L71)与[线程分工](https://github.com/UniXNU/ShengUfs/blob/d9cdb02ce0f9a601224612cbbc791dc71c101801/NativeUfs.cpp#L3277-L3305)，在 Madrid 的 QEMU 专用存储组件实现。两份原始读策略和原厂根认证保持不变。

使用[同一次构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51950780811)的开发内核、菜单与 RELEASE-LTO 参考，按下方复验步骤生成集合和 ESP。默认保留两块盘各自匹配的方式。另运行 `stage6.py` 增加 `--systemos-first`，再分别追加 `--order reverse` 和 `--order os`，每次使用新输出目录。顺序实验自动启用发布跟踪和 QMP 观察。

启动线程继续加载 APFS，另一个线程最多等待 30 秒。它按 SystemOS UUID 查找唯一的 IOMedia，检查活跃和已匹配状态，沿 IOService 父链核对 NativeVirtioBlock、平台设备的 reg 和 compatible，再允许 OS 驱动启动。观察端另查服务实例、注册、首读摘要、容量和 MMIO 地址。仅有 OS 的缺盘对照将 SystemOS 指向未接盘的槽位。

[观测记录](../evidence/systemos-first.json)关联开发内核提交 `9661f07`、上游版本、归档及每次启动的日志摘要。与原 a79ed3b 构建对照，存储归档中 11 个目标文件仅 MadridQemuStorage.o 发生变化。5 次 ESP 冷启动通过。两次顺序实验从同一 Mu 固件启动，盘序相反。

| 事件 | OS 在槽 31 | OS 在槽 30 |
| --- | --- | --- |
| SystemOS 首读 | 槽 30，第 1 块 | 槽 31，第 1 块 |
| SystemOS 匹配成功 | 状态 0x1e，82 块 | 状态 0x1e，82 块 |
| OS 驱动进入 start | 累计 82 块 | 累计 82 块 |
| OS 首读 | 第 83 块 | 第 83 块 |
| OS 挂载后原厂认证 | 80 | 80 |

观测从 IOFindBSDRoot 开始。两次均未捕获 SystemOS 驱动的入口。对每次启动中两个卷的首读分别核对 `NativeVirtioBlock::start` 中唯一的直接调用与现场返回地址，记录实际块设备。OS 的驱动入口必须在 SystemOS 匹配成功之后命中。两次按 UUID 分别确认 SystemOS 为 disk1s1，OS 为 disk3s1，仅确认 OS 的文件系统挂载。

并发对照的 SystemOS 为 disk2s1。三组均读取 OS 199 次和 SystemOS 82 次，281 块全部验证通过，QMP 无写入和丢弃。三组实际根卷 ioctl 均返回 80，未到达 ignition_blob 或 launchd。调整发布次序未能改变恢复卷的原厂认证结果。仅接 OS 的对照在 SystemOS 等待超时后返回发布错误 2，未观察到 OS 驱动入口、已验证块或根认证调用。四次命令都退出 1。

### 发布观测与根查找的先后关系

首次同时启用进程采样与 SystemOS 优先发布时，主机在 IOFindBSDRoot 取得 PID 0 后因驱动顺序不符中止。当时无发布事件，也没有根认证结果。不能据此认定来宾选根失败，或推断首个块已读完。

[UEFI 观测器](https://github.com/Logic-Studio/uefi-madrid/pull/14)完成提供方登记后，将运行控制交给 [Madrid 的发布观测器](../tools/volume_publication.py)。后者从存储入口开始记录两个驱动的 start 及首次读取，在真实的 IOFindBSDRoot 停点交回控制。主机重新核对 PC、寄存器和断点集合，复用同一次停点采集进程。遇到 panic 或未绑定调用时保留原有停机行为。此变更只涉及主机工具。

复验使用 [构建 51971178845](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51971178845) 和含上述回调的 uefi-madrid。为下方 stage6.py 命令追加 `--systemos-first --observe-processes --observe-ranges`，分别配合 `--order both` 和 `--order reverse` 各运行两次，每次另设输出目录。

[四次冷启动](../evidence/pre-root.json)均在 IOFindBSDRoot 前看到首个驱动入口，此时已校验的设备数与块数仍为零。每次只交接一次根查找。SystemOS 在第 82 次读后就绪，OS 在第 83 次读时首次出现。两卷共 281 个块的范围摘要与单盘对照相符。原始认证均返回 80，未见 PID 1、ignition_blob 返回或 launchd，命令退出码均为 1。首个块在根查找前读完的情况只由主机测试覆盖。

### 分区镜像在来宾内拆分

[上游 Stage 6](https://unixnu.com/porting/bring-up#stage-6-storage-and-root)要求存储路径发布 OS、SystemOS 并由 XNU 匹配根卷。小米 17 Pro Max 参考项目当前仍使用 [iPhone12,1 24A437](https://github.com/melvincarroz/ios-hyper/blob/fe8b5d11508000c2bf35a5e314146ced9461028a/ios-hyper-build.sh#L91-L97)。Madrid 沿用 iPhone17,1 的 24A446 原始双卷，参考 sheng 的 [窗口范围](https://github.com/UniXNU/ShengUfs/blob/d9cdb02ce0f9a601224612cbbc791dc71c101801/RootLayout.h#L160-L211)、[读地址换算](https://github.com/UniXNU/ShengUfs/blob/d9cdb02ce0f9a601224612cbbc791dc71c101801/RootWindowRead.h#L3-L55)和[发布顺序](https://github.com/UniXNU/ShengUfs/blob/d9cdb02ce0f9a601224612cbbc791dc71c101801/RootPublication.h#L9-L71)。QEMU 只模拟一份只读分区镜像。没有提供整盘 GPT、UFS 链路或 Data 卷。

#### 单个 VirtIO 设备

1. 主机使用 UniXNU 的 `userdata.build`，把两份原始卷封入同一份 SHNGROOT v1 临时文件。将整份文件挂给一个只读 VirtIO MMIO 端点，不传窗口偏移。QMP 回读文件路径、大小、只读状态、队列索引和 I/O 计数。
2. [设备层编译脚本](../tools/qemu_storage/window_pins.py)比对上游驱动摘要，在临时副本中扩展传输层。校验上游队列协商、原有[逐卷策略及读校验](https://github.com/UniXNU/VirtioMmioBlock/blob/4e1013eb8c45077b57f8d38d61b389fe899ea1c3/NativeVirtioBlock.cpp#L374-L446)与异步 I/O 代码保持原样。构建完成后保留原始上游工作树。
3. [来宾驱动](../tools/qemu_storage/MadridVirtioWindows.inc)将第一个 4 KiB 块复制到本地缓冲，检查头部摘要、容量、对齐、保留字节、卷名和长度。[地址转换](../tools/qemu_storage/MadridRootLayout.h)逐次检查请求不能越过窗口末端。容器队列由驱动内部持有，两个只读卷各自拥有校验缓冲。只在物理读取前加窗口偏移，策略继续使用卷内相对块号。
4. 每个卷在发布前对应一份独立的签名读策略，核对容量、UUID 并读取首扇区。先等 SystemOS 的 IOMedia 匹配，再发布 OS。封装头不属于任何 APFS 卷，单计一次读取。块读取校验和 Apple 根卷认证分别记录。

#### 复验方法

使用[同一构建的三个归档](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51959572703)按文末步骤生成集合并做五次 ESP 冷启动。运行前核对下述两个目录所在卷的可用空间。对照组为文末的 Stage 6 命令加上 `--systemos-first --observe-publication --observe-queues`，实验组只加 `--guest-userdata`，两次输出到新目录。后者自动开启上述观测并要求原始窗口顺序，与 `--packed-userdata` 互斥。读取 `chain.json` 中的 `serial`、`queues`、`container` 和 `root_ioctl`，并比对 `result.json` 中的整盘摘要。只使用普通文件。

容器在 Python 的临时目录中创建，大小为 16,260,268,032 字节。原始磁盘文件的输入缓存默认位于 `--out` 下。若无法创建硬链接，例如输入与输出跨卷，主机还需复制原始 OS 和 SystemOS，共 16,259,219,456 字节。两者共用文件系统时需同时容纳容器与这两份副本。在 Windows 上可只为本次进程指定另一块本地盘的 `TMPDIR`、`TEMP` 和 `TMP`，保留普通输出目录作为输入缓存。首次空间不足的组装没有产生来宾证据，复验须另选新输出目录。

在 `--guest-userdata` 或 `--packed-userdata` 下，可追加 `--userdata-cache-parent "$CACHE_PARENT"`。将其指向与原始磁盘文件同卷的现有本地目录。工具只在该目录下创建独立的临时子目录。优先建立硬链接，每份需要复制的文件按实际大小计入预算。容器和缓存同卷时预先相加，跨卷时分别检查。不足时在复制大文件前退出。预检不预留磁盘空间，ESP、日志和并发任务还需要余量。运行后可在 `inputs.json` 的 `packed.input_cache` 中核对链接方式、复制量和临时盘需求。

[单盘复跑](../evidence/userdata-cache.json)使用[原来的内核和双卷](../evidence/launchd-exec.json)，参数为 `--guest-userdata --observe-publication --observe-queues --observe-ranges --observe-processes --userdata-cache-parent "$CACHE_PARENT"`。本次在原件所在卷建立了两个临时硬链接，复制了 0 字节，另一卷只需分配一份容器。退出后临时缓存已回收，原件的文件标识、修改时间、链接数、大小和 SHA-256 均与运行前一致。整盘摘要和卷内读取范围与此前单盘结果一致。来宾完成 282 次只读请求，其中一次读取容器头，根认证返回 80，未观察到 PID 1、ignition_blob 返回或 launchd 执行。

在支持 `virtio_blk_handle_read` 的 QEMU 上可为每组追加 `--observe-ranges`。从临时事件日志读取扇区和长度，以 512 字节为单位。只有 SystemOS 匹配后才能启动 OS，据此识别两块独立设备。单设备先单独核对封装头请求，按窗口范围分类并扣除偏移。两组均核对首次读取位置和每卷的读次数、字节数。将所有卷内 (起始字节, 字节数) 保留重复项后按数值排序，每对用两个小端 64 位数编码。对每个卷分别计算 SHA-256，记录于 `result.json`。不保留 QEMU 主机对象地址。此比较不要求并发读取顺序一致。

#### 读范围及根认证

[实测记录](../evidence/guest-userdata.json)的内核源自 6bd1bc6。与前一版相比，11 个对象中仅 MadridQemuStorage.o 和 NativeVirtioBlock.late.o 变化。严格预链接仍有四个 Image4 缺项。上游诊断集合五次 ESP 冷启动均成功。Mu 下使用同一份集合对照，每组先采集一次，再跟踪一次读范围。

| 项目 | 单端点 | 双端点对照 |
| --- | ---: | ---: |
| 封装头读取次数 | 1 | 0 |
| SystemOS 读取次数 / 不同范围数 | 82 / 70 | 82 / 70 |
| OS 读取次数 / 不同范围数 | 199 / 98 | 199 / 98 |
| 已验证的 4 KiB 卷数据块 | 281 | 281 |
| 写入、丢弃、完整性失败 | 0 | 0 |
| 原厂根认证返回值 | 80 | 80 |

每个卷的读范围摘要及首扇区摘要在两种布局间均相同。单端点的容量和两项偏移与官方容器一致，前后整盘摘要相同。SystemOS 在第 82 块后匹配，OS 首读为第 83 块。两次完整实验和两次范围复验均达到 OS 挂载，随后在原厂认证处停止。所有启动均保持 owner 根信任关闭，没有到达 ignition_blob 或 launchd，Stage 6 命令退出 1。

另用同一份单端点 FAT 进行两次负向测试。保留原封装头 4096 字节作为独立只读普通文件，头部声明的容量仍为完整分区长度。第一次在 IOFindBSDRoot 读到驱动错误 9。第二次直接观察到 SystemOS 发布检查点收到空对象、槽 31 和错误 9，QEMU 仅收到扇区 0 起的 8 个扇区请求。两次均未通过头部检查，启动的已验证卷数为 0。这个驱动错误码与 Apple 根认证的 errno 分开记录。

### D93AP 的 launchd 文件与用户态观测

[原厂介质清单](../evidence/launchd-media.json)与[同链启动记录](../evidence/launchd-stop.json)分别回答两个问题。原厂文件与直接依赖可读取。当前启动在创建 init 进程前就被原厂根认证拒绝。

| 观测项 | 结果 |
| --- | --- |
| OS | SystemVersion.plist 确认 27.0.1、24A446。/sbin/launchd 为 639,376 字节的 arm64e 可执行文件，LC_MAIN 偏移 0x18458。/usr/lib/dyld 为 1,447,088 字节，LC_UNIXTHREAD 入口相对文本段偏移 0x5a90 |
| SystemOS | 共享缓存索引有 4,697 条记录。按 UUID、文件范围和基址核对 77 个子缓存，共 5,954,256,896 字节。launchd 的七个必要依赖和三个弱依赖均映射到可执行区域内的 arm64e 动态库头 |
| QEMU | 复用 [51950780811](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51950780811) 的 SystemOS 优先构建。两盘共读取并校验 281 块。D93OS 挂载后原厂 ioctl 返回 80，审计处 `initproc` 为空，随后 panic。没有调用 ignition_blob 或进入用户态 |

[离线工具](../tools/launchd_media.py)先核对两份原始磁盘的整盘 SHA-256。通过 [7-Zip 26.06](https://github.com/ip7z/7zip/releases/tag/26.06) 的 APFS 读取器把所需文件送入内存。最后一个子缓存使用 [14 型资源分叉](https://github.com/sgan81/apfs-fuse/blob/66b86bd525e8cb90f9012543be89b1f092b75cf3/ApfsLib/Decmpfs.cpp#L207-L258)。按区间读取 10,350 块，以 [libzbitmap 2fcb080](https://github.com/eafer/libzbitmap/blob/2fcb0809f5879697c6f97df8058e9f7b1df96e0d/libzbitmap.c#L388-L443) 核对每个解压长度。调用本机可信的工具和动态库，不挂载卷或落盘原厂可执行文件。

使用 [XnuPrelink 的 Image 读取器](https://github.com/UniXNU/XnuPrelink/blob/0ac4483f0ae82dda136c6fb831e43ddeb7924c30/kc_image.py#L10-L50)解析原始 arm64e Mach-O，缓存布局依据 [Apple dyld_cache_format.h](https://github.com/apple-oss-distributions/dyld/blob/fd8d0c4d52320ebf64db34f3cb280310d905c5ae/include/mach-o/dyld_cache_format.h#L94-L102)。在本地主机另用 libfsapfs 20261030 比较 OS 中三个文件，文件摘要一致。此版本未能列出 SystemOS 根目录，SystemOS 数据来自 7-Zip。这里没有验证间接依赖、运行时装载或 Apple 卷授权。

```sh
python3 tools/launchd_media.py --upstream "$UP" --os "$OS_RAW" --systemos "$SYSTEMOS_RAW" \
  --sevenzip "$SEVENZIP" --libzbitmap "$LIBZBITMAP"
```

[只读观测器](../tools/launchd_trace.py)沿用 [UniXNU 的 dyld 栈与首指令检查](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/qemu-entry/gdb-stop.py#L842-L872)。`load_init_program` 的进程参数须匹配内核通过 proc_find(1) 与 current_proc() 确认的进程。只核对 [XNU 登记的 initproc](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L1184-L1189) 是否为空。跟踪 `thread_setentrypoint` 的实际入口及 dyld 栈上的主程序头，在 EL0 命中该映像的 LC_MAIN 和下一条指令，并与原始文件的头部及入口摘要匹配。程序不改写寄存器、客体内存或认证返回值。这条正向分支只有主机协议测试，尚无原厂 launchd 在 EL0 执行的记录。

[原厂服务与 PID 1 复验](userland.md)单独核对程序、直接依赖和 4 KiB 代码槽。使用带进程布局的内核构建时可加 `--observe-processes`，在同次 QEMU 运行中核对实际 BSD 进程表。

### D93AP 解压器注册状态

[同次启动记录](../evidence/compression.json)包含当前镜像中三个文件的 `com.apple.decmpfs` 属性头和两种类型的内核登记结果。只保存属性头的类型、逻辑长度和 SHA-256。OS 上用 pyfsapfs 20261030 以只读方式读取属性头，7-Zip 26.06 也将这两个文件列为 ZLIB-rsrc。SystemOS 上用前节的 7-Zip 流读取方法。每个头按小端 `<4sIQ` 解释，前四字节均为 `fpmc`。

| 所在卷 | 文件 | 类型 | 解压后字节数 |
| --- | --- | ---: | ---: |
| OS | /sbin/launchd | 4 | 639376 |
| OS | /usr/lib/dyld | 4 | 1447088 |
| SystemOS | dyld_shared_cache_arm64e.77.dyldlinkedit | 14 | 678281216 |

按“SystemOS 优先发布”一节为 Stage 6 命令追加 `--observe-queues --observe-publication --systemos-first` 后冷启动，检查 `chain.json` 的 `compression` 字段。参照[上游固定注册表检查](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/check-owner-root-compression-checkpoints.py#L62-L74)与 [XNU 注册表定义](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/sys/decmpfs.h#L263-L275)，在原厂根认证返回后、进入 panic 前只读采样。16 KiB 来宾的第 4 和第 14 项指向原厂 AppleFSCompressionTypeZlib 同一份版本 3 注册表。两个 `fetch` 字段均非空。针对集合重定位记录指向的入口，只读比对的 32 字节均与集合相符。观测器不解引用运行时函数指针。

这里确认了登记状态。没有观测到这些文件在来宾中完成解压，也未验证回调执行。原厂根认证返回 80，尚未进入 ignition_blob 或 launchd。没有对来宾执行写入。

### 历史集合对照

单独使用 4a9aab7 时期的存储内核验证传输行为。相同的 FAT32 载荷分别连接双盘、逆序双盘、仅 OS，均在挂载后返回 80。另保留相同内核和随机种子，仅将 chosen 下的 229 字节恢复封装改为 208 字节原始载荷，两次均验证 281 个块并返回 80。以上排除了仅靠盘序、盘数或封装变化解决该故障的假设。当前主结果始终来自新构建及 208 字节载荷。

## 依据与范围

1. 先按[小米 17 Pro Max 的取证顺序](roadmap.md#参考顺序)核对板型与固件。popsicle 的[构建输入](https://github.com/melvincarroz/ios-hyper/blob/30d6f72aa83790ac41a1b8dccc9be12de233af64/ios-hyper-build.sh#L94-L96)是 iPhone12,1 的 24A437。Madrid 继续使用 iPhone17,1 的 D93AP 24A446。静态 D93AP 树提供 `iPhone17,1` 和 `D93`，其 chosen 下的板号为零占位。启动树的板号 12 取自两个正常安装身份的 ApBoardID。虚拟机兼容串、GIC、时钟、中断、内存和 MMIO 由 [QEMU virt](https://unixnu.com/reference/qemu) 提供。
2. 再对照 [sheng 历史启动记录](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/reports/ipados27-startup-repair-2026-11-02.md#L7-L35)和[只读策略装载器](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/package/SourceRootPolicies.cpp)。仅使用已核对内容摘要的装载器。该板[正式配置](https://github.com/UniXNU/UniXNU-sheng/blob/v1.0.0/configs/sheng_ipados27_defconfig#L14-L15)采用自己的信任规则。Madrid 的根认证结论只取 Apple 原始返回值。保持 `XNU_OWNER_ROOT_AUDIT=1` 和 `XNU_OWNER_ROOT_TRUST=0`。
3. [本板运行配置](../tools/qemu_storage/build.py)在仓库外复制一份 madrid_defconfig，按[上游 arm64e 源码存储方案](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/build-sheng-source-storage.py)推迟类注册。上游 [VirtioMmioBlock](https://unixnu.com/drivers/virtio-mmio-block) 与 SoftwareAES 复用内核实际编译参数。核对 190 个方法槽、25 个重写方法、原版 IOCryptoAcceleratorFamily 和 IOStorageFamily 的类布局。只对 QEMU virt、DEVELOPMENT 或 DEBUG 内核、显式开启的两项参数启动驱动。UFS 没有接入。仅读取两份签名策略声明的窗口，驱动启动、已验证设备数、读取、错误和算法自测分别取证。
4. [Mu 的同次开机验证](https://github.com/Logic-Studio/uefi-madrid/blob/caa5b8769e6a4463c8ccd80f672d825676923289/tools/xnu_chain.py)检查 SEC、DXE、两路 GOP、菜单、DarwinBoot、EL1、内核控制台、三个接口注册和信任缓存初始化，抵达 IOFindBSDRoot 后由[存储探针](../tools/root_trace.py)接续。启动菜单与 DarwinBoot 已在固件卷中，FAT32 不重复加载 EFI 驱动。两个 raw 后端和底层文件都设为只读。启动树从同一台 virt 的 FDT 生成，OS 通过 IOMedia UUID 选根。

## 原厂输入与验收条件

[介质检查](../tools/root_media.py)从本地整包重新核对 SHA-256、D93AP 的正常抹除和升级清单、组件名、IM4P 类型与 SHA-384。SPTM 和 TXM 只查元数据及摘要，不执行。OS 的 isys 与 SystemOS 的 cssy 是不同文件，msys 是单独的规范元数据。依据 [elden 的交接记录](https://github.com/TAY0123/UNIXNU_elden/blob/fdd0265b75040bbf764b839bc96e90431b6a5b0b/docs/ROOT-MOUNT-AUTHBLOB-20261107.md#L8-L17)，使用[上游解包函数](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/unixnu/ipsw.py#L373-L385)从已核验的 229 字节 isys 中取出原始 208 字节作为 `/chosen/system-volume-auth-blob`。没有把恢复组件当作已安装系统的授权清单。

按 [Apple APFS 规范](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)从 NXSB 经容器对象映射读取活动卷超级块。解析器限定于这两份摘要、单卷和单条叶记录，拒绝不匹配的 UUID、事务、长度和块号。

| 卷 | 原始字节数 | 事务 | 角色 | 封印标志 | 快照数 | 完整性对象 |
| --- | ---: | ---: | ---: | --- | ---: | ---: |
| OS | 10236198912 | 497 | 0x1 | 无 | 0 | 0 |
| SystemOS | 6023020544 | 15 | 0x0 | 有 | 0 | 1293 |

[Apple 的签名系统卷说明](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web)区分安装时的卷准备和启动时的封印验证。以上只描述恢复镜像。磁盘数据校验、APFS 挂载和 XNU 根认证分别判定。核对[原生 FSIOC_KERNEL_ROOTAUTH](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/bsd/kern/bsd_init.c#L947-L951)之后[上游审计检查点](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/patches/xnu-12377/offline-owner-root-binding-audit.patch#L12-L33)的 x0、x1、x2、原始错误码、只读状态和实际设备号。只有原始错误码为零才记录 Apple 根认证通过。遇到认证失败，工具保留记录并非零退出。

`ignition_blob` 必须观察到 AppleImage4 中具名 sysctl 的入口与对应返回地址，且返回值为零。只看到 `load_init_program` 不足以证明 launchd 进入用户态。后者需要独立的 PID 1、可执行文件和 EL0 入口证据。

## 存储链接的复核

1. 用独立 XnuPrelink 副本生成第一份映射及 before-storage.json。保留当前上游已经识别的目标。安装时仅复制到仓库外，不修改上游工作树。
2. [存储导入检查](../tools/apfs_imports.py)复核 Madrid 归档 c147e8f 的存储识别方法。对照同版本手机和平板原厂指针槽、邻居、函数边界、被调函数、原生导出与 RELEASE 参考。APFS 同步时钟的两处引用需要直接指向对象。看门狗需要回调指针的地址。拒绝多一级间接访问以及不兼容的锁辅助函数。
3. 重新计算全部映射并比较保留扩展中的指针。对九个位置逐项确认属性和新目标，同时核对两个读写锁入口，拒绝更改其他已保留的导入。比对原厂 IOStorageFamily 的五条、APFS 的七条及 AppleImage4 的一条匹配规则。[上游 24A446 profile](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/profiles/os/ipados-27.0.1-24A446/profile.toml)显式指定 AppleImage4。Image4 保留为依赖，V2 接口仍须实际注册。
4. D93AP 和 J820AP 的四个 Image4 指针均位于 __DATA_CONST 的偏移 0x3140 至 0x3158。上游 [xuanyuan 的审计](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/docs/devices/xuanyuan.md#L371-L376)指出同版本的四个 J820AP 入口需要 TXM。[主线 KPI](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/patches/xnu-12377/darwin26-kpi.patch#L438-L458)可登记 V2 接口。当前 BCM2837 构建未提供兼容监控服务。即使一次运行未调用报告点，严格预链接仍然失败。

## 公开上游核查

截至 2026-12-26，优先核对的 popsicle 和 sheng 之外，相同 D93AP 版本的 [shennong PR 102 实际记录](https://github.com/YX2748198202-lab/UniXNU-shennong/blob/37fad16328809f6ea2efd2335ac495514e3418b/porting.toml#L7-L24)仍有四处 Image4 V2 缺项。[XnuPrelink 的近期改动](https://github.com/UniXNU/XnuPrelink/commit/0ac4483f0ae82dda136c6fb831e43ddeb7924c30)增加 V57AP 符号资料。[DarwinBoot 输入清单](https://github.com/UniXNU/DarwinBoot/blob/28bf7aead2e1aa5db8433c58db5d3c9bad8bc71d/DarwinBootPkg/Driver/DarwinBoot.c#L1072-L1157)没有独立的原厂安装卷个性化交接入口。[上游问题 423](https://github.com/UniXNU/UniXNU/issues/423)也报告挂根认证错误 80，设备不同，不能据此归为同一根因。所查公开资料尚未提供兼容的真实服务或同版原生根认证成功记录。

## 复验

使用 [Stage 5](stage5.md) 所述主机工具，加上 mtools 和相邻的 uefi-madrid。所有输出路径都必须是新目录。禁止提供块设备。准备同次 [16 KiB 存储构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51938040297)的 madrid-storage-kernel、madrid-storage-package、madrid-storage-reference 三个归档，分别解至工作区外层的 kernel、package、reference。Mu FD 和 madrid-xnu.dtb 及其 versions.json 放在 bundle。对照 GitHub 的归档摘要，检出完全相同的上游及 XnuPrelink。所有原厂文件和生成物均留在本地。

[只读策略归档](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51720148169)编号 17823885469，GitHub 报告于 2027-01-01 04:01:20 UTC 到期。工作流需要该归档。离线复验可使用已保存的原始 ZIP。下列命令从设备仓库运行，`$WORK`、`$UP`、`$MU` 为绝对目录。前两份原厂集合分别用于链接和比对。OS 与 SystemOS 使用已合法取得的对应只读原始镜像，参数不得互换。

```sh
python3 tools/qemu_storage/policy.py "$WORK/17823885469.zip" "$WORK/policy"
python3 tools/collection.py --storage --report-unmapped --upstream "$UP" \
  --kernel "$WORK/kernel" --package "$WORK/package" --phone "$D93AP" --tablet "$J820AP" \
  --reference "$WORK/reference/mach.release.bcm2837.unstripped.noctf" --out "$WORK/collection"
python3 tools/stage5.py --extended --upstream "$UP" --firmware "$EDK2" --ipsw "$IPSW" \
  --kernel "$WORK/kernel" --package "$WORK/package" --collection "$WORK/collection" --out "$WORK/esp-run"
python3 tools/stage6.py --uefi "$MU" --bundle "$WORK/bundle" --upstream "$UP" \
  --kernel "$WORK/kernel" --package "$WORK/package" --collection "$WORK/collection" \
  --run "$WORK/esp-run" --ipsw "$IPSW" --os "$OS_RAW" --systemos "$SYSTEMOS_RAW" \
  --policy "$WORK/policy" --out "$WORK/mu-run"
```

补齐可核对的存储导入后，严格预链接记录 strict.json。去掉 `--report-unmapped` 可单独执行严格检查。诊断模式只允许四个已审查的原厂 Image4 位置，发生调用即停机。工具分别核对 D93AP 和 J820AP 中的八个指针、输出集合的四个目标及其指针属性。新增任何缺项都停止组装。检查 inputs.json、chain.json、result.json 和 storage.log。不要将包含原始载荷、地址布局和运行时数据的工作目录提交到仓库。
