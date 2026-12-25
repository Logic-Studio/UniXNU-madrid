# v0.5.8 内核日志、调度与绑定

本轮沿用 iPhone17,1（D93AP）iOS 27.0.1 24A446，XNU 12377.121.6，XnuPrelink 0ac4483。UniXNU 对照组使用 3f02e34，首组 4 KiB 候选使用 [5bb9d48](https://github.com/UniXNU/UniXNU/commit/5bb9d48032176c21a7c6e6d5defbe60c5dec9b66)，两者仅有 macOS 音乐桥接测试差异。设备型号写入模拟 ADT 的 model。compatible 仍为 linux,dummy-virt，CPU、GICv3 和内存均来自 QEMU virt。实验没有使用 Madrid 手机或写入任何设备分区。

## 24A446 双系统卷启动

当前路径按[上游 VerifiedRoot](https://unixnu.com/drivers/verified-root)准备 OS 和 Cryptex1,SystemOS。[macOS 作业 51717558482](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51717558482)从整包摘要固定的 iPhone17,1 固件取得两个卷。只读附加后只选择本次设备对应的 APFS 卷，沿用上游 `disk_blocks`、`make-root-policies.py` 和 VerifiedRoot。原始卷的 SHA-256 与 UUID 写入手机 profile，未指定 Madrid 实机分区。两份策略共用本次构建的验证锚。

| 24A446 原始卷 | APFS UUID | 已验证的 4096 字节块 |
| --- | --- | ---: |
| OS | C3A4D926-411E-4365-9855-1B66A5CE0263 | 2499072 |
| SystemOS | ECFE851C-29F1-40D4-86BD-13597F9A1EE8 | 1470464 |

从同一次 `Madrid QEMU VerifiedRoot` 作业下载策略、16 KiB 原生内核和 RELEASE 参考文件。私钥、IPSW、卷和信任缓存不随产物发布。按下文的 `kernel_platform.py`、`platform_init.py --runtime` 准备基线，再按恢复卷一节的 `storage_prelink.py` 命令加 `--image4` 生成带原厂 APFS 和 AppleImage4 的诊断集合。只在严格检查报告四个已知未绑定入口时使用该诊断集合。双卷实验直接从基线 ESP 复制，不运行恢复卷脚本。

```sh
python3 ../UniXNU/scripts/bundle-ipsw-trust.py ../root.trustcache \
  ../inputs/043-70165-666.dmg.aea.trustcache ../inputs/043-69419-713.dmg.aea.trustcache
python3 tools/system_root.py --upstream ../UniXNU --runtime ../runtime-16 \
  --kernel ../runtime-kc-16/kernel.macho --diagnostic ../apfs-16/kernel.macho \
  --ipsw ../inputs/iPhone17,1_27.0.1_24A446_Restore.ipsw \
  --policy ../qemu-verified-root --trust ../root.trustcache --fdt ../virt.dtb \
  --os ../inputs/OS.raw --systemos ../inputs/SystemOS.raw --out ../system-16
```

两块原始磁盘以只读方式交给上游 QEMU 观察器。设备树从 QEMU virt 的实际 FDT 取得 MMIO 窗口，按 OS UUID 匹配根卷，使用 `osenvironment=main`。DarwinBoot 将 `kernel.macho.vroot` 交给[上游 sheng 加载器](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/package/SourceRootPolicies.cpp)。独立双盘实例配置 2 GiB RAM 和 1 GiB DarwinBoot 窗口，为原始策略、加载器副本和驱动快照保留空间。保留原始根认证结果。观察器分开报告设备计数、认证状态、PID 1 共享区域查询和原始处理函数返回值。只有匹配处理函数、OID 和返回栈后才记录 errno。超时、panic 和未绑定调用都以失败退出。

### 双盘 QEMU 结果

[构建 51726783606](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51726783606)使用 UniXNU `4a9aab7`，复用[固定输入与策略](../evidence/qemu-root.json)。仅当原始归档摘要、上游提交、profile、生成脚本及内容都匹配时复用。手动触发或产物过期时重新生成。来自不同策略作业的内核和侧载文件不可混用。

[16 KiB 实测记录](../evidence/system-root.json)使用同次构建的 DEVELOPMENT 和 RELEASE。DarwinBoot 报告 `owned=0x40000000`。两份策略和两个只读设备已就绪，281 次读取、281 个已验证块，无读取或完整性错误。OS 通过 UUID 匹配，APFS 在 `disk2s1` 完成 `Rave24A446.D93OS` 只读挂载。设备编号随枚举顺序变化。SystemOS 仅确认设备接入，未确认文件系统挂载。

### 原厂 SystemVolume 交接

上游 [QEMU 设备树工具](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/scripts/qemu-entry/make-dt.py)提供 UUID 选根。Madrid 在模拟设备树里补充原厂卷输入。属性位置参考了 [fuxi 的设备树代码](https://github.com/bangprovn/ios-fuxi/blob/main/tools/mkadt-fuxi27.py)（审阅文件 Git blob `1f5d6dc58fd0d65fedcfc75c569ead407953cf41`）。没有采用其他板卡的输入或内核修改。

`--ipsw` 复用本机 profile 的整包 SHA-256 和上游 IPSW 解析器，核对正常抹除安装与升级两份 BuildIdentity。恢复环境也有同机型的 Erase 身份，不能据此选取其根卷。逐卷核对磁盘、组件路径、SHA-384 及 IM4P 类型，只有 OS 的 `SystemVolume`（isys）原样传给 `/chosen/system-volume-auth-blob`。Cryptex1,SystemVolume（cssy）单独核对。二者均标为需个性化。落盘后重读 ADT 核对属性字节，不生成快照名、票据或签名。省略 `--ipsw`、更换输出目录即可重现对照组。Windows 运行前设置 `$env:PYTHONUTF8="1"`，以便子进程打印观察结果。

[两次正式 ESP 冷启动](../evidence/system-volume.json)使用同一 16 KiB 诊断内核、策略、信任缓存和双卷。归一化随机种子后，ADT 唯一差异为上述 229 字节的属性。两次均按 UUID 挂载 OS，读取和验证各 281 块，无读取或完整性错误。

| QEMU 输入 | APFS 提取根哈希报错 | 查找具名根快照 | 启动 XID | Apple 根认证 | ignition_blob |
| --- | --- | --- | --- | --- | --- |
| 无 SystemVolume | 缺少属性 | 81 | 0 | EAUTH 80 | 未进入 |
| 原厂 SystemVolume | 日志未见提取错误 | 2 | 0 | EAUTH 80 | 未进入 |

对两份完整哈希匹配的原始磁盘，按 [Apple APFS 结构定义](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)从容器对象映射定位当前卷超级块并复核 UUID。OS 事务 497 的不兼容特性值为 `0x8`，封印标志未置位，完整性元数据 OID 为 0，快照数为 0。SystemOS 事务 15 的特性值为 `0x28`，封印标志已置位，完整性元数据 OID 为 1293，快照数为 0。容器事务号与 APFS 启动时选用的快照 XID 是不同字段。

两组均在 `rootvp not authenticated after mounting` 停止并退出 1。卷策略审核返回 1，仍未通过 [Apple 签名系统卷认证](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web)。原始 OS 没有可供选择的根快照。继续核对同构建安装完成后的签名系统卷和配套引导交接。SystemOS 挂载、PID 1、`ignition_blob` 返回仍待验证。严格预链接仍报告四项 Image4 未绑定。

### 上游和已启动设备的验收范围

[上游卷布局](https://unixnu.com/concepts/userdata)保留原厂 IPSW 的 OS 和 Cryptex1,SystemOS 原始内容。[VerifiedRoot](https://unixnu.com/drivers/verified-root)验证所有者签名的卷策略。上游 [根卷检查记录](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/scripts/check-owner-root-checkpoints.py#L69)与[启动集合检查](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/scripts/check-owner-boot-manifest-checkpoints.py#L34)明确区分 Apple errno 80 和接受所有者签名根卷。这些是上游特定实验的断言，不是 D93AP 运行结果。Madrid 的审核计数为 1 后仍 panic，不能记为接受根卷。

| 对照 | 可复核证据 | 适用范围 |
| --- | --- | --- |
| [官方 sheng](https://unixnu.com/devices/sheng) | [24A446 配置](https://github.com/UniXNU/UniXNU-sheng/blob/5f4c6cc02a9e8c7616d0d56ffba5e57ffb1ca1ae/board.toml)与真机应用、输入实测 | iPadOS，未据此推断 D93AP 认证结果 |
| [xVanTuring QEMU](https://unixnu.com/devices/qemu) | [原厂双卷输入](https://github.com/xVanTuring/UniXNU-qemu/blob/97b75b1f63c6b7e895cd7646029db741d5fe5488/scripts/build-os-root.py#L7)、所有者签名根卷、launchd 和桌面 | iPadOS 17.7.11，非 24A446 |
| [小米平板 7 uke](https://github.com/NSR-XINE/UniXNU-uke/blob/84197ad85a0c9a952d012ae9fafd451cd2c437e1/porting.toml#L315) | iPadOS 27 双卷、签名策略与真机 UI 记录 | [另一份 uke 记录](https://github.com/IMPOSTERiSSUS13/UniXNU-uke/blob/a50510e08689f47d3d7c7a7760044029abf0c670/docs/PROGRESS.md#L1492-L1510)分别记录了等待和第二个服务初始化失败，[后续记录](https://github.com/IMPOSTERiSSUS13/UniXNU-uke/blob/a50510e08689f47d3d7c7a7760044029abf0c670/docs/PROGRESS.md#L1621)观察到 SpringBoard，未提供同次调用成功返回的证据 |
| [小米 13 fuxi](https://github.com/Mrioosts/UniXNU-fuxi/blob/506cc1a5be385d5f488192c348b52b0f74a71736/README.md#L5-L12) | 作者报告 iOS 27.0.1 双卷和桌面 | V57AP，[存储记录](https://github.com/Mrioosts/UniXNU-fuxi/blob/506cc1a5be385d5f488192c348b52b0f74a71736/porting.toml#L66-L77)未附独立认证日志 |
| [同机型 shennong](https://github.com/YX2748198202-lab/UniXNU-shennong/blob/4445f17c7d430432b89f8fd274a2037c80b9579b/README.md#L3-L13) | D93AP 24A446 严格预链接仍有缺项 | 旧版实验不能作为此版本成功样本 |

### 双 Image4 服务对照

使用上述双卷实验的同一组输入，在 `storage_prelink.py` 的 `--restore-diagnostic` 和 `--image4` 参数之外增加 `--image4-v2`，使用独立输出目录。仅在 QEMU 对照中保留两组原始匹配规则，随后照常执行带 `--ipsw` 的 `system_root.py`。预链接仍报告四项缺失并退出 1。两个诊断集合使用相同的原生内核、RELEASE、扩展集合和原始安全组件。逐项比对扩展匹配规则，仅 `com.apple.security.Image4` 不同。两份 ADT 仅随机种子不同。

[本机对照](../evidence/image4-comparison.json)中，默认组完成只读 OS 挂载后返回 80。双服务组在选定 BSD 根卷前发生 Image4 magazine 初始化 panic，日志状态为 7。此时根认证审核计数器保持初值 -1，报告中的 `apple_root_errno` 为空。未捕获两组的 `ignition_blob` 入口或返回。两次都退出 1。保留默认配置，未改认证判定或伪造服务返回。

### 双卷环境下的服务返回与停止位置

在上面的两组 `system_root.py` 命令中保留 `--ipsw`，增加 `--trace-services`，各用一个新输出目录。[六次冷启动的摘要](../evidence/system-services.json)对应两个 16 KiB 诊断集合。每组重复使用同一只读 ESP 和两份原始磁盘。组间 ESP 仅内核集合和 ADT 的随机种子变化。命令仍以失败退出，保留原始 panic。

1. `capture` 观察原始 `ignition_blob` 入口和返回，或更早发生的停止。读取根认证计数器和控制台。
2. `services` 使用[上游观察器](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/scripts/qemu-entry/gdb-stop.py#L792-L822)记录每个地址首次命中。只观察 AppleImage4 客户自身的查找与等待调用点。核对两次注册的模块来源、已保存的 V2 指针、同一匹配字典和返回对象。另核对两次停止的格式串、栈参数、源码名与内核集合。跟踪没有线程号，不能用两核的命中次序推断完整调用次数或因果关系。
3. `client` 独立观察原厂 AppleImage4 的 `start` 返回。核对调用者属于 IOKit 的 `startCandidate`，入口和返回栈一致，返回值为 1。此轮随即结束，不计入根认证样本。

| 观察 | 默认匹配 | 同时保留 V2 匹配 |
| --- | --- | --- |
| AppleImage4 等待返回对象 | 与同轮 NativeAES 启动对象一致 | 同左 |
| 独立启动返回检查 | 通过 | 通过 |
| 根卷阶段 | 已进入 vfs_mountroot，按 UUID 挂载 OS | 已进入 IOFindBSDRoot，未见 BSD root 或 vfs_mountroot |
| 两轮停止位置 | bsd_init.c 第 1107 行，Apple 根认证 80 | IOKit.cpp 第 45 行，magazine 状态 7 与栈实参一致 |
| 主样本与跟踪样本已验证块数 | 281 / 281 | 1 / 2 |

默认组两轮的 BSD 磁盘序号不同，按 UUID 辨认 OS。双匹配组停止时实际完成验证的设备分别为 1 和 2，两份磁盘都已接入，不能从早期停止时的计数推断固定缺盘。两组均未见 `load_init_program` 和 `ignition_blob` 入口。7 保留为 Image4 报告的状态，缺少将它解释成特定 errno 或某个缺失属性的依据。

本轮排除了这两次跟踪中 AppleImage4 一直等待 AES 提供者的解释。没有证据表明四项严格预链接缺口已经解决。与 [sheng 的 24A446 适配历史](sheng.md)对照，保留卷挂载、认证、用户态和可见桌面的独立验收。

## AppleImage4 与 IOAESAccelerator

保留 D93AP 原厂 `com.apple.security.AppleImage4` 的 `IOKitPersonalities`。它按 `IOPlatformDevice` 上的 `defaults` 匹配。只看到内核接口注册时，还不能确认这个匹配过程发生。未加载 SoftwareAES 的对照中，4 和 16 KiB 都在原模块内发出 `IOAESAccelerator` 请求。调用 `waitForMatchingService` 时第二个参数是 `UINT64_MAX`。40 秒观测结束前没看到对应返回。另一次启动中，PID 1 的 `ignition_blob` 处理函数在 32 秒内也没有返回。两个时限仅约束主机观察器。

按[官方软件 AES 指南](https://unixnu.com/drivers/software-aes)使用 [UniXNU/SoftwareAES f0a7489](https://github.com/UniXNU/SoftwareAES/tree/f0a748968973a1eb865d431e358cf1be902dbb11)。审阅了小米 13 适配中的[注册次序](https://github.com/Mrioosts/UniXNU-fuxi/blob/506cc1a5be385d5f488192c348b52b0f74a71736/package/SoftwareAesProbe.cpp)和[构建脚本](https://github.com/Mrioosts/UniXNU-fuxi/blob/506cc1a5be385d5f488192c348b52b0f74a71736/scripts/build-fuxi-legacy-display-27.py)。沿用先加载原厂 IOCryptoAcceleratorFamily、再注册子类的次序。原厂方法表和元类地址来自本地 D93AP 24A446 集合。主机核对编译产物、严格集合和诊断集合的 181 个方法槽属性，并复核继承方法的目标。没有引入其他板型的设备身份或硬件密钥实现。

在下节的两个命令末尾都加 `--image4`，使用 [QEMU 内核构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51709878476)的原生内核及配套 RELEASE。第一条命令保留原始匹配规则，严格检查缺失导入时仍退出 1。第二条在独立的恢复 ESP 中加入 `madrid-qemu-aes=1`。驱动只在 QEMU virt 上按该参数启动。观察器通过原模块的字符串、导入桩和调用点识别请求，在相同调用栈核实返回，单独核对 sysctl 的 OID 和返回码。服务发布、请求返回与完整系统启动分开记录。

在 16 KiB 的[实测记录](../evidence/image4-service.json)中，两份 ESP 仅有 AES 开关不同。关闭时 48 秒内原调用未返回，驱动状态全零。启用后，原始请求点 `0xfffffff008fe2d6c` 的等待返回到 `0xfffffff008fe2d78`，交回非空对象。自检、接口及发布状态均为 1，未使用本地硬件密钥。独立冷启动从 IOService 方法表的第 86 槽定位 AppleImage4 启动函数，核对前 89 槽的属性和对 AES 请求函数的调用。该方法在原栈返回到 `IOService::startCandidate`，返回值为 1。工具分别保存 `aes/result.json` 和 `client/result.json`。

在旧恢复卷实验中，PID 1 的 `ignition_blob` 仍在等待。90 秒观测未捕获返回。另一次冷启动核实对应 OID 已经过同步门，调用 `IOSleep(1)` 后返回到原处理函数。脚本保存 `pending/result.json` 并报错退出，不能据此认定收到数据。单独用上游 `--osenvironment ramdisk` 复测也未观察到应答。

另一个本地对照在原有根集合上再加入 `com.apple.security.Image4` 的原厂匹配规则，日志报告 `unable to update boot manifest hash: 7`，随后在 `unable to initialize magazine` 处 panic。此对照未纳入启动配置。尚未证明只补一个属性就能解决该问题。[上游所有者清单发布流程](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/patches/xnu-12377/offline-owner-boot-manifest.patch)需要已验证的 OS 与 SystemOS 两份清单。单一 RestoreRamDisk 不满足这项条件。保留原始安全检查，未写入占位摘要或改变认证结果。

## D93AP 恢复卷与首个用户进程

[官方移植指南](https://unixnu.com/porting/bring-up)将系统卷识别、挂载和用户态启动分开验证。下文只覆盖 QEMU 的恢复卷。原有无盘、空 GPT 和分区类型对照保持不变。原生 XNU 与配套 RELEASE 沿用上游 `d87c345` 的构建，本次重放和观测工具使用 [4a9aab7](https://github.com/UniXNU/UniXNU/tree/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a)。

对照小米 17 Pro Max（popsicle）的 [ios-hyper 启动记录](https://github.com/melvincarroz/ios-hyper/blob/5de16900acfbc9d8f9741a11ef50bf2f901c6cf5/Documentation/darwin26-boot.md)和 [IOKit 变更](https://github.com/melvincarroz/ios-hyper/blob/5de16900acfbc9d8f9741a11ef50bf2f901c6cf5/kernel/patches/0003-iokit.patch)，可复用 XNU 支持的单个 `RAMDisk` 和 `rd=md0`。没有移入第二个内存盘、缩短匹配超时、修改启动参数可见性或写入设备分区的代码。保留 iPhone17,1、D93AP、24A446。依照 [UniXNU 同构建的预链接配置](https://github.com/UniXNU/UniXNU/blob/4a9aab78c1f42c1819ad8e994da7743e4ad1e14a/profiles/os/ipados-27.0.1-24A446/profile.toml)加入 APFS 与 AppleFSCompressionTypeZlib。

| 诊断集合 | 16 KiB 与 4 KiB 的观测 |
|---|---|
| 原集合，仅添加恢复盘和根参数 | 注册并打开 md0，第一次挂载返回 19，约 5 秒后重试 |
| 加入 APFS 及依赖 | md0s1 完成挂载。读取 /sbin/launchd 时压缩类型 4 未注册，返回 45 |
| 同时加入 zlib | 两次独立启动分别确认首个用户入口连续执行四条 EL0 指令和 PID 1 的共享区域查询返回 |

用前文的原生内核、配套 RELEASE、原厂集合及通过平台验证的原 ESP 目录。每种页大小单独运行。恢复输入为本地 24A446 IPSW 中 D93AP Erase 身份的 RestoreRamDisk 成员 `043-69915-784.dmg`，保留 IM4P 外层。脚本校验清单 SHA-384、原始载荷 SHA-256 和 APFS 容量。不要把恢复盘、内核或原始内存记录提交到仓库。

```sh
python3 tools/storage_prelink.py --upstream UPSTREAM --phone D93AP --tablet J820AP --native NATIVE --reference RELEASE --kernel KERNEL --out STRICT.json --restore-diagnostic DIAG
python3 tools/restore_root.py --upstream UPSTREAM --runtime RESULT --kernel KERNEL --diagnostic DIAG/kernel.macho --ramdisk 043-69915-784.dmg --out RUN
```

第一条命令仍执行严格审核并返回 1。核对 STRICT.json 仅剩相同四个 Image4 缺项。仅显式指定新目录 DIAG 时另行生成带四个既有报错入口的诊断集合。九处存储导入、RPC、早期注册和存储匹配规则均复核。若有其他错误，诊断结果无效。第二条命令复制 ESP，保留原菜单的所有参数，包括 4 KiB 配置的 `use_contiguous_hint=0`，只追加恢复盘和根设备选择。用 UniXNU 菜单与 DarwinBoot 在只读 ESP 上启动，不挂接额外磁盘。核对 XNU 消息、实际内存盘地址、首尾各 4 KiB、访问调用顺序、卷标识和挂载完成记录。

[验收摘要](../evidence/restore-root.json)对应两种页大小各两次冷启动。首个入口由 `_thread_setentrypoint` 的实际参数确定，包含动态加载器启动阶段。另一轮 `_shared_region_check_np` 在 PID 1（launchd）上下文返回 `0xc`。补充跟踪中其后还有 `_mach_vm_map` 调用，不能据此单独判定内存耗尽。两次 55 秒的延长观测均未命中候选主入口。不据此判定 launchd 已完成初始化。完整 OS 与 SystemOS、正式根卷 UUID、图形界面、Madrid 硬件和长期稳定性仍待验证。

## 核对范围

[Stage 5](https://unixnu.com/porting/bring-up) 逐项核对内核打印、映射内核窗口的启动页表、Platform Expert 与 ADT 的匹配，以及 CPU、总线、默认值、选项和 NVRAM 代理。沿用[正式 ESP](official-boot.md) 与[平台初始化](platform-init.md)的校验。保留早期与晚期两次 PE 返回、页表寄存器、交接窗口、平台计数和中断处理函数的返回地址检查。

- 仅在 DEVELOPMENT 或 DEBUG 内核显式传入 `madrid-log-args=1` 时打印启动参数。用 XNU 消息缓冲区检查完整的带时间戳记录。UEFI 的参数回显、内存中参数副本、缺字或多出参数都不足以通过。真实内核输出可以从 `console.log` 和 `runtime.log` 查看。尚未验证 PL011 上直接显示内核日志。
- 读取第 17 次 `_rtclock_intr` 返回点。确认调用方、栈、PPI 27、可用处理器数、每核定时器及调度维护计数。两个 CPU 节点的时基都须与 CNTFRQ_EL0 一致。`gCPUsRunning` 是布尔值，处理器数量取自 `processor_avail_count`。
- 使用相同的只读 ESP 单独运行一次 QEMU TCG。只跟踪指定内核入口，按首次定时器之后的事件顺序平分为两段。每一段的两个 vCPU 均需执行时钟处理、线程调度、线程切换和调度维护。遇到 panic、未绑定调用或超时直接失败。GDB 测量与 TCG 事件属于不同冷启动，不能把计数相加。
- 不挂根盘。看见 `IOFindBSDRoot` 和等待 IOMedia 只说明已进入根设备查询。长时间等待可触发根设备挂载失败。Stage 6、用户态和桌面尚未验收。

## 证据

**默认 16 KiB 与 4 KiB 诊断候选均在 QEMU 满足官方 Stage 5 的可观察条件。** 首组使用 [f913b8b 的 4 KiB 构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51624953301/job/159569831263)中同组的 DEVELOPMENT 与 RELEASE。两次读取内核消息均找到版本和完整启动参数。核对 ArmDTPlatform 匹配及 ADT 节点。TCG 启动后从 QMP 查询 `gva2gpa`，分别抽查 arm_init、PE_init_platform、thread_dispatch、rtclock_intr 和 BootArgs 的实际地址转换，均落在 DarwinBoot 交接窗口的预期物理偏移。该检查只覆盖这五个地址。严格重放剩余 4 项，项目整体不通过。

| v0.5.8 候选 | 第 17 次返回时的两核计数 | TCG 前半段线程调度 | TCG 后半段线程调度 | XNU 参数打印 | 未绑定 |
| --- | --- | --- | --- | --- | --- |
| 16 KiB 默认 | 15 / 2 | 35 / 340 | 22 / 352 | 完整 | 4 |
| 4 KiB | 14 / 3 | 220 / 156 | 206 / 169 | 完整 | 4 |
| 4 KiB 独立重建 | 15 / 2 | 210 / 235 | 214 / 228 | 完整 | 4 |

[独立重建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51641351762/job/159624558514) 使用 Xcode 26.6 与 [UniXNU d87c345](https://github.com/UniXNU/UniXNU/compare/5bb9d48...d87c345)，上游变动仅涉及 macOS 工作流。同一作业的 DEVELOPMENT 与 RELEASE 生成了另一份诊断集合。与首组相比，ESP 中只有内核集合和 ADT 摘要发生变化。逐属性比较 ADT，仅 `/device-tree/chosen` 下的 256 字节 `random-seed` 不同。独立重建也通过五处地址转换、双方注册和参数日志检查，严格重放仍报告同四个 Image4 服务未绑定。该组记录在 `rebuild_4k`，下文先记录首组 4 KiB 的空盘和重复启动实测，再对同版上游的两种页大小做独立对照。

[默认 16 KiB 构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51641351762/job/159640966697)在 x86_64 主机上用 Xcode 26.6、iPhoneOS SDK 26.5 和 UniXNU d87c345 交叉编译。核对同一作业的原生内核、配置和 RELEASE 参考归档摘要，生成 93667328 字节的 D93AP 诊断集合。只读 ESP 经菜单、DarwinBoot 到达物理入口 `0x4cd71490`。两次 PE 调用均返回，五处地址转换正确，两个 CPU 节点和硬件计数器均为 62.5 MHz。两次内核参数日志完整。根设备查询仍在等待 IOMedia。

对比同一上游版本的 16 KiB 和独立重建的 4 KiB，两个 ESP 仅集合、ADT、`unixnu.toml` 不同。53 个 ADT 属性中仅 256 字节的 `random-seed` 不同，菜单配置仅 4 KiB 追加了 `use_contiguous_hint=0`。两次运行各有自己的调度跟踪，不能据此比较页大小的性能。

AppleARMPlatform 槽 `0x18b18` 在首组 4 KiB 集合中指向 `0xfffffff00b35eba0`，默认 16 KiB 中指向 `0xfffffff00b346114`，均与各自集合内的 `_madrid_platform_rpc` 一致。两种页大小的严格重放都确认该槽已绑定，均因其余四项 Image4 服务未绑定而失败。

**重复启动仍有失败。** 同一 4 KiB 候选另一次 GDB 观察在第 16 次中断后进入 `_panic`。已按返回地址和报错格式串定位到 `_IOFindBSDRoot.cold.6`。XNU 在 9.435557 秒等待 IOMedia，69.440831 秒仍未找到根设备，符合[原版 XNU 的根设备等待路径](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/bsddev/IOKitBSDInit.cpp#L907-L939)。没有关闭看门狗或延长根设备超时。保留失败报告，不把单次达标当成可重复稳定运行。

[原始测量摘要](../evidence/kernel-runtime.json) 记录每组 ESP 摘要、时基、定时器、调度和严格重放结果。表内一对数字依次为 CPU0 与 CPU1。

| v0.5.7 对照内核 | 第 17 次返回时的两核计数 | TCG 前半段线程调度 | TCG 后半段线程调度 | XNU 参数打印 | 未绑定 |
| --- | --- | --- | --- | --- | --- |
| 16 KiB | 13 / 4 | 223 / 220 | 232 / 210 | 缺失 | 5 |
| 4 KiB | 15 / 2 | 215 / 167 | 192 / 186 | 缺失 | 5 |

另一次 16 KiB 对照跟踪中，CPU1 的两次定时器均出现在前半段，随后系统进入 panic。该次测量单独记录为失败。无根盘的观察结果不能推断长时间稳定性。

## 只读空盘对照

另用同一个 4 KiB 候选，保留原有只读 ESP、启动参数和静态信任缓存。创建全零的 16 MiB 普通文件，QEMU virt 使用 `virtio-blk-device`、`virtio-mmio.force-legacy=false` 与 `readonly=on` 导出 FDT。对上游 `make-dt.py` 追加 `--virtio-mmio-fdt virt.dtb`，沿用 `--armvirt --armcpu --smp 2` 和本仓库的 QEMU ADT 校验。MMIO 节点从 0 增至 32，两个 CPU 的时基均为 62.5 MHz。设备树描述的是控制器资源窗口，不能据此推断有 32 块盘。

上游 `gdb-stop.py` 使用 `--virtio-block-image empty.raw`，在 `_panic` 或未绑定报告入口停止，跟踪 `_IOFindBSDRoot` 和 `_rtclock_intr`。已核对附加磁盘只读且全盘摘要不变。10.980935 秒开始等待 IOMedia，70.987502 秒仍未匹配到 Apple_HFS，触发相同的根设备 panic。候选含 IOStorageFamily，未找到 NativeVirtioBlock 类及对应计数符号。空盘不含有效卷，不能据此判断块设备是否成功读取。

### 根设备查找时的存储类

按[上游存储接口检查](https://github.com/UniXNU/UniXNU/blob/5bb9d48032176c21a7c6e6d5defbe60c5dec9b66/scripts/audit-storage-interface.py)核对 D93AP。上游普通 arm64 的检查直接读取指针，当前 arm64e 集合需要 XnuPrelink 解析 chained fixups。IOStorageFamily 中唯一符合条件的表含 190 个标有认证的槽，176 个指向内核符号，其中 14 个为纯虚函数。其余 14 个指向该扩展的代码段。用第 7 号槽的元类访问器、静态初始化中的类名、父类引用和实例大小交叉核对身份。

将 `RESULT` 指向 4 KiB 候选的 `platform_init.py --runtime` 输出目录，保留同一次运行的 `platform.json` 和 `esp`，使用新的 `STORAGE` 目录。

```sh
python3 tools/storage_metadata.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --out STORAGE
```

不附加磁盘，复用正式 ESP。通过菜单和 DarwinBoot 在 `_IOFindBSDRoot` 停止，核对时钟并读取六份元类记录。上游 `--inspect-kernel-range` 通过物理读取遍历两处 TTBR1 映射，两个基类的元数据均位于已访问、不可执行的 4 KiB 页。元类物理地址分别为 `0x4d978bb0` 和 `0x4d7b1de0`，均符合本轮 DarwinBoot 映射。IOBlockStorageDevice 的父类链接等于 IOService 元类地址，实例大小分别为 144 和 136 字节。启动前后 ESP 的六项摘要一致。此检查未覆盖全部方法签名、构造和析构路径，不能直接套用普通 arm64 的绑定。下一步按[上游 VirtioMmioBlock](https://unixnu.com/drivers/virtio-mmio-block)核对这些接口，在独立模拟配置中记录驱动发布、首次读取和返回值。

### 有无存储对象

用同一个 4 KiB 内核分别启动三次。第一行沿用原始 ESP，后两行使用上面的 32 窗口 ESP 和相同内容的只读空盘。三次均检查 IOStorageFamily 初始化函数传入的类名、父类和大小，核对运行时父类链接、实例大小、类名指针以及内核 `getInstanceCount` 实际读取的偏移。计数包含有实例的子类，含义见 [XNU 的 OSMetaClass.h](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/libkern/libkern/c%2B%2B/OSMetaClass.h)。

| 观察点 | IOService | IOBlockStorageDevice | IOStorage | IOBlockStorageDriver | IOMedia | IOMediaBSDClient |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 未附加磁盘，进入根查询 | 21 | 0 | 0 | 0 | 0 | 0 |
| 只读空盘，进入根查询 | 21 | 0 | 0 | 0 | 0 | 0 |
| 只读空盘，根挂载失败 | 22 | 0 | 0 | 0 | 0 | 0 |

将 `DISK_ESP` 指向上文生成的空盘对照 ESP 目录。工具在每个新输出目录内创建独立的 16 MiB 全零文件，检查只读附加状态和启动前后的摘要。第二条命令要求先观察到根查询再捕获已知的根挂载失败。命令成功仅表示复现了此负对照。

```sh
python3 tools/storage_metadata.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --empty-disk-esp DISK_ESP --out LOOKUP
python3 tools/storage_metadata.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --empty-disk-esp DISK_ESP --out FAILURE --at-panic
```

三个快照中均未看到存活的块存储设备、驱动或媒体对象。不能据此排除各次启动在采样前曾短暂创建实例，也没有首次读取或返回值证据。优先核对设备创建与驱动匹配，再判断卷格式。[上游 sheng 的源码存储实现](https://github.com/UniXNU/UniXNU-sheng/blob/a9c02a6c2ed1648cc15b93a6afe209f6fcc630b8/package/SourceStorage.cpp)先加载 IOStorageFamily、查找原始元类并验证大小，随后核验根策略和注册源代码类。该实现依赖 UFS 和对应的策略交接，当前 QEMU 对照未使用这些板级输入。

### 设备节点发布与内建驱动匹配

用同一 4 KiB 候选分别启动原 ESP 和空盘对照。在两次 `_IOFindBSDRoot` 停止时，同时读取 ArmDTPlatform 计数、内建 IOKit 表和上述六个类的实例数。`NATIVE` 是本次预链接输入的独立内核，摘要必须匹配预链接记录。

```sh
python3 tools/storage_metadata.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --publication-native NATIVE --out BASE
python3 tools/storage_metadata.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --publication-native NATIVE --empty-disk-esp DISK_ESP --out DISK
```

[ArmDTPlatform](https://github.com/UniXNU/ArmDTPlatform/blob/8491e9868afb0571385a875a9c1a4cb3f0dadd18/ArmDTPlatform.cpp) 在挂接并注册设备节点后计数。增加 32 个 MMIO 窗口并附加一块只读空盘后，`device_count` 从 3 增至 35，另六项计数不变。两次均有 21 个 IOService 实例，五个存储类的实例数均为零。节点数不能用作磁盘数或成功匹配的驱动数。

用 XnuPrelink 分别解析原生内核和集合中 `_gIOKernelConfigTables` 的指针重定位。核对运行时指针及含结尾零字节的 704 字节表。三个阶段的表内容一致，仅列出 ArmCpu、ArmVirtPlatform、ArmDTPlatform、IOPanicPlatform 和 IOExclaveProxy。当前构建从原生内核阶段就缺少 [NativeVirtioBlock 内建匹配项](https://github.com/UniXNU/UniXNU/blob/5bb9d48032176c21a7c6e6d5defbe60c5dec9b66/patches/xnu-12377/native-aes-personality.patch)。检查范围限于内建表，未枚举动态加入 IOCatalogue 的条目。[上游构建脚本](https://github.com/UniXNU/UniXNU/blob/5bb9d48032176c21a7c6e6d5defbe60c5dec9b66/scripts/build-xnu-4k-baseline.sh)要求先满足原始存储和 NativeAES 的预链接依赖。当前 arm64e 目标仍需核对这些依赖与 IOStorageFamily 的绑定。

### 同一次启动中的块读取

沿用上述空盘对照，增加一次独立启动。使用上游 `gdb_packets.Packets` 在 XNU 物理入口及三个内核符号处停止，逐点核对目标指令。暂停时使用 QMP [query-blockstats](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html#command-query-blockstats) 读取累计计数。按块节点和前端标识区分 ESP 与空盘，核对只读状态、设备身份、无写入、无失败或无效请求。

```sh
python3 tools/storage_metadata.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --empty-disk-esp DISK_ESP --block-activity --out ACTIVITY
```

| 观察点 | 只读 ESP 读取次数 | 只读空盘读取次数 | 空盘累计读取字节 |
| --- | ---: | ---: | ---: |
| 启动前 | 0 | 0 | 0 |
| XNU 第一条指令前 | 44 | 22 | 17408 |
| `_arm_init` | 44 | 22 | 17408 |
| `_IOFindBSDRoot` | 44 | 22 | 17408 |
| 根挂载失败进入 `_panic` | 44 | 22 | 17408 |

本次 4 KiB 候选在 XNU 入口之前已有空盘读取。之后直至根挂载失败，QEMU 的空盘后端未计入任何新增读取。不能将引导阶段的读取算作 XNU 驱动首读。计数无法显示尚未到达后端的请求，也不能区分具体哪个固件组件读取了磁盘。

### 运行时 IOCatalogue

以下命令在同一次只读空盘启动中记录上述 QMP 计数，并分别在 `_IOFindBSDRoot` 和根挂载失败的 `_panic` 入口暂停虚拟机，读取 [XNU 12377 的 IOCatalogue](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/Kernel/IOCatalogue.cpp)。本次记录同时保存两个停点的目录和块计数。工具核对集合的计数与容量访问器、字符串长度访问器、目录版本访问器和各对象虚表地址，按来宾 TCR_EL1 指示的 38 位虚拟地址读取数据。按 IOProviderClass 遍历各组，逐项核对提供者与 IOClass 键。仅在本地输出目录保留原始读取记录。

```sh
python3 tools/storage_metadata.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --empty-disk-esp DISK_ESP --catalogue --out CATALOGUE
```

两次均读到第 2 代目录，共 6 个提供者类别、11 个匹配项。IOPlatformDevice 仅匹配 ArmCpu，所有组均未见 NativeVirtioBlock。IOBlockStorageDevice 已有 IOBlockStorageDriver 匹配项，IOMedia 已有三种分区方案和 IOMediaBSDClient。结合上面的零实例快照与读取计数，下一步应先让块传输驱动产生可用的 IOBlockStorageDevice。匹配项不能证明驱动已经启动。两次快照也不能排除中途注册后移除的条目，或绕过目录直接启动的服务。

### 来宾中的只读块设备

同一个 `--catalogue` 实验还会在 XNU 物理入口、根查询和根挂载失败三个停点，按 [QEMU ADT 生成规则](https://github.com/UniXNU/UniXNU/blob/d87c345bbbb7e47f686d7463ad8489bd9a0138e0/scripts/qemu-entry/make-dt.py)核对总线范围、32 个窗口的偏移、长度及 DMA 一致性属性。使用模拟器调试器的物理读取模式，按 [VirtioMmioBlock 的识别条件](https://github.com/UniXNU/VirtioMmioBlock/blob/4e1013eb8c45077b57f8d38d61b389fe899ea1c3/NativeVirtioBlock.cpp)读取标识与容量，随后恢复调试器地址模式。

三个停点均只有 `/device-tree/arm-io/virtio-mmio-31` 报告块设备。QEMU 物理地址为 `0x0a003e00`，标识为 `0x74726976`，版本和设备类型均为 2。容量为 32768 个 512 字节扇区，与附加的 16 MiB 空盘一致。三个停点的设备状态寄存器均为 0，未看到 DRIVER_OK。读取寄存器的是模拟器调试器，不能据此认定 XNU 驱动已映射寄存器或读取扇区。以上地址只适用于该 QEMU 对照。

### 同版上游的双配置空盘对照

使用 [UniXNU d87c345](https://github.com/UniXNU/UniXNU/commit/d87c345bbbb7e47f686d7463ad8489bd9a0138e0) 的默认 16 KiB 与独立重建 4 KiB。每组各启动一次，在同次停止中读取 IOCatalogue、六个元类的计数、MMIO 设备信息及 QMP 后端计数。两个内核均在 `_IOFindBSDRoot.cold.6` 报告根设备挂载失败。以下数字为两个内核各自测得的相同结果。

| 观察点 | 空盘累计读取 | VirtIO 设备状态 | IOService 实例 | 五个存储类实例 |
| --- | --- | --- | --- | --- |
| XNU 物理入口 | 22 次，共 17408 字节 | 0 | 未采样 | 未采样 |
| 根设备查找 | 22 次，共 17408 字节 | 0 | 21 | 各为 0 |
| 根设备挂载失败 | 22 次，共 17408 字节 | 0 | 22 | 各为 0 |

两份内核在根查询和挂载失败时都看到了 6 个提供者组和 11 条匹配记录。`IOPlatformDevice` 下只有 ArmCpu。与[上游驱动匹配表](https://github.com/UniXNU/UniXNU/blob/d87c345bbbb7e47f686d7463ad8489bd9a0138e0/patches/xnu-12377/native-aes-personality.patch)对照，缺少 NativeVirtioBlock。两个页大小下的第 31 个窗口均有 32768 个扇区，XNU 入口后均无空盘后端新增读取。没有观察到驱动启动或块设备实例。空盘本身不包含根文件系统，这组负对照不能证明接入驱动后即可挂载系统卷。

`RESULT` 与 `KERNEL` 必须来自同一组运行，`FDT` 为上文导出的 QEMU virt 设备树。对两组分别传入独立的空输出路径。

```sh
python3 tools/storage_metadata.py --upstream UPSTREAM --runtime RESULT --kernel KERNEL --virtio-fdt FDT --catalogue --out STORAGE
```

工具保留原始 ESP，在新目录通过上游 `make-dt.py` 生成 ADT。逐项检查 32 个新增节点、总线与根节点的地址和长度单元以及随机种子长度，其余属性保持一致。读取 IOCatalogue 前按实际 TCR_EL1 分别检查 16 KiB 的 39 位和 4 KiB 的 38 位内核虚拟地址布局及两个转换粒度。此处用 QEMU 停机读数。上游 `--inspect-kernel-range` 的 4 KiB 页表遍历只用于原有 4 KiB 元类检查。完整对照摘要位于 `paired_block_activity`。

### 根查询时的 IORegistry 设备

为核实 [ArmDTPlatform 的设备发布逻辑](https://github.com/UniXNU/ArmDTPlatform/blob/8491e9868afb0571385a875a9c1a4cb3f0dadd18/ArmDTPlatform.cpp)，两组基线各重新启动一次。上述 `--catalogue` 命令现在还会在 `_IOFindBSDRoot` 从注册表根分别查找 IODeviceTree 与 IOService 的子节点。按本次 XNU 的访问器核对属性表和 OSData 布局，再检查对象类型、父子关系和属性值。结果见 `platform_nubs`，对应的是尚未接入源码块驱动的内核。

两种页大小下，两个平面均指向同一个 IOPlatformExpertDevice，根属性为 `linux,dummy-virt`。ArmDTPlatform 直接连接 46 个子对象，其中 44 个是 IOPlatformDevice。32 个 VirtIO 节点的 `compatible`、`reg` 和 `dma-coherent` 均符合实验条件。只有第 31 号窗口对应相对地址 `0x02003e00`、长度 `0x200`，与模拟器中块设备的物理地址 `0x0a003e00` 一致。这排除了两次根查询时平台未发布该控制器的可能。IOCatalogue 仍缺少块传输匹配项，不能由节点存在推断驱动已启动。

### 原始 IOBlockStorageDevice 的基类调用

分别传入 24A446 D93AP 原厂集合、默认 16 KiB 候选、两份 4 KiB 候选以及 v0.5.7 的 16 KiB 和 4 KiB 对照。每个候选或对照旁需有同名预链接 JSON。检查只读输入，在新的 `CONTRACT` 文件记录摘要和函数位置。

```sh
python3 tools/storage_contract.py --upstream UPSTREAM --phone D93AP --kernel FIRST --kernel REBUILD --kernel DEFAULT16 --kernel OLD16 --kernel OLD4 --out CONTRACT
```

五份集合的 IOStorageFamily 可执行段共用同一份 116868 字节内容，逐字节匹配原厂集合。IOBlockStorageDevice 表的 190 项中，162 项直接继承自 IOService，14 项是纯虚方法，14 项位于 IOStorageFamily 内。后者包含覆盖父类的 0、1、7、21、33、44 号槽。工具也核对父类前 168 个槽的重定位属性。

原厂子类 IOUserBlockStorageDevice 的元类初始化和访问器共同确认其父类。子类构造函数调用基类构造函数，后者再调用 IOService 的构造函数。子类的完整析构和删除析构分别通过尾调用和直接调用指向同一基类析构函数，后者再转入 IOService 的 D2。基类虚表的前两项为抽象析构陷阱。这里按真实调用关系区分这三个入口，未用函数位置相邻关系推断。静态结果不能证明新驱动的导入已绑定或执行。

### 单独编译 QEMU 块驱动

[存储 ABI 作业](../.github/workflows/storage-abi.yml)使用独立设备目录，在组件列表和归档顺序中加入 [VirtioMmioBlock](https://unixnu.com/drivers/virtio-mmio-block)。原 Madrid 配置保持不变。上游按 4 KiB XNU 编译记录生成驱动对象与归档。作业不设置 `XNU_NATIVE_VIRTIO_BLOCK`，不把驱动链接进内核，不生成启动包。macOS 主机可从同级的 `madrid`、`upstream`、`soc` 三个检出目录复现。

```sh
python3 madrid/tools/storage_abi.py --stage probe
bash probe/tools/kernel.sh upstream soc madrid_ios27_4k_defconfig
python3 madrid/tools/storage_abi.py --tree upstream/out/madrid/ios-27.0.1-24A446/madrid_ios27_4k/tree --output storage-abi.json
```

检查参考[上游接口审计](https://github.com/UniXNU/UniXNU/blob/d87c345bbbb7e47f686d7463ad8489bd9a0138e0/scripts/audit-storage-interface.py)和[驱动绑定脚本](https://github.com/UniXNU/UniXNU/blob/d87c345bbbb7e47f686d7463ad8489bd9a0138e0/scripts/build-virtio-mmio-bindings.py)。上游原检查要求普通 arm64 与 iOS 17。此处使用实际 arm64e、iOS 27 编译参数生成独立的 IOBlockStorageDevice 参考对象，检查两个对象的 190 个方法槽、14 个纯虚方法位置、重定位类型和覆盖方法。成功时只上传 JSON 报告。报告仅比较源码对象。

[独立编译作业](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51650151021/job/159661591677)在 Intel 主机上用 Xcode 26.6、UniXNU d87c345 和 [IOStorageFamily e45fbe3](https://github.com/apple-oss-distributions/IOStorageFamily/tree/e45fbe30a7879e0b16e26dddb78538f1b00e0bff) 完成。两个对象的 190 个虚槽都使用 arm64e 认证指针重定位。驱动覆盖了 25 个方法，其中包括全部 14 个纯虚方法。独立归档和运行内核没有混用。

给上面的 `storage_contract.py` 命令追加 `--objects storage-abi.json`，将编译报告与五份集合的实际槽位逐项对照。162 个继承方法的符号和 14 个纯虚槽位吻合。另 14 项只能核对原厂入口位置和参考对象中的声明类，尚不能确证其全部方法签名。首次报告摘要记录在 `storage_objects`。此结果未证明链接、首读或系统卷挂载。

[第二次独立编译](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51655902347/job/159673076881)导出了未定义导入和每个虚槽的重定位属性。字段来自 [LLVM 的 Mach-O 对象写入逻辑](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Target/AArch64/MCTargetDesc/AArch64MachObjectWriter.cpp#L377-L387)，顺序与 [XnuPrelink 的链式重定位读取](https://github.com/UniXNU/XnuPrelink/blob/0ac4483f0ae82dda136c6fb831e43ddeb7924c30/kc_image.py)一致。首次编译未记录这些属性，不能只凭重定位类型一致认定 ABI 兼容。

本次参考对象和驱动对象的 190 项认证重定位属性与五份 D93AP 集合全部一致。202 个未定义符号中，191 个在每份集合内的 XNU 都有唯一同名定义。剩下 11 个属于 IOBlockStorageDevice，包含 7 个方法槽（21、33、44、185、186、187、189）、元类、虚表、C2 构造和 D2 析构。没有调用抽象 D1 或 D0 的导入。结果在 `storage_import_check` 中。这些符号和属性对照尚不能证明实际链接和调用成功。

### 面向 QEMU 的源码存储实验

[独立作业](../.github/workflows/qemu-storage.yml)在临时设备目录默认选择 16 KiB，每次只构建一个页大小。手动触发时可用 `page_kib=4` 复核 4 KiB 对照。工作流从同一次选择生成 DEVELOPMENT 配置和 RELEASE 页模式，另用上游的 `.page-size-mode` 文件核对归档记录。原有两个正式配置、原厂 IOStorageFamily 和框架源码保持不变。作业按[官方驱动接入顺序](https://unixnu.com/porting/drivers#build-integration)构建内核和同组 RELEASE 参考，不打包手机固件或系统卷。

这条路径参考[上游 arm64e 源码存储构建](https://github.com/UniXNU/UniXNU/blob/d87c345bbbb7e47f686d7463ad8489bd9a0138e0/scripts/build-sheng-source-storage.py)与经审查的 [sheng 延迟注册](https://github.com/UniXNU/UniXNU-sheng/blob/a9c02a6c2ed1648cc15b93a6afe209f6fcc630b8/package/SourceStorage.cpp)。仅采用该驱动注册方式。设备专用 UFS、持久化、数据卷和策略操作均未引入。保持上游 VirtioMmioBlock 源码及 C++ 类型名称，按目标 XNU 编译记录另建只读模拟用的基类对象。使用 LLVM 工具将两份对象的静态初始化移至原厂类加载后执行。检查转换前后的方法表、导入和重定位属性，并拒绝与 D93AP 方法属性摘要不一致的归档。

临时补丁在 `vfsinit()` 后调用模拟入口，仅在 DEVELOPMENT 或 DEBUG 编译。需要显式选择 `madrid-qemu-block=1` 和匹配 QEMU virt 平台。初始化检查 IOStorageFamily 的真实加载结果和原类大小，使用独立的元类名称，在 IOPlatformDevice 上按第 31 个窗口的 `reg` 与 `compatible` 添加匹配。常规设备配置没有此入口。

`madrid_qemu_storage_phase` 依次记录已选实验、平台匹配、原厂扩展加载、基类核对、类注册、目录接受。即便到达 6，也只能确认目录接受匹配项。需要另外核对上游驱动首读停点、容量、扇区摘要、设备状态与 QMP 读取增量。实验只用于无有效卷的只读 QEMU 空盘。系统卷仍须遵循[上游验证策略要求](https://unixnu.com/drivers/virtio-mmio-block)。

### 原生内核的源码存储链接

链接检查从 `status.json` 核对配置名称和输出目录，再比对归档页大小及原生内核路径。只有下述已记录摘要的旧 4 KiB 清单不含编译记录摘要。新清单必须提供该字段并与已审查的方法属性摘要相符。两种页大小均以既有 4 KiB 对象报告为方法表和导入基准，实际目标取自各自的链接产物。追加 `--collection KERNEL` 时，集合须来自同一个原生内核，且集合页大小与配置相符。两种页大小都可以使用下文的首读对照命令，各自传入配套的集合和运行目录。

[隔离构建 51658889161](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51658889161/job/159682960020) 在提交 `878fe50` 生成 4 KiB DEVELOPMENT 内核，大小为 24,539,552 字节。`qemu-storage-native4` 压缩包 SHA-256 为 `141530bd47381009f3a3910caaf8d00c7b235a347b6b1939406029217802d627`。对解包目录和[编译器对象报告](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51655902347/job/159673076881)运行以下命令。

```sh
python3 tools/storage_link.py --upstream UPSTREAM --artifact NATIVE_DIR --objects storage-abi.json --out linked.json
```

`storage_link` 记录独立核对结果。驱动的 202 个导入名在原生内核中均有唯一同名定义，包括此前仅在存储基类中找到的 11 项。沿链接后的 chained fixups 检查基类和驱动的两张表，各 190 项的实际目标及认证重定位属性均与编译器报告一致。原生内核的 101 个自动初始化项中没有两份延迟构造函数。

在 `bsd_init` 的偏移 `0x488`、`0x48c` 依次找到对 `vfsinit` 和实验入口的调用。入口内有扩展加载、元类注册前后钩子和两份构造函数的直接调用点。目录发布函数有对 `IOCatalogue::addDrivers` 的调用，驱动 `start` 的偏移 `0x234` 有对上游首读检查点的调用。静态检查不能证明调用实际发生。提供同一原生内核产生的诊断集合时可追加 `--collection KERNEL`，按各自内核的 `__DATA_CONST` 相对偏移复核两张表。

[默认 16 KiB 构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51666687565/job/159708762998)在提交 `cd8e80f` 生成独立的 DEVELOPMENT 内核，大小为 24,456,296 字节。核对 `qemu-storage-native16` 压缩包 SHA-256 为 `ef4d51a6400040e2be729d3724d18b1b18d938e9ce01ac021e17199cd98574af`。归档标明 16 KiB，使用本次编译记录。两张表各 190 个方法、202 个导入和 101 项自动初始化检查通过。两个方法表在原生 `__DATA_CONST` 中的偏移为 `0xd30c0` 和 `0xd3760`。这是 `storage_link16` 的静态链接结果，运行情况单独验收。

### 默认 16 KiB 配对构建和调度复验

[同一作业](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51666687565/job/159708762998) 使用 Xcode 26.6、UniXNU `d87c345`，分别生成 DEVELOPMENT 和 RELEASE。RELEASE 构建脚本第一次链接返回 2，第二次返回 0。核对最终参考文件 SHA-256 为 `88f8f8909187067233334c2e535efc4fd44c25983203d66583716e157de0692a`。由这组输入生成的 93,683,712 字节诊断集合 SHA-256 为 `f46d617f60190a9769cf2665099675a1effe8cdd92dec68e77198353c5b798a2`。重排后的方法表和调用点通过复核。无占位符的严格重放仍缺四个 Image4 服务。

首次验证中，GDB 观察到第 17 次 PPI 27 返回，两个核的计数为 15 和 2。单独一次 TCG 调度观测未通过。在第一次定时器到进入 `_panic` 前的两个等分窗口中，定时器计数分别为 9 / 2 和 6 / 0。第二个窗口仍有两核的线程分派、切换及调度维护。记录见 `scheduler_failure16`。仅凭这份跟踪不能确定 panic 原因，也不能据此认定 CPU 1 停机。

使用相同内核和原有判定条件从头复测。两次平台初始化均返回，启动参数完整打印，五处地址转换通过。GDB 的第 17 次时钟处理已返回，计数为 14 / 3。独立 TCG 跟踪中，两个窗口定时器计数为 10 / 1、5 / 1，线程分派分别为 235 / 204、276 / 158。此次复验通过，首次失败仍保留。两个观测使用不同冷启动，未证明长期稳定。Image4 V2 注册参数与保存值一致，未验证监控服务应答。

同组内核的独立开关对照见 `source_storage16`。第 31 个 VirtIO MMIO 控制器在开启组的状态依次为 0、11、15。XNU 入口时 QMP 记录 22 次读取共 17,408 字节。首读后为 23 次共 17,920 字节，扇区摘要与全零扇区相符。根挂载失败时共 27 次 19,968 字节，驱动新增 5 次读取、失败 0 次。关闭组没有新增读取。两次 QMP 记录都没有写入。首次根查询时两组的 IOMedia 均为 0，稍后只有开启组出现 IOMedia 和 IOMediaBSDClient，各 1 个。

### 4 KiB 源码块驱动首读与反向对照

同一作业的 RELEASE 参考为 `941d59d00145f8390654ca6040734711811d383fe2ddf29338ccb1d4eba6d8d0`。XnuPrelink 生成诊断集合 `3c6ace4213e0fe66b860eac14e8c94ad5a6fdfce2e30a2414c1d1becd4ee7354`。用 `storage_link.py --collection` 复核，重排后的两个方法表及直接调用点均通过。正式 ESP 的常规启动再次打印完整参数，五处地址转换和第 17 次 PPI 27 返回通过，两核计数 15 和 2。两个调度窗口的线程分派分别为 159 / 327、175 / 308。AppleImage4 与 Image4 V2 注册成功，严格重放仍有四个 Image4 服务未绑定。

对这个集合做两组开关对照，均使用只读 ESP、菜单、DarwinBoot 和 16 MiB 全零只读磁盘。每组保持内核、EFI、信任缓存与 FDT 相同，除独立随机种子外核对 ADT 属性，仅开启组追加 `madrid-qemu-block=1`。第一组使用本地观察脚本，第二组使用以下仓库工具，独立输出目录必须为空且尚未创建。

```sh
python3 tools/storage_metadata.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --virtio-fdt FDT --catalogue --source-block on --out DRIVER_ON
python3 tools/storage_metadata.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --virtio-fdt FDT --catalogue --source-block off --out DRIVER_OFF
```

| 观察点 | 开启驱动 | 不传参数 |
| --- | --- | --- |
| XNU 入口的空盘累计读取 | 22 次，17408 字节 | 22 次，17408 字节 |
| 根查询时的 VirtIO 状态 | 11，正在配置队列 | 0 |
| 上游首读检查点 | 23 次，17920 字节 | 未到达 |
| 挂载失败时的空盘累计读取 | 27 次，19968 字节 | 22 次，17408 字节 |
| XNU 新增读取 | 5 次，2560 字节 | 0 次 |
| 最终 IOMedia 与 IOMediaBSDClient 实例 | 各 1 | 均为 0 |

两次开启时，驱动的提供者参数都指向实时注册表中第 31 个控制器。队列配置、扇区读取、首读检查点及后续异步请求的接收者地址相同。第一次请求从扇区 0 读 512 字节，设备状态为 15，返回内容的 SHA-256 与全零扇区相同。QMP 在该次调用前后恰好新增一次 512 字节读取。最终驱动报告 5 次请求、0 次失败，QMP 未记录写入或无效请求。两次关闭时均未执行延迟构造函数，未匹配该驱动。

根查找在首读之前开始。当时 IOMedia 实例为 0，后续在挂载失败时已增至 1。这解释了为什么只看根查找入口会漏掉驱动后续进展。每次最终均在 `_IOFindBSDRoot.cold.6` 报告根设备挂载失败。空盘没有分区和系统卷，尚未通过[官方 Stage 6](https://unixnu.com/porting/bring-up)。结果见 `source_storage`，不外推到默认 16 KiB、物理 UFS 或真机。

### 4 KiB 的 GPT 分区和 BSD 设备名

依照 [IOGUIDPartitionScheme 的分区检查和属性设置](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOGUIDPartitionScheme.cpp)，使用[上游 gdb-stop.py](https://github.com/UniXNU/UniXNU/blob/d87c345bbbb7e47f686d7463ad8489bd9a0138e0/scripts/qemu-entry/gdb-stop.py)记录 `IORegistryEntry::setProperty(char const*, char const*)` 调用。两次冷启动共用同一份启用源码驱动的只读 ESP 和 ADT。工具只在新目录创建两个 16 MiB 普通文件，QEMU 只读挂接。一个全零，另一个包含保护性 MBR、主备 GPT 和一个未格式化的基本数据分区。分区范围是 LBA 2048 至 30719。两者均无文件系统。

```sh
python3 tools/storage_partition.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --virtio-fdt FDT --out PARTITIONS
```

| 4 KiB 对照 | 全零盘 | 单分区 GPT |
| --- | --- | --- |
| 驱动读取请求 / 失败 | 5 / 0 | 7 / 0 |
| 最终 IOMedia 和 IOMediaBSDClient | 各 1 | 各 2 |
| BSD 名称 | `disk0` | `disk0`、`disk0s1` |
| 根设备挂载 | 失败 | 失败 |

核对 IOStorageFamily 的调用地址和实际注册表对象，排除探测期间临时出现的分区类型。`disk0s1` 对应的对象同时给出测试分区 UUID、类型和内容提示。整盘上最终选中了 GUID 分区方案。此处 UUID 由测试输入指定，只用于判定分区归属。驱动首扇区摘要、只读输入和运行后的文件内容均通过核对。两次启动都在 `_IOFindBSDRoot.cold.6` 报告挂载失败。当前诊断集合没有 `com.apple.filesystems.apfs`，也没有提供系统卷。按[官方 Stage 6](https://unixnu.com/porting/bring-up) 仍需单独证明目标卷发布、根卷 UUID 匹配、挂载和 launchd 启动。证据见 `partition_control`。

### 同一次启动中的分区注册和根设备等待

4 KiB 额外复测使用与开启组相同的 ESP 和单分区 GPT。工具同时读取 `_BootArgs`、内核 `_msgbuf` 和 IOStorageFamily 属性。内核参数与菜单一致。`/chosen` 既没有 `root-matching` 也没有 `boot-uuid`。在同一次启动中，内核于 10.013511 秒请求 `IOProviderClass=IOMedia` 且 `Content=Apple_HFS`，70.019445 秒仍在等待。两条内核消息相隔 60.005934 秒，未与调试器计时混用。

`root_lookup_gpt` 同时记录了该次启动中的 `disk0` 和 `disk0s1`。两者的 Content 均不符合上述查询。这个结果解释了当前未格式化 GPT 对照中的等待，并不能推断真实系统卷的挂载结果。上游 [make-dt.py](https://github.com/UniXNU/UniXNU/blob/d87c345bbbb7e47f686d7463ad8489bd9a0138e0/scripts/qemu-entry/make-dt.py) 可通过 `--root-match-volume-uuid` 写入实际卷的匹配条件。这里没有将测试分区 UUID 用作系统卷 UUID。

默认 16 KiB 的两个冷启动共用同一只读 ESP，见 `partition_control16`。全零盘有 5 次驱动请求，发布 `disk0`。单分区 GPT 有 7 次请求，发布 `disk0` 和 `disk0s1`，分区的类型与 UUID 均与输入一致。两个启动的失败读取均为 0，`/chosen` 未提供根匹配或启动 UUID。内核均查询 `Apple_HFS`，到再次报告等待为止分别经过 60.006288 秒、60.005588 秒。两次都在 `_IOFindBSDRoot.cold.6` 报告挂载失败。

### 只挂载原始 ESP 时的根查询与定时器

在两种页大小下各另做一次冷启动。只接入正式只读 ESP，不提供测试盘。使用同一版 [上游 GDB 观察工具](https://github.com/UniXNU/UniXNU/blob/68ce043acc774480778e968da1fb05d04cf8dd6b/scripts/qemu-entry/gdb-stop.py) 和两个 Cortex-A710 虚拟核。原始集合仍来自 `d87c345`。主机同步到 `68ce043` 时仅有 macOS 启动相关变更，观察工具的文件摘要相同。

```sh
python3 tools/root_stop.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --capture NEW_TRACES --out STOP.json
```

`RESULT` 为同页大小已完成的 `platform_init.py` 结果目录。用 `--replay TRACES` 替换 `--capture NEW_TRACES` 可重放原始 GDB 与串口记录。16 KiB 用复验目录作基准，另传 `--esp` 指向首次调度实验的 ESP。两份 ESP 的载荷、菜单与内核逐项比对，设备树只允许随机种子不同。还核对 DarwinBoot 交接、页表配置、XNU 内存中的启动参数与日志。原始观察文件的摘要见 `no_disk_stop`。

| 页大小 | 请求时间（秒） | 再次等待（秒） | 间隔（秒） | CPU 0 / 1 定时器累计 | sched_tick |
| --- | ---: | ---: | ---: | ---: | ---: |
| 4 KiB | 9.514862 | 69.521108 | 60.006246 | 18 / 3 | 483 |
| 16 KiB | 9.432006 | 69.437367 | 60.005361 | 18 / 4 | 483 |

时间来自各自的 XNU 消息缓冲区。两次均请求 `IOMedia` 的 `Content=Apple_HFS`，在首次 `_panic` 停止，返回地址落在 `_IOFindBSDRoot.cold.6`，原因为 `Failed to mount root device`。这和上面的空白 GPT 分区实验有相同的根匹配条件。两次都记录到 `_timer_resync_deadlines`、`_setPop`、`_ml_set_decrementer`、线程分派、维护、根查询与 `_rtclock_intr` 的首次进入，未观察到 `_timer_set_deadline`。停止时 IRQ 阶段为 0，ID 为 1023。累计值无法证明每个窗口都有双核定时器中断，也不能据此解释此前另一次 TCG 观测的 panic。保留原分窗判据和失败记录。

### 同一次 TCG 冷启动中的定时器重设与根挂载失败

按 [上游 ArmCpu 中的 PPI 27 处理](https://github.com/UniXNU/ArmCpu/blob/13a27d44b1693cfe9073af6ab6264f8a307eccf7/ArmCpu.cpp#L1308-L1314) 和 [XNU 12377.121.6 的 rtclock.c](https://github.com/apple-oss-distributions/xnu/blob/xnu-12377.121.6/osfmk/arm/rtclock.c) 核对定时器入口与设定时刻，并审查 [sheng 的组件选择](https://github.com/UniXNU/UniXNU-sheng/blob/a9c02a6c2ed1648cc15b93a6afe209f6fcc630b8/board.toml)。沿用 Madrid 原始 ESP、虚拟 CPU 和启动参数。主机跟踪到 `05f072f`，新增变更仅更新 GopFramebuffer 引用，两个原生内核仍构建于 `d87c345`。

```sh
python3 tools/timer_timeline.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --capture NEW_TRACES --out TIMING.json
```

参数同上一个实验，16 KiB 指定首次调度实验的 `--esp`。用 `--replay TRACES` 可重放。首次试采加入高频空闲入口，日志超限，已舍弃。正式观察只跟踪选定的函数入口。记录原始 TCG 事件和寄存器，按首个停止点截断。工具保存失败记录后退出 1。常规调度验证的停点、分窗及合格阈值不变。

两个新样本中，`_panic` 的 X0 均指向根挂载失败字符串，X30 对应 `_IOFindBSDRoot.cold.6` 调用点。两次都在 CPU 0 停止。以下窗口从第一笔定时器事件起，将原调度观察点的事件按数量平分。额外观察点不改变分界。两个窗口的时长可能不同。

| 页大小与窗口 | 两核定时器入口 | 两核线程分派 | CPU 1 重设请求 | CPU 1 在前次期限前再次请求 | CPU 1 已到前次期限 |
| --- | --- | --- | ---: | ---: | ---: |
| 4 KiB 第一窗 | 10 / 3 | 188 / 324 | 330 | 326 | 3 |
| 4 KiB 第二窗 | 7 / 1 | 191 / 317 | 318 | 316 | 1 |
| 16 KiB 第一窗 | 9 / 3 | 293 / 215 | 222 | 218 | 3 |
| 16 KiB 第二窗 | 7 / 0 | 297 / 207 | 207 | 206 | 0 |

核对 `_timer_resync_deadlines → _setPop → _ml_set_decrementer` 的直接调用，以及 ArmCpu 到 `_rtclock_intr`、再到 `_timer_intr` 的分支与实际返回地址。对两个集合分别核实 `_setPop` 读取时间后的指令，调用 `_ml_set_decrementer` 时 X8 是计算出的期限，X0 是延时。X8 减 X0 还原本次采样时刻。只比较同核同窗的相邻请求，所以每窗可比较数比请求数少一。

两个核同时进入相同地址时，TCG 的寄存器块与事件头可能异序。先在未重叠的样本中核对从当前线程读取的 CPU 数据指针 X20 在核内唯一、核间不同，然后按该指针配对。4 KiB 有一组并发请求，16 KiB 有两组，其中一组顺序相反。第二个 16 KiB 窗口的 CPU 1 有 204 对无需重排即可判断，另外两对涉及这组异序记录。

16 KiB 第二窗仍未满足双核定时器判据。CPU 1 有 207 次分派和 98 次调度维护，206 对相邻请求均在前次期限前采样。两个样本内所有可比较的已到期对之间均有时钟中断入口。没有覆盖跨窗请求、各窗最后一个请求之后的期限或硬件实际写入时刻。现有证据不足以判定丢中断、长期稳定或推断更早一次失败的原因。两次启动均无法挂载根卷。

### 虚拟定时器写入和 GICv3 输入

在另外四次冷启动中，给同一命令加上 `--timer-writes` 或 `--backend`，每次使用独立输出目录。前者观察 `_ml_set_decrementer` 的回调和直接写入分支、`MSR CNTV_TVAL_EL0` 的下一基本块，以及返回 `_setPop` 的位置。后者还记录 QEMU 的 `arm_gt_tval_write` 和 `gicv3_redist_set_irq`。原始 ESP、内核和分窗依据保持不变。本批 `settings.json` 仅保存 TCG 跟踪参数。两项后端事件由原始日志逐行核对。后续采集同时记录并复核 `-trace` 参数，历史文件保持原样。观察只到首个 panic，四次均因根挂载失败退出，报告均为 `qualified=false`。

在每个核上，逐次核对请求、直接分支、写入后的寄存器值和返回时的栈指针。四次均未观察到替代回调。下表的写入数包括从首个内核观察点到首个时钟中断之前的写入。只有后两次还核对了模拟器内部的写入事件。该事件不附带 CPU 编号，因此按两核合计的值和出现次数进行比较。

| 观察范围 | 页大小 | 直接写入 | 观察到返回 | 第一窗时钟入口 | 第二窗时钟入口 |
| --- | --- | ---: | ---: | --- | --- |
| TCG | 4 KiB | 1172 | 1172 | 10 / 3 | 7 / 1 |
| TCG | 16 KiB | 1162 | 1162 | 12 / 2 | 7 / 1 |
| TCG 和 QEMU 后端 | 4 KiB | 1168 | 1167 | 11 / 1 | 7 / 2 |
| TCG 和 QEMU 后端 | 16 KiB | 1157 | 1157 | 11 / 1 | 7 / 2 |

4 KiB 后端组中，CPU 1 最后一笔写入的下一基本块紧接着 CPU 0 的 panic。该笔写入已由 QEMU 记录，未在停止点前观察到返回。未将其计为完成返回。两次 16 KiB 观察分别识别到 3 次和 1 次写入后的[基本块执行前中止](https://github.com/qemu/qemu/blob/v11.2.0/accel/tcg/cpu-exec.c)。仅当下一事件的 CPU、基本块地址、PC、寄存器和 PSTATE 全部一致时才将其作为重试单列。

按 [QEMU 定时器实现](https://github.com/qemu/qemu/blob/v11.2.0/target/arm/helper.c) 和 [GICv3 重分发器](https://github.com/qemu/qemu/blob/v11.2.0/hw/intc/arm_gicv3_redist.c) 核对事件含义。排除首个跟踪内核地址前的固件活动，4 KiB 和 16 KiB 后端组在首个时钟入口前分别有 32 和 31 个 CPU 0 的 PPI 27 完整脉冲。尚未确认当时的中断屏蔽和使能状态。从包含首个时钟入口的脉冲开始，两组均观察到 CPU 0 的 18 个、CPU 1 的 3 个高电平区间，每个区间恰有一次该核的 `_rtclock_intr` 入口。

只观察 TCG 的两组在第一窗的 CPU 0 各有一对相邻请求，在前次软件期限到达后再次采样，中间未见时钟入口。XNU 读取时间在先，QEMU 写入相对定时器时重新取当前计数。两者的起点可能不同，不能据此推定丢中断。四次新观察均满足局部分窗判据，之前第二窗缺少 CPU 1 时钟中断的两次失败仍然保留。

### APFS 依赖的严格预链接

先用 [UniXNU 的依赖闭包和重定位实现](https://github.com/UniXNU/UniXNU/blob/d87c345bbbb7e47f686d7463ad8489bd9a0138e0/kits/XnuPrelink/fileset_emit.py)核对 D93AP 24A446 的原始依赖，再审查 [sheng 的存储启动次序](https://github.com/UniXNU/UniXNU-sheng/blob/a9c02a6c2ed1648cc15b93a6afe209f6fcc630b8/package/SourceStorage.cpp)。这里只在离线重放时增加 `com.apple.filesystems.apfs` 根项，它同时引入 AppleARMWatchdogTimer 和 AppleEffaceableStorage。未执行其他设备的存储初始化。

```sh
python3 tools/storage_prelink.py --upstream UPSTREAM --phone D93AP --tablet J820AP --native NATIVE --reference RELEASE --kernel KERNEL --out STORAGE_REPORT.json
```

使用同组原生内核、RELEASE、诊断集合和配对记录。两次严格预链接均未配置占位符。第一次沿用原有符号配对。第二次在临时目录提供新的设备符号表，用上游匹配器重新生成配对，核对两次的原始输入、保留组件和早期注册。只保存 JSON 报告。

| 4 KiB 额外依赖 | 首次未绑定的引用 | 复验未绑定的引用 |
| --- | ---: | ---: |
| APFS | 8 | 0 |
| AppleARMWatchdogTimer | 1 | 0 |
| AppleEffaceableStorage | 0 | 0 |
| 原有 Image4 | 4 | 4 |

九处存储引用指向八个原生定义。使用两个 24A446 缓存的同尺寸常量表、相邻导入和[上游已审查的 J820AP 记录](https://github.com/UniXNU/UniXNU/blob/d87c345bbbb7e47f686d7463ad8489bd9a0138e0/kits/XnuPrelink/fixtures/fileset-24A446-symbols.json)核对。另以历史 23F77 的同名导入邻项辅助审查函数身份。对两个释放函数检查清零与释放调用，对线程字段读取检查指令差异，对事件记录检查调用目标和引用位置。

APFS 的两个槽位都需要 SMR 时钟对象。D93AP 中六个 VFS 函数引用同一对象，初值为两个 2。两个页大小的原生内核中，`_apfs_smr` 和 `__vfs_smr` 指向该对象，`_vfs_smr` 则保存其地址。复验检查重排后的对象、看门狗回调、九处实际目标和重定位属性。

`storage_prelink` 记录此项结果。严格重放因四个 Image4 依赖仍以非零状态退出。未写入或启动带 APFS 的内核集合，前述 GPT 实验使用的集合保持不变。

默认 16 KiB 的首轮严格重放已由配套 RELEASE 通过 `reference-order` 解析 `_cluster_max_io_size`。初版检查误将已有配对当作异常。更新后只在符号、绑定来源、零偏移和原生地址全部吻合时保留这一项，其他已有配对仍需审查。其余七个 APFS 引用和一个看门狗引用通过重配解决，两种页模式下最终检查的九处引用相同。结果见 `storage_prelink16`，仍只有四项 Image4 缺失。没有运行带 APFS 的集合。

## 五个导入槽

按 [UniXNU 24A446 策略](https://github.com/UniXNU/UniXNU/blob/3f02e3456d2b9ae254108d70fb49ee6c8fe3e4b3/scripts/policies/ipados-27.0.1-24A446/prelink-regression.json)核对 J820AP 对照。严格重放读取同一组镜像与配对文件，移除报告函数参数，核对输入摘要、闭包、页大小、初始化表、匹配器签名和缺项。重放仅写报告。有缺项就以非零退出。上游诊断集合保留报告入口断点，不能作为可加载或已获运行资格的镜像交付。

- AppleARMPlatform `0x18b18` 的六参数字典 RPC 参考了[经审查的 shennong 实现](https://github.com/YX2748198202-lab/UniXNU-shennong/blob/4445f17c7d430432b89f8fd274a2037c80b9579b/profiles/os/ios-27.0.1-24A446-iphone16pro/patches/xnu/shennong-platform-rpc.patch)和 [Apple IORPC 定义](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/IOKit/IORPC.h)。核对 D93AP 的 480 字节函数摘要、调用槽认证字段、消息标识、请求 140 字节和带尾部的接收空间 152 字节。拒绝旧的同名五参数平台调用。集合中按独立移动的可执行段检查最终目标。主机测试覆盖直接派发、Invoke、错误回复、空对象、对象类型和引用释放，尚无远端服务实际应答证据。
- Image4 `0x3140` 至 `0x3158` 四个入口分别为 32、24、108、120 字节。逐槽核对两套 24A446 输入的函数长度和规范化指令。[上游 macOS 27.3 兼容补丁](https://github.com/UniXNU/UniXNU/blob/3f02e3456d2b9ae254108d70fb49ee6c8fe3e4b3/profiles/os/macos-27.3-26C5035r/patches/xnu-12377/macos-darwin26-kpi.patch)在没有监控服务时报告失败。[同机型的其他移植记录](https://github.com/YX2748198202-lab/UniXNU-shennong/blob/4445f17c7d430432b89f8fd274a2037c80b9579b/porting.toml)也未给出经验证的 iOS 服务实现。缺少适用于 D93AP 的服务契约和后端证据，保留未绑定状态。

### APFS 分区类型和驱动匹配条件

[上游的预链接工具](https://github.com/UniXNU/XnuPrelink/blob/0ac4483f0ae82dda136c6fb831e43ddeb7924c30/fileset_emit.py) 在移除非根依赖的硬件驱动配置后，还会逐项过滤未保留的目标。为检查过滤结果，`storage_prelink.py` 读取原厂和重新配对后集合的 `__PRELINK_INFO`，比较排序后按二进制 plist 编码的完整 `IOKitPersonalities`。两种页大小均保留 IOStorageFamily 的五项和 APFS 的七项。AppleARMWatchdogTimer 与 AppleEffaceableStorage 没有发布硬件匹配项。两次严格预链接仍缺四个 Image4 服务，退出码为 1。只在内存中检查新增的 APFS 组件。

| APFS 配置名 | IOMedia 的匹配属性 |
| --- | --- |
| AppleAPFSContainerScheme | `Content Hint=7C3457EF-0000-11AA-AA11-00306543ECAC` |
| AppleAPFSContainerSchemeWholeDisk | `Whole=true` |
| AppleAPFSContainer | `Content Hint=EF57347C-0000-11AA-AA11-00306543ECAC` |
| AppleAPFSRecovery | `Content Hint=52637672-7900-11AA-AA11-00306543ECAC` |

另三项分别要求 AppleAPFSMedia、AppleAPFSVolume 和 IOResources，并依赖 IOBSD。分区方案与容器的两个标识不同。直接把分区类型当作卷标识无法证明已发布可挂载的卷。

```sh
python3 tools/storage_partition.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --virtio-fdt FDT --apfs-type-control PARTITIONS --out TYPE_CONTROL
```

`PARTITIONS` 为前述 Basic Data 对照目录。`TYPE_CONTROL/esp` 仅用于核对载荷和设备树。脚本复验旧 GPT 的观测与镜像后，实际从 `PARTITIONS/esp` 启动，保持 ADT 种子、菜单和诊断内核完全相同。新建的 16 MiB 模拟盘只更改主备分区表中的类型 GUID 和相关 CRC，分区 UUID 不变，分区内容全零。两次 QEMU 冷启动都未加载 APFS。驱动均请求读取七次，失败零次。`disk0s1` 的 `Content` 与 `Content Hint` 都为第一行的 GUID。内核独立请求 `IOMedia` 的 `Content=Apple_HFS`，4 KiB 和 16 KiB 分别经过 60.004841 秒和 60.005320 秒后重试，最终均由 `_IOFindBSDRoot.cold.6` 报根挂载失败。这里只确认类型值与离线观察的匹配项一致，未验证驱动匹配、容器探测、系统卷发布或启动。

### Image4 注册与服务

核对 [UniXNU 的 macOS 补丁](https://github.com/UniXNU/UniXNU/blob/d87c345bbbb7e47f686d7463ad8489bd9a0138e0/profiles/os/macos-27.3-26C5035r/patches/xnu-12377/macos-darwin26-kpi.patch)后审查过三处移植实现。[iceland](https://github.com/mzakamin-hub/UniXNU-iceland/blob/b30c798718c4750cd07110b6b76572f519745c65/drivers/xnu/libkern/image4/image4_v2.c) 的四个函数仅返回参数无效或监控调用失败。[Switch](https://github.com/brunostjohn/ios-on-switch-lmao/blob/ba7e0fb06767c24f1c5a6ea8a648b6cad55d60b3/kernel/xnu-12377.121.6/libkern/image4/image4_v2.c) 只注册接口。[mondrian](https://github.com/Emilelu/UniXNU-mondrian/blob/dbef68d61974ff5e39310f653d148679b9d67fda/docs/research/ios27/PRELINK-CLOSURE.md) 也记录了 evaluate 定义缺失。未从这些实现确认 iOS 监控服务后端，保持原有严格检查。

严格重放同时读取每个内核的 `__LINKINFO,__symbolsets`，分别核对两份原厂集合、原生 XNU 和最终集合中的 XNU。D93AP 和 J820AP 的这段数据完全相同。24A446 的 `com.apple.kpi.private` 27.0.0 声明六个 Image4 V2 名称。当前 XNU 的 `com.apple.kpi.libkern` 25.5.0 只声明注册入口，原生内核与预链接后也只有该入口具备同名定义。检查按所属内核的段和节取数，全文件字符串搜索会混入原厂遗留数据。

相差的五个名称是 `_image4_v2_evaluate`、`_image4_v2_load_diavlo_root_ca`、`_image4_v2_load_local_policy`、`_image4_v2_roll_nonce` 和 `_image4_v2_set_nonce_digest`。接口目录不含调用地址或参数签名，不能按名称顺序给四个导入槽赋值。实际缺项按严格重放计数，候选仍有四个。上游 [Darwin 26 KPI 补丁](https://github.com/UniXNU/UniXNU/blob/5bb9d48032176c21a7c6e6d5defbe60c5dec9b66/patches/xnu-12377/darwin26-kpi.patch)单独提供 V2 注册和指针保存逻辑。

复用一次完成的运行目录 `RESULT` 以及对应的预链接 `KERNEL`，输出到新目录 `IMAGE4`。旧对照追加 `--control`。

```sh
python3 tools/image4_registration.py --upstream UPSTREAM --kernel KERNEL --runtime RESULT --out IMAGE4
```

工具核对 V2 注册槽 `0x3138` 的重定位目标与认证字段、内核初始空指针及 ESP 前后摘要。QEMU 在只读 ESP 下经 UniXNU 菜单和 DarwinBoot 启动，分别跟踪 AppleImage4 和 Image4 的注册入口，按调用者代码段和参数常量段判定来源。在 `_IOFindBSDRoot` 读取内核保存值。两个旧对照、默认 16 KiB 及两份 4 KiB 候选的 V2 参数与保存值均为 `0xfffffff0083ac7f8`。候选的旧版注册参数为 `0xfffffff008068080`。本次验证覆盖注册路径，未验证四项监控服务应答。

## 复现

### 配对构建

[内核工作流](../.github/workflows/kernel.yml)将 16 KiB 放在矩阵首位，限制同一矩阵一次运行一个配置。每个作业在同一上游检出和同一配置目录中分别生成原生内核与 RELEASE 参考。下载时按同一作业的 `native-only-<config>` 和 `reference-<config>` 配对。第一轮推送构建使用 Apple Silicon。若需重跑单个推送作业，第二次尝试使用 Intel 主机交叉编译相同的 arm64e 目标。手动触发沿用所选主机，历史 23F77 始终使用 Apple Silicon。

Intel 主机仅执行 24A446 内核与参考构建，使用 Xcode 的 iPhoneOS SDK 和编译记录，优先使用已有的 CMake、Ninja 和 unifdef。参考了 [UniXNU 内核构建步骤](https://github.com/UniXNU/UniXNU/blob/5bb9d48032176c21a7c6e6d5defbe60c5dec9b66/scripts/unixnu/kernel.py)和[经审查的 shennong 主机依赖检查](https://github.com/YX2748198202-lab/UniXNU-shennong/blob/4445f17c7d430432b89f8fd274a2037c80b9579b/.github/workflows/iphone-kernel.yml)。主机工具可用性、内核编译结果和 QEMU 运行分别记录。

### 运行与严格重放

从设备仓库执行。上游工作树要带有对应的 XnuPrelink，QEMU 固件使用与上游脚本相同的 share/qemu 布局。每次选用新的输出目录。两个页大小分别使用同一次构建的原生文件、相邻的 kernel.json 和 RELEASE 参考文件。手机与平板原始输入单独校验，平板只参与交叉核对。

```sh
set -e
for k in 16 4; do
  page=$((k * 1024))
  src="../inputs/${k}k"
  python3 tools/kernel_platform.py --platform-rpc --upstream ../UniXNU --page "$page" \
    --phone ../inputs/D93AP.macho --tablet ../inputs/J820AP.macho \
    --native "$src/kernel.macho" --reference "$src/release.macho" --out "../runtime-kc-$k"
  python3 tools/platform_init.py --runtime --upstream ../UniXNU --page "$page" \
    --kernel "../runtime-kc-$k/kernel.macho" --trust ../inputs/StaticTrustCache \
    --unixnu-efi ../efi/UniXNU.efi --darwinboot ../efi/DarwinBoot.efi --out "../runtime-$k"
done
```

严格重放按页大小独立执行。以下示例检查 16 KiB。历史对照改用 v0.5.7 的集合生成方式和 `--control` 启动，输出 `control.json`。通过对照检查不代表通过本版验收。

```sh
python3 tools/binding_audit.py --upstream ../UniXNU --native ../inputs/16k/kernel.macho \
  --kernel ../runtime-kc-16/kernel.macho --phone ../inputs/D93AP.macho \
  --tablet ../inputs/J820AP.macho --out ../strict-16.json
```
