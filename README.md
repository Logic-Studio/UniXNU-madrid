# Madrid · Xiaomi 18 Pro Max

本仓库为 SM8975 Art v2 定义 iOS 27.0.1 24A446 的 V57AP 设备配置，使用标准版 iPhone 17 的 `iPhone18,3` 身份。板级接线来自本次提取的 Madrid 官方 OTA。构建、核验和硬件运行的范围分别记录在 [porting.toml](porting.toml)。

**当前仅用于主机开发。** 真实内存范围、主备 GPT、固件交接和板级电源时序未确认。设备树保留 CPU0、计时器和中断控制器，其他控制器等待硬件核验。仓库不提供刷写或分区修改操作。

## V57AP 内核启动进度

**QEMU 已识别两份 APFS 卷并挂载 OS，根卷认证返回 `EAUTH`（80）。** XNU 设置根 vnode 后，在 `bsd_init` 里触发 `rootvp not authenticated after mounting`。内核没有创建 PID 1，也没有调用 `/sbin/launchd`。以下五组测试使用 QEMU 11.2，XNU 均未发起写入。前两组为当前三盘配置，后三组为较早的存储对照。[启动记录](evidence/qemu-v57ap-storage.json)分别列出对应的构建、固件与结果。

| 启动方式 | XNU 读请求 | 读失败 | 找根 | 挂载 | 根认证 |
| --- | ---: | ---: | ---: | ---: | ---: |
| [`f04e2e1`](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52446956254) · 直连三盘，单核 | 311 | 0 | 0 | 0 | 80 |
| [`f04e2e1`](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52446956254) · 直连三盘，八核 | 311 | 0 | 0 | 0 | 80 |
| [`f1f6506`](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52332464800) · ArmVirt 与 Madrid 虚拟 LUN，先发布 SystemOS | 290 | 0 | 0 | 0 | 80 |
| [`d459ea9`](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52317592098) · ArmVirt 与 Madrid 虚拟 LUN 0 和 4 | 220 | 0 | 0 | 0 | 80 |
| `8c38659` · AAVMF 与两份直接挂载的 VirtIO 介质 | 281 | 0 | 0 | 0 | 80 |

### 当前三盘结果

`linux_24a446_three_disk` 记录了使用 [`01c5112`](https://github.com/Logic-Studio/UniXNU-madrid/commit/01c5112926a19198ba2fa2f3701ea4004cd974db) 主机程序的两次启动。按[七项输入方法](#24a446-的七项输入)在 Linux 上使用 ipsw v3.1.758 处理两份容器，UniXNU 读出的两块原盘和解压内核都与配置摘要匹配。两次启动共用同一份 Data Overlay。

| OS.dmg | SystemOS.dmg | Data Overlay |
| --- | --- | --- |
| Read Only | Read Only | Writable |
| XNU 读取 199 次 | XNU 读取 82 次 | XNU 读取 30 次 |

两轮读取数相同。两块原盘均为只读 raw 设备。Data 保持第 0 代，未确认挂载。在单独的 ARM64 测试中，向 Data 副本写入一个 4 KiB 测试页并刷盘后，冷启动读回成功。该测试没有运行 XNU。

两轮 XNU 都向主屏和背屏送出了测试图，收到了两路触控和键盘事件。主机逐像素核对了 1208×2624 和 596×976 两幅画面。八核时七个副核均上线并收到中断。两轮都在挂载期间读盘 100 次，根认证期间没有新增读写。返回 80 后进入 `panic`，随后才出现调试器的未定义指令异常。没有观察到 PID 1、`launchd` 或 EL0。

### 其他对照

`systemos_first_xnu` 记录了 `f1f6506` 的实际启动。XNU 在匹配 OS 前确认 SystemOS 的 UUID 和父设备，`_madrid_qemu_systemos_stage` 达到 4。SystemOS 的读取从 11 次增至 81 次，读到了卷超级块，IOStorageFamily 请求的块设备和字符设备从 4 对增至 6 对。第二个卷已经发布，尚未确认 SystemOS 挂载或 dyld 加载缓存。

这一版在 `vfs_mountroot` 期间提交 100 次读请求，在根认证期间没有提交新的块请求。APFS 报告找不到根哈希清单、无法从设备树取得根快照名称、找不到默认根快照，并要求根哈希认证。调整卷发布顺序后，认证仍然返回 80。

离线检查中，`/sbin/launchd` 的 150 页和 `/usr/lib/dyld` 的 347 页均与原文件的签名页哈希匹配，两个 CDHash 都在配套静态信任缓存中。`launchd` 的 10 个直接依赖均出现在 SystemOS 的 arm64e 共享缓存索引中。递归追踪覆盖 13 份子缓存中的 56 个库，461 条非弱引用均有索引。12 条弱引用中只有 `libobjc-env.dylib` 未找到索引。两份程序的文件权限为 0755。这些离线结果尚未验证进程执行或动态链接。

在 `c4679f6` 集合的两次 QEMU 启动中，Dodge 三盘和 Madrid 双 LUN 都读取了 OS 事务 499 的检查点、映射、活动卷头和空快照树。两次找根与挂载均返回 0，根认证均返回 80。原厂 `launchd` 和 `dyld` 的大小、UUID 与 SHA-256 都与 [Dodge 的 24A446 运行报告](https://github.com/lihenggui/UniXNU_dodge_SM8750/blob/cbb24e273a8fd119cf9f171ab132ca59b5ddc88f/reports/public/ipados27-qemu-storage-userspace.json) 一致。Dodge 使用 iPad17,3，两个系统盘及根卷信任策略不同。该对照只确认这两个用户态程序的版本。

原始 OS 卷没有封印标志或快照。另一份 SystemOS 卷的封印与配套的 `cssy` 摘要一致。恢复清单列出的 `isys`、`msys` 和 `cssy` 都需要个性化。原厂 `DeviceTree.v57ap.im4p` 解包后，`boot-manifest-hash` 是 48 个零字节，启动对象清单节点也没有有效条目。QEMU 里实际交给 XNU 的设备树匹配 OS，且已映射信任缓存，但缺少启动清单摘要、启动对象条目和快照字段。当前没有配套的个性化签名清单。尚未证明补齐任一单项就能通过认证。参见 Apple 的[签名系统卷](https://support.apple.com/guide/security/signed-system-volume-security-secd698747c9/web)和[系统软件授权](https://support.apple.com/en-gb/guide/security/secf683e0b36/web)说明。

[fuxi 的 V57AP 配置](https://github.com/UniXNU/UniXNU-fuxi/blob/d08cae9ddeb20d9f0df73639fa47c41fe0998d79/os-profiles/ios-27.0.1-24A446-v57ap/profile.toml)与 Madrid 的两份卷摘要和 UUID 一致。[fuxi](https://github.com/UniXNU/UniXNU-fuxi/blob/main/porting.toml#L82-L92) 和 [sheng](https://github.com/UniXNU/UniXNU-sheng/blob/main/porting.toml#L349-L359) 记录了平台自己的签名根卷策略和 Data 卷。它们的启动结果不能用来推断这里的原厂 `FSIOC_KERNEL_ROOTAUTH` 已返回 0。后续先核对安装后的系统卷、根快照和匹配的有效启动清单，再跟踪 PID 1。

本地严格预链接的 24A446 集合加载了原厂 CoreTrust、Image4、Image4 V2 和 AMFI。四个接口均已注册，静态信任缓存也已加载。CI 的开源内核对照缺少原厂扩展，仍会在信任缓存初始化时报 Image4 接口缺失。两组测试使用不同的输入。

对 `4455cdb` 的两次完整集合跟踪中，QEMU 8.2 无盘与 QEMU 11.2 双盘的 75 个首次执行点顺序一致。按 `kmod_info_t` 的入口记录，IOStorageFamily 和六个安全扩展先后执行，IOBSD 发布后还进入了压缩扩展和 APFS。APFS 与四个 I/O 框架均已绑定 `_kernel_task` 和 `_PAGE_SHIFT_CONST`，运行时任务存在，`page_size` 为 16384，两个页移位值都是 14。检查依据是[同版 fuxi 的挂载记录](https://github.com/bangprovn/ios-fuxi/blob/main/docs-lanes/ios27.md)中提及的导入符号。该对照没有存储驱动，尚未进入根认证。

[只读根盘对照记录](evidence/qemu-v57ap-storage.json)显示，不含虚拟块驱动的内核在有盘和无盘时都会进入 `IOFindBSDRoot` 的服务等待。给 QEMU 加盘后，两个虚拟设备各收到 22 次读取，此后计数不再增加。单独运行锁定版 VirtIO 队列时，QEMU 8.2 和 11.2 都读回了两份原始卷的全部有效超级块及首尾窗口，写入均为零。磁盘读取、XNU 挂载、根认证和启动用户空间分别记录。

按 [UniXNU 完整性策略](https://unixnu.com/concepts/security) 和 [同版 fuxi 配置](https://github.com/UniXNU/UniXNU-fuxi/blob/d08cae9ddeb20d9f0df73639fa47c41fe0998d79/os-profiles/ios-27.0.1-24A446-v57ap/profile.toml#L46-L59) 使用 `sha2-384`、`osenvironment=main`、32 位的 `amfi-only-platform-code=1` 和 `manifest-properties` 节点。保留完整的 `AppleSecurityExtension` 依赖和原始入口，由 XNU 自行注册接口。没有借用其他内核缓存的 AMFI 初始化地址。

[XNU 的初始化代码](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/arm64/machine_routines.c#L3377-L3399) 要求 `/chosen/kernel-ctrr-to-be-enabled` 明确描述 Apple CTRR 硬件能力。参考 [同一 V57AP 版本的对照记录](https://github.com/hanzi123-bilp/unixnu-fuxi/blob/7ad2052a5ee8883a4abd0f97b46b203f241f6213/evidence/v57ap-24A446-ctrr.json)，SM8975 和 QEMU virt 将这一项表示为 4 字节零。缺项时完整集合在 `ml_unsafe_kernel_text` 触发 0xbffc 断言。补齐后同一内核经过 `sdt_init` 和 `fbt_init` 进入 `IOKitBSDInit`。该项只描述平台能力，不改动内核断言、证书、签名验证或信任缓存。

## QEMU 虚拟硬件

**24A446 整盘 XNU 已实际使用双屏、输入、声卡、随机数和可选的隔离网卡。** [整盘实测](evidence/qemu-peripherals.md)列出了设备收发、像素摘要、各核中断和启动结果。1、2、4、8 核都已挂载根卷。八核加受限网卡时有七个非存储 VirtIO 设备和两个块设备工作。每个副核都收到了核间中断。根卷仍在认证阶段返回 80，测试画面不是 iOS 桌面。

在主仓库中运行以下命令。编译需要 Clang、LLD、QEMU AArch64 和与本仓库并列的锁定版 UniXNU、QcomQshSensors。每次使用新的输出目录。

```sh
python3 tests/qemu/hardware_suite.py --output out/peripherals --sdl --ufs
python3 tests/qemu/hardware_suite.py --prebuilt out/peripherals/guests --output out/replay --sdl --ufs
python3 tests/qemu/input_live.py --elf out/peripherals/guests/input.elf --output out/live
```

前两条命令分别编译并运行测试、复用同一批 ELF。可选的 `--sdl` 通过虚拟视频后端测试窗口程序。`--ufs` 使用生成的两块虚拟盘，QEMU 11.2 检查 16 次传输及损坏的备份 GPT，8.2 仅检查错误的响应长度能否被拒绝。第三条命令打开两块交互屏幕，按住鼠标左键移动可画点。实时模式只保存事件计数。完成后可打开每轮的 `index.html` 查看双屏实测画面、试听音频并查阅分项结果。完整数据见 `hardware.json`，触控前后的实测画面见 `touch/*.png` 和 `tablet/*.png`。

| 独立 ARM64 客体 | 检查内容 |
| --- | --- |
| 多核、时钟、随机数 | 1、2、4、8 核 PSCI、GICv3 SGI 与 PPI、PL031 闹钟、VirtIO RNG 队列 |
| 电源与 USB | 副核关停、重新上线及两次 WFI 唤醒。xHCI 枚举键盘和平板，分别核对 6 份中断报告、输入事件及 USB 抓包 |
| 双屏和触控 | 两路 VirtIO GPU 2D 输出同时显示，逐像素校验 1208×2624 与 596×976 两屏，分别测试鼠标和每屏 10 指、键盘 |
| 音频与触觉 | 三声道混音、48 kHz 双声道 WAV 回读、触觉脉冲和停止时序 |
| 网卡与基带 | 受限网络内的 ARP 收发和抓包、合成 SMP2P、GLINK 和 QRTR 服务重连 |
| 传感器与相机 | 五类合成 SSC 输入到 HID，四路合成 NV12 输入、软件页表读取和预览回传 |
| 同时接入 | 七个现代 VirtIO 设备共存，使用与 QEMU 内核相同的 C++ 传输代码，逐项检查设备响应 |

独立测试不加载 iOS。测试用的 GPU 只提供 2D 输出，摄像头、基带、触觉和传感器使用合成输入或输出。它们不操作手机、宿主摄像头、物理网卡、麦克风或振动器。

在下文整盘启动命令中加 `--peripherals` 可接入 RAM framebuffer、USB 键盘和平板、双输出显卡、两块绝对坐标输入设备、VirtIO 键盘、静音声卡和随机数设备。加 `--display sdl` 显示固件画面。网卡仅由 `--isolated-net` 开启，使用 QEMU 的受限用户网络，不做端口转发。设备实例、队列状态、GOP 交接及内核 I/O 分别记录在 `observed.json` 的 `peripherals` 中。只有编入端点驱动的整盘 DEVELOPMENT 内核才会记录 `guest_io`，独立 EL1 测试不能代替这项结果。该驱动只做启动期有界 I/O，不提供 iOS 图形加速、网络协议栈或用户空间 HID 服务。

完整 XNU 默认仍为单核。实验选项 `--cpus 2`、`--cpus 4` 和 `--cpus 8` 会同时更新 QEMU、FDT 和 ADT，并在虚拟 GIC 上使用 SGI 0。可用 `--tick 0` 对照默认的 `--tick 1`。单线程 TCG 的每核轮转预算取决于下一个[虚拟计时事件](https://github.com/qemu/qemu/blob/master/accel/tcg/tcg-accel-ops-icount.c)。多核启动使用[周期定时器](https://github.com/qemu/qemu/blob/master/net/filter-buffer.c)每 100 微秒提供一次虚拟时间截止点。定时器所在的独立端口没有连接网卡或网络后端，因此预期会看到 `rrclock has no peer`。

在 `f1f6506` 对照内核中，双核原先在提交 12 次读请求后触发锁超时。保持原有 XNU 中断和抢占时限，缩短 QEMU 轮转间隔后，双核、四核和八核均成功读盘 290 次并挂载根卷，随后认证返回 80。副核初始化后驱动的启动线程可能晚写阶段 3。遇到这种交错时，观察器还要求核号匹配、PSCI 成功、全部副核已报告运行，且每个相关副核都实际处理过核间中断。定时器中断独立统计。八核对照中每个副核均有核间中断。认证停止前收到定时器中断的核心随运行变化。

## 离线构建包

完整构建成功后，可从 [Madrid V57AP build](https://github.com/Logic-Studio/UniXNU-madrid/actions/workflows/build.yml) 的 Artifacts 下载 `madrid-v57ap-offline`。打包任务只接收同仓库、同一提交的双架构主机产物、EFI、XNU 和独立内核。解压后执行 `sha256sum -c SHA256SUMS`，查看 `build.json` 和 `verification.json`。归档含源码、设备树、静态库、EFI、独立内核、两个预链接输入及测试报告，不包含可刷写的镜像。

主机上的本地路径设置可参照 [local.toml.example](local.toml.example)。[原厂文件索引](proprietary-files.txt)仅用于本地 OTA 对照。Android 内核模块不进入 XNU。上游统一打包入口由 `UniXNU/templates/package.sh` 原样提供。下列预检不会创建 Data 或任何设备镜像。保留默认完整配置名，简写 `27` 指向上游的 iPadOS 配置。

```sh
bash scripts/package.sh --dry-run
bash scripts/package.sh --no-deps --check --local-module "soc:sm8975=$PWD/../UniXNU-sm8975-common"
```

## 从干净目录验证

将本仓库、[UniXNU](https://github.com/UniXNU/UniXNU)、[SM8975 公共配置](https://github.com/Logic-Studio/UniXNU-sm8975-common) 和 [QcomQshSensors](https://github.com/UniXNU/QcomQshSensors) 放到同一上级目录。上游提交固定为 `1fdfbc52d9d3aa72e29ac7ff686a02887d22c1eb`。SoC 和 SSC 编解码器的提交见 [unixnu.lock](unixnu.lock)。使用 Python 3.11 及以上、dtc、libfdt、Clang 和 LLVM 工具。以下命令从本仓库执行。

```sh
git -C ../UniXNU submodule update --init --recursive
python3 tools/test_hardware.py -v
python3 ../UniXNU/scripts/porting-record.py check --device . --base origin/main
python3 tools/test_drivers.py
mkdir -p out
python3 tools/check_board.py --dtb out/madrid.dtb
python3 tools/build_drivers.py --standalone --tree ../UniXNU --out out
```

`tools/check_board.py` 通过上游 CLI 解析 defconfig、补丁与归档顺序，编译 DTB，检查硬件端点并与驱动头文件比较。修改接线后可以显式加 `--emit-header` 更新生成表。主机驱动测试使用真实 GENI、SSC、IOAudio2 Core 和 SMMU 实现。回调和寄存器输入由测试提供。独立交叉编译生成的静态库只含可移植部分。

内核版还构建了一个 IOKit 服务 `MadridBoard`。它检查 ArmDTPlatform 提供的 V57AP 和 Madrid 机型信息，在注册表发布页大小、GPU 地址能力和流 ID、双屏尺寸、两条触控 SPI 和音频总线等 19 个固定数值。服务在启动时通过 `PE_current_console` 读取一次控制台信息。`BootVideoGeometryDSI` 为 1 或 2 表示几何参数符合相应屏幕，0 表示无法判定。只在匹配时公布行跨度 `BootVideoRowBytes`，始终不公布地址。服务不操作寄存器，硬件激活标记为假。Goodix 校验接口按屏幕、芯片和文件类型选择六份固件及配置的长度和摘要。UFS 复位、时钟、互连、性能档位和 DMA 保留区在设备树中保持禁用。

## 完整构建分段

Linux 的 EDK II 与 macOS 的 XNU 构建依赖、固定工具版本和输出白名单分别见 [EFI 工作流](.github/workflows/uefi.yml) 和 [内核工作流](.github/workflows/build.yml)。在独立的干净工作目录按平台执行。

```sh
# Linux，使用匹配的 LLVM、LLD 和 EDK II 工具
CLANG_BIN=/usr/lib/llvm-18/bin/ bash tools/build.sh package
# Linux，安装 qemu-system-arm 和 qemu-efi-aarch64 后运行
bash tools/build.sh qemu

# macOS，使用 Xcode 26、iPhoneOS SDK、bison、unifdef、dtc 和 mtools
bash tools/build.sh native
# 可选，仅为 QEMU 独立链接一次，要求 Xcode 提供 ld-classic
bash tools/build.sh standalone
bash tools/build.sh digitizer
bash tools/build.sh root-device
bash tools/build.sh reference
bash tools/build.sh signing
bash tools/build.sh inputs
bash tools/build.sh audio
bash tools/build.sh volume
bash tools/build.sh prelink
# 严格链接通过后，在同一个构建目录测试完整文件
bash tools/build.sh fileset-volume
# 上一步产生 kernel.map.json 后，可单独核验三个接口的依赖
bash tools/build.sh frameworks
```

`native` 生成 DEVELOPMENT 内核和板级归档。`reference` 单独构建 RELEASE LTO 参考。严格预链接使用 17 个根组件，保留上游完整性和匹配检查。签名测试仅对新编译的测试文件使用 `--pagesize 16384`，并核对实际 CodeDirectory。两份原厂信任缓存按原内容组合。固件、原厂内核集合和预链接产物不在 CI 上传清单内。

`prelink` 会在本次构建目录校验并复制上游 XnuPrelink，再加入八条经过来源核验的符号记录。它核对 ApplePMGR 的时钟接口、看门狗的调试钩子、AppleARMPlatform 的字典调用、AppleImage4 的存储接口和 Image4 的四个监控器接口。不会修改上游子模块。`out/prelink.json` 对照两份内核、原厂集合和全部 40 个组件。发现缺失引用时构建失败，不输出预链接镜像。`frameworks` 在内存中单独链接 IOStorageFamily、IOAudio2Family、IOSurface 及其依赖，只记录 `out/frameworks.json`。这个测试不改变系统构建的结果。

在 Windows 或 Linux 上复核同一份内核产物时，先将本次构建的 `madrid-xnu` 解压到独立目录。指定原始 V57AP 解压内核集合、产物目录和一个尚不存在的私有输出目录。脚本检查两个内核、静态库和预链接工具，依次生成 `prelink.json` 和 `frameworks.json`。任一检查失败都会返回非零状态。

```sh
python3 tools/relink.py ../private/kernelcache.decompressed ../private/madrid-xnu ../private/check
```

在本仓库内对照同一提交的离线包执行下列命令，假设解压目录为 `../private/verified`。复核包括重新编译设备树、对比两套 Linux 的二进制、逐项提取静态库对象、读取真实 EFI 和 Mach-O 头、重放九组交接记录、独立固件启动记录和两组 PCI UFS 记录、检查两份传输报告以及复核五组源码内核诊断记录。可省略 `--linked`，此时不核对本地私有预链接文件，报告会标明这一点。

```sh
dir=../private/verified
python3 tools/verify_outputs.py --x86 "$dir/x86" --arm "$dir/arm" --efi "$dir/efi" \
    --xnu "$dir/xnu" --standalone "$dir/standalone" --observation "$dir/observation" --linked ../private/check
```

独立内核的摘要会与同批次的原始 DEVELOPMENT 输入和清单交叉比对。预链接后会重新打开输出文件，检查 33 个扩展的内嵌 Mach-O、7 个只含接口元数据的条目、27 条 IOKit 匹配规则以及 8 个依赖中移除的匹配声明。

[启动组件核验](tools/boot_extensions.py)要求原始 V57AP 中六个 `AppleSecurityExtension` 全部作为根组件保留。AppleImage4 和 Image4 必须同时匹配 `IOPlatformDevice` 的 `defaults`，AMFI 和 AKSAnalytics 分别依赖 `IOBSD` 和 `IOKit` 资源。保留 CoreTrust、sandbox 以及由 sandbox 引入的 AppleMatch。pthread 已由源码内核注册。压缩读取使用内核外部组件 Compression 和 AppleFSCompressionTypeZlib，检查其声明的八个 decmpfs 类型和 APFS 的读取接口。

`prelink.json` 的 `collection.startup` 先记录六个安全扩展、APFS 和两个压缩组件的必要导入，再核对全部 33 个可执行扩展的原始代码、kmod 入口与 477 个初始化函数。`bootstrap` 记录 230 条依赖的版本与闭包，以及早期核心组件能否唯一定位自己的登记记录。检查依据为 [arm_init](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/arm/arm_init.c#L233-L267)、[KLDBootstrap](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/libsa/bootstrap.cpp#L193-L249) 和 [OSKext](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/libkern/c%2B%2B/OSKext.cpp#L9714-L9745)。嵌入内核的入口和标志须能定位外层集合，`__PRELINK_INFO,__info` 必须指向加载器可读取的完整 XML。检查没有执行原厂扩展。

`volume` 先检查真实设备树在缺少 DRAM 范围时能否阻止打包，随后只在临时目录加入测试内存节点。它使用实际 DEVELOPMENT 内核、原厂信任缓存、上游 FAT 打包器和 EDK II 压缩工具，读回整个卷，逐项检查菜单、内核、设备树和信任缓存。

`fileset-volume` 在严格预链接通过后，核验完整集合的来源、依赖、长度与摘要，再执行相同的打包和读回。两轮均在解压前检查 UNXNFAT1 的所有分块、长度、偏移和填充。临时目录退出时清理，分别保留 `volume.json` 与 `fileset-volume.json`。报告中的压缩体积只涵盖 FAT 部分，未计入 BootShim、UEFI 固件或 Android 头部。两项测试都不会构造启动镜像。

从 FAT 取出的内核、ADT 与信任缓存还要交给锁定版本的 [DarwinBoot](https://github.com/UniXNU/DarwinBoot/blob/e27fa7b0708023282b7bc9850e2b913efe96b51c/DarwinBootPkg/Driver/DarwinBoot.c) 解析。主机适配器只调用解析和布局函数，逐项比对入口、段范围、16 KiB 对齐、信任缓存占位和剩余空间。另行检查 `/chosen/root-matching` 的 `IOMedia` 条件与目标 OS 卷 UUID。测试在 288 MiB 的合成内存中为 256 MiB 窗口留出 16,793,600 字节的起点偏移和 16,760,832 字节的尾部空间，实机可用范围仍须由固件确认。

两次测试还使用真实压缩载荷和未加入虚拟 DRAM 的板级 DTB 在临时目录试验 [Android v4 数据布局](https://source.android.com/docs/core/architecture/bootloader/boot-image-header)。内核段只包含 gzip 封装的分块表和追加的 DTB，不含 BootShim 或 FD。上游读回程序和独立解析器均须逐字节还原。正式检查还要求存在 [ARM64 头](https://docs.kernel.org/arch/arm64/booting.html)及准确的 `image_size`，必须拒绝这份测试数据。报告中 `v4_transport.padded_bytes` 只代表临时容器的长度。

### 文件集空间复核

[段布局检查](tools/fileset_budget.py)重新解析严格预链接输出。先检查 10 个外层映射，再检查内核及 33 个扩展的 140 个独立区间。共享链接表不参与独占区间判定。内核段按 16 KiB 对齐，映射必须能从文件偏移还原。报告 `prelink.json` 的 `layout.groups` 分别记录 `__TEXT`、`__DATA_CONST` 连同 `__LASTDATA_CONST`、`__TEXT_EXEC` 连同 `__KLD`、`__DATA` 的长度、余量及可容纳的完整页数。代码的增长边界为下一处数据映射，其他组以最早的保留段或所在映射的结尾为限。

`verification.json` 中的 `madrid_sections` 另计板级归档输入对象的代码与可写数据字节，包含零填充和按对象分列的数据占用。归档统计不能直接代替链接后的空间检查。本地用 `--linked` 传入私有文件集时再次读取其布局，逐项比对报告和原始 DEVELOPMENT 内核段大小。

## 平台接口核验

[DriverKit 的公开定义](https://developer.apple.com/documentation/driverkit/ioservice/callplatformfunction)提供了 `CallPlatformFunction` 的字典参数。IIG 按 `LOCAL SERIALIZABLE` 生成这条消息。Madrid 没有注册用户态平台函数处理器。参数为空时返回参数错误，其余请求返回不支持，不转发给其他进程。

`tools/platform_rpc.py` 以 UniXNU 固定的 `macos-27.3-26C5035r` 内核为符号对照，核实 V57AP 中的调用和 XNU 已有的 `kernel_image4_storage_data` 接口。[核对结果](evidence/platform-function.json)只包含摘要、导出名及比较位置。若要在本地复核，可执行以下命令。

```sh
python3 tools/platform_rpc.py ../private/v57ap.decompressed ../private/mac17j.decompressed
```

构建输入仍为 `iPhone18,3` 的 24A446。对照内核不参与链接。Image4 V2 的四个导入均检查入口、大小和完整摘要。两段代码逐字节一致，另两段各只消去一条尾跳转的地址操作数。对照结果及原始摘要保存在仓库中。

Madrid 当前的 XNU 配置没有代码签名监控器。这里沿用 [UniXNU 对无监控器平台的错误处理](https://github.com/UniXNU/UniXNU/blob/1fdfbc52d9d3aa72e29ac7ff686a02887d22c1eb/profiles/os/macos-27.3-26C5035r/patches/xnu-12377/macos-darwin26-kpi.patch)。四个接口只会返回参数错误或监控器失败。配置未知或启用了监控器时会阻止编译。主机测试核对来源和实际返回值。即使全部符号完成绑定，产物仍仅供离线检查，不代表策略装载成功、系统通过认证或能在手机上运行。

### 24A446 的七项输入

在锁定的 UniXNU 目录内，使用已缓存的 SM8975 feed。上游按范围读取 Apple 恢复包，只提取所选成员。已有完整恢复包时，将 `UNIXNU_IPSW` 设为该文件的绝对路径。使用本地 SoC 仓库时，在 `ipsw` 和 `fetch` 之间加 `--local-module soc:sm8975=../UniXNU-sm8975-common`。

```sh
export UNIXNU_DEVICE="$(cd ../UniXNU-madrid && pwd)"
export UNIXNU_OUT="$UNIXNU_DEVICE/build/unixnu"
./unixnu ipsw fetch KernelCache DeviceTree StaticTrustCache \
  'Cryptex1,SystemTrustCache' 'Cryptex1,AppTrustCache' OS 'Cryptex1,SystemOS'
```

在 Linux 上将 [ipsw v3.1.758](https://github.com/blacktop/ipsw/releases/tag/v3.1.758) 加入 PATH。从 Madrid 仓库运行下列命令，脚本按顺序调用两次 `ipsw fw aea`，通过上游 `unixnu.udif.Image` 读取原始扇区。已在 Linux 解出的两份同名 `.dmg` 可用 `--decoded DIR` 指定，跳过重复解包。脚本只需读取恢复包目录及 BuildManifest，传入 `--ipsw FILE` 可以离线使用。

```sh
cd "$UNIXNU_DEVICE"
cache="$UNIXNU_OUT/ipsw/24A446"
python3 tests/qemu/ipsw_media.py --cache "$cache" --output "$cache/linux-media"
```

`linux-media/inputs.json` 分别记录七个成员的 SHA-256、五个 IM4P 和两个原始盘的 SHA-384，以及解压后内核和两盘的配置摘要。两个 24A446 盘经读取均为 UDRW，直接使用原文件。只有带块表的 UDIF 才另存为 `.raw`。脚本保留现有输出，材料均在 Git 忽略的路径中。

默认项目与 [AGENTS.md](AGENTS.md) 同序。内核构建单独提取 KernelCache、DeviceTree 和三份原始信任缓存，避免把两份大型系统盘下载到内核构建机。AppTrustCache 独立核验。给当前 OS 和 SystemOS 的启动包只装入两份对应的信任缓存，保持已固定的 95004 字节输入。恢复档案校验和、APFS 封印、启动时的根认证分别报告。

## QEMU 交接测试

### 按 Dodge 的方式分开处理系统盘和 Data

参考 [Dodge 的 24A446 QEMU 启动脚本](https://github.com/lihenggui/UniXNU_dodge_SM8750/blob/cbb24e273a8fd119cf9f171ab132ca59b5ddc88f/scripts/check_qemu_ipados27_storage_userspace.py) 和 [SHNGDATA 读取器](https://github.com/lihenggui/UniXNU_dodge_SM8750/blob/cbb24e273a8fd119cf9f171ab132ca59b5ddc88f/scripts/qemu_store_image.py)。Madrid 沿用 iPhone18,3 原厂 OS、SystemOS、信任缓存和根卷认证。两个系统卷都以独立只读 raw 盘接入。第三块盘是 Madrid 自建的 512 MiB 区分大小写的 APFS 开发卷 `Data`，块大小 4096 字节，角色为 0。它没有真机数据，也没有从参考项目导入 iPad 身份。

沿用下方整盘测试的 `p`、`os`、`systemos`、`verified` 和 `armvirt`。把 `madrid-qemu-storage` 直连内核解压到 `$p/direct`，把 `madrid-dodge-data` 的 `scratch-data.img` 和 `data-seed.json` 放到 `$p/dodge`。首次展开和预链接都只需做一次。

```sh
p=../private
os="$p/043-70219-666.dmg"
systemos="$p/043-69319-711.dmg"
python3 tests/qemu/dodge_media.py --packed "$p/dodge/scratch-data.img" --output "$p/dodge/data-seed.apfs"
python3 tests/qemu/virtio_relink.py --bundle "$p/verified" --virtio-kernel "$p/direct" \
  --kernelcache "$p/kernelcache.decompressed" --output "$p/direct-linked"
python3 tests/qemu/v57ap.py --bundle "$p/verified" --linked "$p/direct-linked" \
  --virtio-kernel "$p/direct" --trust-cache "$p/trust.bundle" \
  --armvirt "$p/armvirt" --compressor-dir "$p/edk2-tools" --timeout 320 \
  --os-image "$os" --systemos-image "$systemos" \
  --dodge-seed "$p/dodge/data-seed.apfs" --dodge-store "$p/dodge/overlay.img" \
  --output "$p/dodge-run-01"
```

需要在三盘模式同时使用虚拟硬件时，给上面的启动命令加 `--peripherals`。直连和双 LUN 的 DEVELOPMENT 测试内核共用非存储设备驱动，启动器从 XNU 读取双屏、两路触控、键盘、声音和随机数设备的队列结果。不要混用不同提交的驱动源码、链接报告和内核。三盘模式仍直接发布三个块设备，不使用 Madrid 的双 LUN 分区窗口。

三盘启动固定使用下表的读写权限。启动前和停止时都检查 QEMU 实际呈现的磁盘。结果保存在 `observed.json` 的 `dodge_data.access`。

| 镜像 | 客体权限 | 写入位置 |
| --- | --- | --- |
| OS.dmg · `043-70219-666.dmg` | 只读 | 无 |
| SystemOS.dmg · `043-69319-711.dmg` | 只读 | 无 |
| Data Overlay | 可写 | 私有工作盘，结束后合并到 `overlay.img` |

重复启动时仅更换 `--output`，保留种子和 `overlay.img`。直连模式与 `--virtual-luns` 和 `--read-only` 互斥。Dodge 在客体中用 RamBlock 应用差分，Madrid 在主机上将 DBRDISK1 种子与 SHNGDATA v1 中的有效页重建成一份私有 raw 工作盘，再通过 VirtIO 提供给 XNU。QEMU 关闭且原始卷复核通过后，主机按 4 KiB 比较并原子更新差分文件。没有改动时保留原代次。中断运行不会实时提交工作盘，恢复时保留对应运行目录的 `disks/data.apfs`。差分文件的逻辑容量为 536891392 字节，v1 的头部 CRC 不覆盖已保存的数据页。

单独运行 `python3 tests/qemu/dodge_probe.py --seed "$p/dodge/data-seed.apfs" --output "$p/dodge-probe-01"` 可在隔离副本上做写入和冷启动读回。测试只修改 `db/madrid-qemu-test.bin` 的一个数据页。第二次独立启动以只读方式复核它。该测试不运行 XNU，不使用启动用差分文件。

在 Windows 上仅调整文件打开标志和检查函数后，Dodge 的读取器用相同的种子和差分盘重建出了相同的 512 MiB 镜像，SHA-256 为 `2a9e1b3726414cafa9286e936176369f1362286ac62417510e4b0c9a64882303`。用该差分盘的副本执行第二次 XNU 启动时，启动前后均为第 1 代、1 个已保存页，三块盘都有内核读取。

本机 QEMU 11.2 首次三盘启动中，XNU 对 OS、SystemOS、Data 分别发起 199、82、30 次读请求，三卷均读到 APFS 容器和卷超级块。311 次读取无失败，三盘无写入。根盘查找和挂载各返回 0，`FSIOC_KERNEL_ROOTAUTH` 返回 80。尚未确认 Data 挂载到 `/private/var`，未观察到 PID 1 或 `launchd`。可在 `observed.json` 的 `block_reads.queues` 区分固件与 XNU 的读取，查看 `dodge_data` 比较会话前后的差分状态。

### 用原始系统卷启动 Madrid 整盘测试

日常排查启动时只需下方两条 Python 命令。将同一提交的 `madrid-v57ap-offline`、`madrid-qemu-luns`、`madrid-qemu-armvirt` 分别解压到 `../private/verified`、`../private/luns`、`../private/armvirt`。在 `../private/edk2-tools` 准备 `TianoCompress`。虚拟 LUN 的原始 GPT 不会作为启动介质发布。

启动测试默认用 QEMU 同目录的 `qemu-img` 创建可写 qcow2 差分盘。文件保存在新输出目录的 `disks/` 下，使用直写缓存模式。保留底盘文件与合成 LUN 的绝对路径。启动前和退出后均检查 QMP 的读写属性、磁盘身份及队列统计，关闭 QEMU 后执行 `qemu-img check`，再核对原始文件。需要重现只读对照时，在 `v57ap.py` 后添加 `--read-only`。

准备与[配置](os-profiles/ios-27.0.1-24A446-v57ap/profile.toml)匹配的解包后的两份只读 APFS 容器、`kernelcache.decompressed` 及 `trust.bundle`。后两项由 `tools/build.sh inputs` 准备，信任缓存顺序为 StaticTrustCache、Cryptex1,SystemTrustCache。所有原始输入、临时 EFI 和本地生成的集合均留在仓库之外。每次使用新的输出目录。

```sh
p=../private
os="$p/043-70219-666.dmg"
systemos="$p/043-69319-711.dmg"
python3 tests/qemu/virtio_relink.py --bundle "$p/verified" --virtio-kernel "$p/luns" \
  --kernelcache "$p/kernelcache.decompressed" --output "$p/linked-luns"
python3 tests/qemu/v57ap.py --bundle "$p/verified" --linked "$p/linked-luns" \
  --virtio-kernel "$p/luns" --trust-cache "$p/trust.bundle" --virtual-luns \
  --armvirt "$p/armvirt" --compressor-dir "$p/edk2-tools" --timeout 300 \
  --os-image "$os" --systemos-image "$systemos" --output "$p/luns-observed"
```

整盘测试使用正式构建检查独立的 `MadridRootDevice.o`，再核对测试内核、原始对象、头文件记录、绑定源码和 RELEASE 参考内核的摘要。默认只做一次严格预链接，保留原厂 IOStorageFamily 的 190 个虚函数槽检查。仅在排查构建可复现性时，给 `virtio_relink.py` 加上 `--repeat`，第二次构建会对比集合摘要与两份链接报告。没有整盘选项时，正式内核仍须通过客户端尚未装入的检查。

整盘内核在识别两条队列后使用单独编译的 `MadridOverlayClient.o`，对应的源文件与设备构建共用。只有 QEMU 测试版启用 `MADRID_QEMU_OVERLAY`，允许在两份系统卷各自的窗口内写入差分层。检查两套 GPT、校验头部 SHA-256 并核对两个镜像的预期摘要后，才请求发布 OS 和 SystemOS。阶段计数 `_madrid_qemu_lun_stage` 到达 5 表示两个客户端已请求发布。检查 `publication_requests` 区分驱动和文件系统注册、块设备与字符设备节点请求。查看 `root_returns` 中的 `findroot`、`mountroot` 和 `rootauth` 判断各次返回值。空列表表示未观测到返回，`null` 表示缺少有效的寄存器记录。测试盘使用合成 GPT，不能用于填写真机的 `[userdata]`。

在 `d459ea9` 的三次整盘启动中，SystemOS 都只读到容器超级块。对照 [ShengUfs 的卷发布顺序](https://github.com/UniXNU/ShengUfs/blob/d9cdb02ce0f9a601224612cbbc791dc71c101801/NativeUfs.cpp#L3193-L3229)，Madrid 在两个客户端都完成初始化后先发布 SystemOS，最后发布 OS。整盘 QEMU 版在两次发布之间最多等待 5 秒，以配置中的 UUID 匹配 IOMedia，并沿 IOService 父链核对来源。`_madrid_qemu_systemos_stage` 为 2 表示已开始等待，3 表示匹配到 UUID，4 表示已经确认它来自对应的 Madrid 窗口。超时后仍交由 XNU 选择和认证根卷。媒体就绪和成功挂载分别判断。

读取 `observed.json` 时，先看四个接口、驱动阶段和读请求数，再看 `_vfs_mountroot`、`_rootvnode` 及 `rootauth_errno`。`null` 表示没有观测到认证返回，只有明确的零返回才表示该次认证成功。调用 `_load_init_program` 只能证明尝试装载初始进程。无驱动对照省略两个磁盘参数即可复测无盘等待。对照命令在捕获预期等待时返回零，实际启动结果另看 `boot_passed`。

`init_program` 记录内核通过 `proc_find(1)` 找到的进程是否与加载器参数相同，按调用点区分内部开发版和 `/sbin/launchd` 的返回值。成功的 exec 可能替换进程对象，所以在 exec 之前比对。只有正式路径返回 0 且加载器回到 `bsdinit_task` 才标记 `release_exec`。进入 EL0 之后的 SVC 能证明有用户态指令执行，不能单独证明已运行到 `launchd` 的 `LC_MAIN`。没有原始进程指针、用户参数或文件内容写入报告。

需要排查用户空间输入时，可在上述 `v57ap.py` 命令末尾加 `--init-archiver 7z`。它仅在客户机停止后把两份原始卷中的 `/sbin/launchd`、`/usr/lib/dyld` 和 arm64e 缓存目录读入内存，生成单独的 `init-files.json`。其中包括原始 CodeDirectory 的签名页、OS 静态信任缓存命中情况和直接依赖的索引结果。原始文件的 4 KiB 散列单元与 16 KiB 的 CPU 页分开记录。离线结果不代表已经装入共享缓存、完成动态绑定或通过根认证。

需要追踪二级及后续依赖时，在 `--init-archiver 7z` 后加 `--init-libraries`。它按 [dyld 的缓存格式](https://github.com/apple-oss-distributions/dyld/blob/main/include/mach-o/dyld_cache_format.h) 查找各子缓存的 UUID、可执行区段、安装名和依赖命令。24A446 的实测结果是 13 份子缓存中的 56 个 arm64e 库，364 条普通依赖、40 条重导出、57 条向上引用和 12 条弱引用。唯一没有索引项的是 `libobjc.A.dylib` 弱引用的 `libobjc-env.dylib`。[Mach-O 定义](https://github.com/apple-oss-distributions/xnu/blob/main/EXTERNAL_HEADERS/mach-o/loader.h#L271-L275)允许这类库缺失。这项离线检查按需运行，不推断运行时绑定结果。

给 `v57ap.py` 同时传入 `--restore-ipsw FILE --init-archiver 7z` 后，可在装有 Python `lzfse` 的主机做一次离线对照。`--run` 指向同一次启动的 `observed.json` 与 `init-files.json` 所在目录。

```sh
python3 tests/qemu/root_review.py --run "$run" \
  --device-tree "$cache/DeviceTree.v57ap.im4p" --output "$run/root-review.json"
```

`restore_device_tree` 表示原厂 IM4P 的字段状态，`guest.live_handoff` 表示本次 XNU 实际收到的字段状态。`disks` 将 APFS 最新检查点和活动卷对象与 `_arm_init` 之后的块请求对应起来。`original_metadata_reads` 仅统计由单次完整读取覆盖的原始块。写入与该块重叠时记为 `null`，避免把差分层内容归给原盘。

`root_io` 按时间段统计各队列的 VirtIO 请求。它记录 `vfs_mountroot` 调用期间、挂载返回到根认证开始之间，以及 `FSIOC_KERNEL_ROOTAUTH` 调用期间的读写次数。最后一段要求命令号和返回地址都与 `bsd_init` 中的调用相符。跟踪不完整或发生多次挂载时返回 `null`。次数为 0 只表示没有提交新的块请求，内核仍可能读取缓存。

`live_handoff` 使用 XNU [SecureDTInit](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/pexpert/gen/device_tree.c) 记录的起点、长度与终点读取客户机在固件交接后的设备树。只报告根匹配、信任缓存映射、清单摘要是否已填充、启动对象属性个数和快照字段是否存在。不能解析时返回 `null`，不导出内存、指针或属性内容。

`boot_markers` 在客户机暂停后统计内核消息缓冲区最后至多 32 KiB 内的固定文本，输出只有事件名和次数。`null` 表示无法验证缓冲区。QEMU 8.2 挂载两份原始镜像的无驱动对照出现了 `waiting_match`，IOStorageFamily 与 APFS 均未请求创建设备节点。`apfs` 和 `apple_image4` 的文本计数只能辅助定位，根卷认证以调用返回值为准。

### 按需排查介质或固件差异

以下为独立对照。仅在定位某一层故障时选择对应命令。裸机 EL1 测试、无驱动内核与直接挂盘均可跳过。`media_audit.py` 另需原始 IPSW。AAVMF 对照需将两份 64 MiB 的 Ubuntu Noble 固件放在 `../private/AAVMF`，摘要见 [v57ap.py](tests/qemu/v57ap.py)。

以下步骤仅在本地 QEMU 使用。`madrid-v57ap-offline` 和 `madrid-qemu-storage` 分别解压到 `../private/verified` 和 `../private/virtio`，需要同一次构建的 DEVELOPMENT 内核。测试链接保留 16 KiB 页和原厂存储框架，参照 [fuxi 的延迟注册顺序](https://github.com/UniXNU/UniXNU-fuxi/blob/d08cae9ddeb20d9f0df73639fa47c41fe0998d79/package/SourceStorage.cpp)，在 IOBSD 发布后加载原厂 IOStorageFamily、核对 144 字节的基类、加载 APFS，再注册支持可写差分盘和只读对照的虚拟块驱动。真机包不含这份驱动。

```sh
p=../private
os="$p/043-70219-666.dmg"
systemos="$p/043-69319-711.dmg"
python3 tests/qemu/test_volumes.py -v
python3 tests/qemu/write_probe.py --os-image "$os" --systemos-image "$systemos" \
  --qemu qemu-system-aarch64 --output "$p/writes.json"
python3 tests/qemu/virtio_read.py --virtual-luns --writable-clients --xnu-source "$p/xnu" \
  --os-image "$os" --systemos-image "$systemos" --qemu qemu-system-aarch64 --output "$p/clients.json"
python3 tests/qemu/media_audit.py --ipsw "$p/iPhone18,3_27.0.1_24A446_Restore.ipsw" \
  --os-image "$os" --systemos-image "$systemos" --output "$p/media.json"
python3 tests/qemu/virtio_read.py --os-image "$os" --systemos-image "$systemos" \
  --qemu qemu-system-aarch64 --output "$p/queue.json"
python3 tests/qemu/virtio_read.py --virtual-luns --os-image "$os" --systemos-image "$systemos" \
  --qemu qemu-system-aarch64 --output "$p/luns.json"
python3 tests/qemu/ufs_media.py --os-image "$os" --systemos-image "$systemos" \
  --qemu qemu-system-aarch64 --output "$p/ufs-media.json"
python3 tools/relink.py "$p/kernelcache.decompressed" "$p/verified/xnu" "$p/control"
python3 tests/qemu/v57ap.py --bundle "$p/verified" --linked "$p/control" \
  --trust-cache "$p/trust.bundle" --aavmf "$p/AAVMF" --timeout 180 \
  --os-image "$os" --systemos-image "$systemos" --output "$p/control-observed"
python3 tests/qemu/virtio_relink.py --bundle "$p/verified" --virtio-kernel "$p/virtio" \
  --kernelcache "$p/kernelcache.decompressed" --output "$p/linked-virtio"
python3 tests/qemu/v57ap.py --bundle "$p/verified" --linked "$p/linked-virtio" \
  --virtio-kernel "$p/virtio" --trust-cache "$p/trust.bundle" --aavmf "$p/AAVMF" \
  --os-image "$os" --systemos-image "$systemos" --output "$p/virtio-observed" --timeout 240
```

`media_audit.py` 对照两份客户安装清单，在一次顺序读取中核对每个原始卷的 SHA-256 和 SHA-384，再通过对象映射定位活动卷超级块。按 [Apple 文件系统参考](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)中的 `apfs_superblock_t` 记录卷角色和快照数。OS 在物理块 65536，角色为 System（1），没有快照或封印标志，恢复包另有 `msys` 元数据。SystemOS 在物理块 97427，角色为 None（0），也没有快照，完整性元数据中的摘要与 `cssy` 一致。该检查不能代替个性化签名。测试不创建 Data，也不访问设备 GPT。

`virtio_read.py` 用本次构建锁定的 [VirtioMmioBlock](https://github.com/UniXNU/VirtioMmioBlock/tree/4e1013eb8c45077b57f8d38d61b389fe899ea1c3) 的寄存器和队列代码运行独立 EL1 测试，需要上游子模块、Clang 和 LLD。CRC 只用于核对读回窗口，整卷仍按 SHA-256 检查。每个 `--qemu` 指定一个可执行文件，可传多项。

加上 `--virtual-luns` 后，测试通过 [SCSI 只读接口](drivers/MadridStorage.c) 读两块合成磁盘。与下方 UFS 测试共用分区布局、原始卷、读取窗口和预期命令序列。QEMU 8.2 和 11.2 各自从 LUN 0 读出 364544 字节，从 LUN 4 读出 40960 字节，均为零写入。这条路径可在不依赖 QEMU UFS 控制器的情况下检查分区寻址。

在 `virtio_read.py --virtual-luns` 后追加 `--xnu-source "$p/xnu"` 并指定新输出文件，可以测试两套 Madrid 客户端。传入的本地 Git 仓库须含 `unixnu.lock` 指定的 XNU 提交。测试提取该版本的 SHA-256 源码，用真实的 `madrid_root_open` 核对临时头部，并通过 `MadridRootDevice` 检查每次完成回调、拒绝写入和资源释放。IOKit 使用测试替身。每个 QEMU 版本都会另跑两次，分别模拟临时头部摘要错误和带有效头部摘要的错误 OS 标识，两种情况都必须在发布前停止。

`write_probe.py` 在临时差分层上实际写入 512 字节、16 KiB 和 64 KiB，关闭虚拟机后再次启动，核对变化并恢复测试范围。它覆盖直接挂盘和整盘两种方式。`--writable-clients` 另测 Madrid 客户端的跨页写入及回调。两种测试都在裸机 EL1 运行。完整 XNU 启动时查看 `block_reads`，它按首次执行 `_arm_init` 的位置拆分固件和内核的请求。只有请求数量、字节数及容量与 QMP 一致时才报告。设备归属无法确定时返回 `null`。

`ufs_media.py` 要求 QEMU 11。它在临时目录用合成的主备 GPT、`SHNGROOT` 头和两个原始文件组成只读 LUN 0，另提供合成的 LUN 4。空白范围只存储稀疏映射。启动前用 QMP 检查各段、源文件身份和所有节点的只读状态。Madrid 的 UFS 和 SCSI 代码在 EL1 下核对了 30 条命令，其中包含两条容量查询和 28 条读命令。16 个读取窗口覆盖两个容器的首尾、跨 16 KiB 页的范围及六处带有效校验和的 APSB。此项测试不运行 XNU，不证明真机 GPT 或主控可用。QEMU 8.2 的 UFS 响应长度异常仍由 `ufs.py --legacy-control` 单独检查。

还可以用同一提交的 `madrid-qemu-armvirt` 固件卷做独立交接测试。将上述 `v57ap.py` 的 `--aavmf "$p/AAVMF"` 换成 `--armvirt "$p/armvirt" --compressor-dir "$p/edk2-tools"`，并选择新的输出目录。工具目录需提供 `TianoCompress`，系统需提供 mtools 和 dtc。测试先比对离线包的固件记录、模块及 DTB，再把配置、内核集合、ADT 和信任缓存放入 192 MiB FAT 卷。内核从固件内的 UniXNU 菜单进入，不接入 ESP。完整测试卷压缩后须小于 32 MiB，原有的小型测试仍须小于 16 MiB。查看 `handoff.boot_option` 和客户机执行点确认进入了哪个阶段。

只对比固件时，可额外指定 `--armvirt-efi "$p/companion"`。把与新固件同一次构建的 `madrid-darwinboot` 解压到该目录，`madrid-qemu-fv` 解压到其 `fv/` 子目录。两边的 EL1 测试记录都要通过，三个 EFI 文件必须逐字节相同，测试内核和 DTB 的摘要也要相同。输出 `firmware_control` 会记录原固件摘要和新固件的测试记录摘要。

### 通用固件场景

在 [UniXNU QEMU 指南](https://unixnu.com/reference/qemu) 的通用 UEFI 测试中，CI 先保留 Madrid RELEASE 的结果，再用独立的上游 DEBUG 包运行 `package/Scripts/smoke.sh` 的临时副本。锁定版本的 `Config.c` 增加了 `Tools`，原脚本仍写三项。副本将该计数改为四项，逐项检查四个操作和默认的 `exit`。无图形模式返回固件后，运行器用 `--finish-on-expect` 在最后一个预期标记出现两秒后结束，保留 40 秒上限和全部拒绝条件。六组场景包括默认项、键盘、无图形控制台、只读分区切片、14 种加载器输入和两种界面尺寸，共 20 次启动。产物 `madrid-qemu-common` 单独保留预期及拒绝标记、实际串口日志、菜单和竖屏截图。检查 `common.json` 每项的 `end` 可区分虚拟机关机和命中预期后停止。触发主机超时会令测试失败。该组使用 Cortex-A72，只验证通用固件行为。16 KiB 内核入口另用 Cortex-A710。

完整预链接的输入 `madrid.development.macho` 带有 `LC_DYLD_CHAINED_FIXUPS`，不可直接当作独立内核使用。对本轮源码二进制做的 QEMU 诊断记录到 `arm_init`，随后在 `static_if_init+0x40` 发生数据访问异常。该文件的 `__TEXT,__thread_starts` 大小为零。不要把这个输入文件或未获运行资格的 fileset 作为可启动镜像。

`standalone` 复用本次 DEVELOPMENT 编译，选择上游的独立链接模式。仅此调用使用 `XNU_KERNEL_CHAINED_FIXUPS=0`，保留 16 KiB 页与现有签名检查。它要求生成非空的线程重定位表，单独存放 `madrid.qemu.macho` 和 `standalone.json`，并核对原始文件保持一致。CI 将这一组文件存入 `madrid-standalone`。该文件不参与 V57AP 预链接和 FAT 测试。

在安装了 Cortex-A710 仿真的 QEMU 上，可对独立源码内核进行启动观察。下面的命令使用 ArmVirtQemu 固件和空白变量模板的副本。虚拟机处于断网状态，只读 ESP 仅含本次编译的 EFI、源码内核、上游生成的虚拟机 ADT 和菜单。没有根卷或外部设备。测试只识别实际执行过的函数入口，并记录进入 `arm_init` 后的异常、停机位置和输入摘要。完整观察期结束、到达 `kernel_bootstrap` 且没有观测到 `panic` 或指令和访存异常时才返回成功。该条件只反映本次观测窗口内的早期执行。

```sh
python3 tests/qemu/native.py --standalone ../private/madrid-standalone \
  --efi ../private/madrid-darwinboot --firmware ../private/edk2-aarch64-code.fd \
  --variables ../private/edk2-aarch64-vars.fd --output ../private/qemu-xnu
```

QEMU 使用[按指令计数的虚拟时钟](https://www.qemu.org/docs/master/devel/tcg-icount.html)，避免主机翻译耗时被计入内核的延迟检查。该模式不能用于推算实机性能。测试 ADT 使用上游生成的 8192 字节空白 CHRP 数据和 `/options`。只对测试副本检查分区头、长度与校验和，不接触硬件 NVRAM。

独立内核使用 Cortex-A710、1,536 MiB RAM 和 768 MiB 交接窗口。在 QEMU 8.2 和 11.2 上，使用 AAVMF 和按指令计时后，共同观察点的进入顺序一致。进入 `KLDBootstrap::readStartupExtensions` 后走 `readBooterExtensions`，随后完成源码 pthread 注册。进入 `mac_policy_initmach` 和 `KLDBootstrap::loadSecurityExtensions`，但未观察到读取预链接扩展、扩展启动或 Image4、AMFI、CoreTrust 注册。随后 `trust_cache_runtime_init` 报出 `image4 interface not available`，停在 `halt_all_cpus`。未执行 `load_static_trust_cache` 或 `bsd_init`。这次运行测试失败，无法据此判断完整预链接集合的运行结果。

用同一次构建的 `madrid-xnu` 复查另一条路径时，在上述命令中增加 `--source-collection ../private/madrid-xnu`，并把输出目录改为 `../private/qemu-xnu/collection`。[测试生成器](tests/qemu/source_collection.py)只把本次编译的源码内核放入单成员集合，扩展列表为空。此时能观察到 `PE_set_kc_header`、`readPrelinkedExtensions`、XML 解析和 `OSKext::addKextsFromKextCollection`。两个实验在相同的 Image4 缺失检查处停机。它们可以区分内核入口和扩展发现路径，无法验证原厂扩展加载或根卷挂载。

### 从固件卷启动

[独立固件测试](tests/qemu/fvboot.py) 使用第二份临时 ArmVirtQemu 固件卷，按 [UEFI 集成指南](https://unixnu.com/porting/uefi-firmware) 放入同次构建的 UniXNU、启动项注册驱动、DarwinBoot 和 Madrid 内存盘驱动。启动项只在虚拟机中注册。测试先读回整份 FAT 的目录和内容，要求没有任何 EFI 程序或驱动。QEMU 仅从内存接收压缩 FAT，不挂 ESP 或根盘。

串口必须表明 BDS 从固件卷启动 UniXNU、读取配置、通过菜单选择默认项、经 DarwinBoot 进入合成 EL1 程序。测试拒绝从 FAT 加载驱动、回退到应用模式或调用验证驱动。DXE 安装期间控制台可能尚未建立，依据两条 BDS 事件的 FV 文件标识、后续交接和入口处实测的 CurrentEL 判定。早期安装日志若出现也必须与 EL1 一致。

[固件卷读回](tests/qemu/fv_image.py) 按固定的 [ArmVirtQemu FDF](https://github.com/tianocore/edk2/blob/fbe0805b2091393406952e84724188f8c1941837/ArmVirtPkg/ArmVirtQemu.fdf#L119-L122) 解出主卷，核对两个卷头、FFS 文件头、类型、依赖、UI 名称和四个 PE32 节的完整摘要。`madrid-qemu-fv` 保留报告和串口记录。仅供 QEMU 的 `madrid-qemu-armvirt` 在 CI 暂存三天，不进入 Madrid 离线包，不适用于手机。

同一固件还会加载独立的开源 XNU。运行 `native.py` 时用 `--firmware` 指定 `QEMU_BOOT.fd`，添加 `--firmware-dtb` 和 `--compressor-dir`，分别指向本次 `madrid.dtb` 和 EDK II 的 TianoCompress 所在目录。此时不传入变量模板、集合或 `--span`。板级 DTB 只提供保留区测试所需的大小和对齐，虚拟 CPU 和 GIC 使用 QEMU 的地址。虚拟 FAT 只含菜单、开源内核和新生成的 ArmVirt ADT。程序复读目录并检查这三个文件的摘要。256 MiB 内核窗口必须在虚拟压缩载荷起点 0x60000000 之前结束。

在 AAVMF 的独立内核命令上加 `--small-window` 可使用相同的 256 MiB 窗口作对照。两次运行使用相同的内核、时钟模式、EFI 应用和加载器，每次单独生成随机种子。检查 `observation/small` 和 `observation/firmware`，同时用 `efi/fv` 的独立 EL1 记录核对固件标识。若出现已识别的 panic，必须比较首次执行序列、异常位置和调用点。QEMU 8.2、11.2 的本地四次观测都在 Image4 接口缺失处停机，均未通过启动测试。

### 对照 QEMU 的计时方式

先运行上面的 `native.py` 并保留产物。它在内核 panic 时会返回非零。下面的命令专门复核这一失败，在同一台机器上比较 [上游停点工具](https://unixnu.com/reference/qemu) 与独立的 TCG 执行跟踪。固件路径和变量模板必须与前一次观察一致，`qemu-system-aarch64` 须在 PATH 中。

```sh
python3 tests/qemu/guide.py --standalone ../private/madrid-standalone \
  --efi ../private/madrid-darwinboot --firmware ../private/edk2-aarch64-code.fd \
  --variables ../private/edk2-aarch64-vars.fd --native ../private/qemu-xnu \
  --output ../private/qemu-clocks
```

测试用 `make-dt.py --armvirt --armcpu --smp N --owned-memory-size 0x20000000` 生成一核和双核的虚拟 ADT，声明实际 1 GiB RAM、TCG、VMM 和空白 NVRAM。每种拓扑的三次启动用同一个 ADT 文件。启动前用 `-M virt,...,dumpdtb=virt.dtb` 导出相同机型的 FDT，对照 CPU 型号和编号、DRAM、PSCI、GICv3 两段寄存器、虚拟计时器 PPI 27 及 PL011 地址。`clocks.json` 只保留资源摘要和哈希。GDB 停在 `_panic` 入口后再核对 `TCR_EL1`、`SCTLR_EL1`、两个页表基址和 `CNTFRQ_EL0`。两核配置只表示提供了第二个虚拟 CPU，本阶段没有证明 XNU 已唤醒次核。

| 对照项 | QEMU 参数 | Windows QEMU 8.2 和 11.2 的首次 panic |
| --- | --- | --- |
| 上游默认参数 | `-accel tcg` | 两种拓扑均为 `_kern_timeout_try_panic` |
| 单线程 | `-accel tcg,thread=single` | 两种拓扑仍在同一超时函数中停止 |
| 单线程加指令计时 | 再加 `-icount shift=1,align=off,sleep=on` | 两种拓扑均到达 `_trust_cache_runtime_init.cold.3+40`，报告 Image4 接口缺失 |

当首次 panic 来自 `_kern_timeout_try_panic` 时，测试按 [XNU 的超时格式](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/kern/timeout.c) 读取 GDB 已经捕获的参数。只有明确报告[禁用抢占超时](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/arm/preemption_disable.c)、起止计数与总时长吻合、净时长达到内核阈值的样本才计为计时对照。`clocks.json` 的 `preemption` 字段保留计数、总纳秒数、净微秒数和阈值，不保存栈内容。其他超时会让对照检查失败。内核阈值和调度检查保持原样。

三组都从按摘要固定的上游 `gdb-stop.py` 生成临时副本。[QEMU 8.2](https://github.com/qemu/qemu/blob/v8.2.2/target/arm/helper.c#L8837) 在 GDB XML 中把 64 位控制寄存器命名为 `SCTLR`，11.2 使用 `SCTLR_EL1`。副本从 XML 读取实际编号和寄存器值，两种名称都缺失或同时出现时停止。报告中的 `sctlr_xml_name` 保留原始名称。上游脚本和子模块保持原样。

对照组沿用上游的 QEMU 参数，另外两组只改变 TCG 线程和计时方式。GDB 与独立跟踪都使用 `shift=1,align=off,sleep=on` 进行指令计时，保留空闲等待，避免无活动计时器时卡住。独立的 `native.py` 不插入断点，使用 1,536 MiB RAM 和 768 MiB 窗口。详见 [QEMU 指令计时说明](https://www.qemu.org/docs/master/system/invocation.html)。这些结果不能用于估算手机性能。

独立跟踪通过私有管道使用 [QMP 协议](https://www.qemu.org/docs/master/interop/qmp-spec.html)。先暂停虚拟 CPU，收到握手并协商能力后才开始计时。结束时逐条确认暂停、检查 `query-status`、读取 PC 并退出。事件与命令响应分开处理，警告单独写入临时文件。无法取得暂停状态、命令应答超时或缺少 PC 均判定为观察失败，不会推断内核停机。 独立跟踪与停点工具都指定 `virt,virtualization=off,secure=off,gic-version=3`，分别导出各自内存和 CPU 配置下的 FDT。

可以先运行 `python3 tests/qemu/monitor.py`。这个测试仅在虚拟 RAM 中放置两条 AArch64 指令，不加载固件、内核和磁盘。它使用与独立内核相同的 QMP 和跟踪参数，检查 `0x40200000` 处的 WFI 已执行、暂停时 PC 为 `0x40200004`。再进行内核对照时，程序会同时比对 QEMU 版本、EFI、内核、固件代码和空白变量模板的摘要。

查看 `madrid-qemu-clocks` 中的 `clocks.json` 和六份串口日志。对照程序允许速度足够的主机在默认设置下直接到达 Image4 诊断。缺少观察点、调试工具超时、指令计时仍触发内核超时，或与独立跟踪的 panic 调用位置不同，均使对照检查失败。检查成功仅说明在所测时钟下复现了同一个已知故障，`boot_passed` 保持为 `false`。

### 两条源码内核路径的验证结果

读取离线包中的 `observation/native.json` 和 `observation/collection/native.json` 可查看实际执行顺序。每个入口只记录首次到达，异常最多保留八个。没有返回地址的异常也计入失败。程序用 `watched_without_entry` 区分已监视却没有执行的入口与当前构建没有的符号。不保存完整寄存器、原始跟踪或虚拟机变量。 两次启动分别生成新的虚拟机随机种子。配置比对只在计算第二份摘要时将这 256 字节归零，保留两份原始 ADT 摘要，拒绝种子复用和其他配置差异。

CI 用[启动核验程序](tools/boot_observation.py)复查同次构建的两份串口、EFI 和两种源码 XNU 输入。它检查异常和调用者相对符号的偏移，还要确认调用指令确实跳到 `_panic`，且后续异常处的 `0xe7ffdeff` 与 XNU 的 `TRAP_DEBUGGER` 一致。源码内核在信任缓存初始化时缺少 Image4 接口，会先进入 `_panic`，再进入 `_DebuggerTrapWithState` 并停机。此时 `native.py` 仍返回非零，构建摘要和离线包均标明 `early_execution_passed = false`。未识别的异常、中断的观测、错误的输入摘要或顺序不符都会中止打包。

归档成功只表示已复核本次观测。即使早期执行通过，也不代表已经挂载根卷、进入用户空间或在 Madrid 上启动。可单独复核，或在 Linux 安装 AArch64 QEMU 和 ArmVirt 固件后改用空的新目录并加 `--record` 重跑。

```sh
dir=../private/verified
python3 tools/boot_observation.py --standalone "$dir/standalone" --xnu "$dir/xnu" \
    --efi "$dir/efi" --observation "$dir/observation"
```

### 独立交接程序

测试使用实际的 RELEASE `UniXNU.efi`、`DarwinBoot.efi` 和同批编译的验证驱动。除双核计时测试外，虚拟机使用一个 CPU 核心，启动源为只读 ESP 或内存中的只读 FAT。仅在临时目录生成合成的 AArch64 测试程序、测试 ADT 和测试信任数据。QEMU 不接入手机和外部磁盘，不执行 iOS 内核。

上游验证驱动检查 33 个异常请求和 8 组错误视频参数。成功交接后，独立程序检查 EL1、启动参数、16 KiB 对齐和通过 RAM 盘传输的 Madrid DTB，再执行同一套可移植驱动测试。通过时写入 `out/uefi-test.json` 和每种配置的串口日志。

- `headless`、普通 `GOP` 和 `chosen32` 使用不支持 16 KiB 页的 Cortex-A72，作为对照。
- `mmu16k` 使用 Cortex-A710、两个虚拟 CPU、GICv3 和指令计时。独立的 EL1 程序通过 PSCI HVC 检查 CPU1 初始状态，为它提供专用栈并启动它。CPU1 校验调用参数、核心编号和计时器状态后才回应。CPU0 进入 16 KiB 页表后再检查一次 62.5 MHz 虚拟计时器。两核都先检查屏蔽中断时的到期状态。
- `fileset` 把同一段自编 EL1 程序放进单成员 `MH_FILESET` 测试容器，让文件偏移和虚拟地址偏移相差 16 KiB。通过 DarwinBoot 交接后重复上述检查。这项测试没有运行原厂扩展或原厂信任数据。 这一用例还会让 DarwinBoot 在 256 MiB 范围内填入最多 64 个 EFI 保留区。EL1 程序从最终的 `boot_args` 和 ADT 再读一次，核对表内顺序、未用槽位、连续头部以及 `memSizeActual`。
- 双核用例要求出现两条 `MADRID-ROOT` 记录。使用内存中的合成介质，分别核对从第 31 块开始跨越 16 KiB 边界的 1024 字节读取，和从第 3 块开始的 16 KiB 读取。串口结果包含卷号、容量、起始块、实际字节数与数据 CRC32。单核反例应在读盘前停止。
- 只有上述无屏测试会为 CPU0 映射三个虚拟 GICv3 页面，确认处理器编号后唤醒 Redistributor。计时器到期时先核对待处理中断，再解除屏蔽。EL1 向量连续两轮读取 PPI 27 并完成应答，每轮都要清除活动和待处理状态。清理时恢复计时器、向量表、优先级和中断配置。此项验证自建客体内的投递，不证明 XNU 次核或真机中断可用。
- [QEMU GIC 事件](https://github.com/qemu/qemu/blob/v8.2.2/hw/intc/trace-events#L107-L111)会包含固件阶段的中断。因此检查程序按 [PL011 写入](https://github.com/qemu/qemu/blob/v8.2.2/hw/char/trace-events#L51) 确定测试范围。归档只保留 `qemu-mmu16k.gic.clean.log` 和 `qemu-fileset.gic.clean.log` 中的两条串口标记及其间的两次应答，复核时拒绝错误的中断号、CPU、次数或次序。
- 两种屏幕、`ufs` 和 `chosen64` 使用 [QEMU 的 max CPU](https://github.com/qemu/qemu/blob/v8.2.2/target/arm/tcg/cpu64.c#L1172)。测试程序为自己的文本、数据和串口建立 16 KiB 映射并打开 EL1 地址转换。它检查只读映射及两端的空页，再把同一个物理页交给板级 GPU 页表生成器。CPU 逐段查询得到的地址应与四个 4 KiB 叶条目一致。测试不安装 GPU 页表，也不访问真实 SMMU。
- 测试固件为虚拟帧缓冲区独占按 16 KiB 对齐、向上取整的页。开启 EL1 地址转换后，绘制前逐项比对 CPU 和 GPU 页表覆盖的物理地址、只读 GPU 权限及首尾保护页。主屏占用 774 个 CPU 页和 3096 个 GPU 叶条目，背屏分别为 143 和 572。串口复核独立检查实际物理范围与 256 MiB 的加载窗口互不重叠。
- CI 另用一份临时构建的 [ArmVirtQemu 固件](https://github.com/tianocore/edk2/tree/fbe0805b2091393406952e84724188f8c1941837/ArmVirtPkg)，向 [ramfb](https://github.com/tianocore/edk2/blob/fbe0805b2091393406952e84724188f8c1941837/OvmfPkg/QemuRamfbDxe/QemuRamfb.c) 追加两种分辨率。测试选择器调用 GOP 切换模式后运行同一份应用，核对菜单截图、行跨度和交接结果。可按 [工作流](.github/workflows/uefi.yml) 构建测试固件并为 `bash tools/build.sh qemu` 指定 `MADRID_QEMU_FIRMWARE`。虚拟 GOP 无法验证 Madrid 的 DSI、亮度或实际刷新率。
- 每种分辨率都从同一台虚拟机取得两帧。第一帧是菜单，第二帧是退出启动服务后由 EL1 测试程序经 `madrid_fb_blit` 写入的[校准图](tests/qemu/chart.c)。[检查程序](tools/verify_efi.py) 对 QMP 截图解压、核对 RGB 行数据和预先固定的主机参考散列。两屏共检查 3,751,488 个像素，包括单像素边框、灰阶、颜色顺序、细线和棋盘格。两个场景独立运行。
- `chosen32`、`chosen64` 在 1.5 GiB 的 ArmVirt 上无盘启动。主机把 16 MiB 的测试卷压缩后载入虚拟内存，分别用一格或两格大端整数传入 [FDT 的 /chosen](https://www.kernel.org/doc/Documentation/devicetree/bindings/chosen.txt)。测试 PEI 从独立的 [QEMU fw_cfg](https://www.qemu.org/docs/master/specs/fw_cfg.html) 文件 `opt/madrid/placement` 读取实际加载区间，在缺失分配、长度不符、属性越界和重复发布时要求拒绝，最后由 Mu RELEASE DXE 挂载。[VolumeProbe](tests/qemu/VolumeProbe.c) 用同一份校验代码测试越界、重叠、损坏索引和分配不匹配，再核对只读卷上跨越 1 MiB 边界的两个扇区，从同卷启动 UniXNU。测试地址仅用于 ArmVirt。

### Madrid 固件的内存卷交接

[固定版 UniXNURamDiskDxe](https://github.com/UniXNU/UniXNU/blob/1fdfbc52d9d3aa72e29ac7ff686a02887d22c1eb/package/UniXNUPkg/Driver/UniXNURamDiskDxe/UniXNURamDiskDxe.c#L227-L247) 会先读取 `0xa70ff000`。本地 OTA 的 `adspslpi-region@a1400000` 把 `[0xa1400000, 0xa7300000)` 标记为 `no-map`，包含整个邮箱页。写入或探测这个地址都会违反 Madrid 的内存约束。切勿使用依赖此地址的 BootShim 或原版 RAM 盘 DXE。

1. 用 `python3 tools/stage_ramdisk.py --check` 核对固定版上游、DTB 和驱动源码散列。使用 `--output <新目录>` 可生成待集成的 DXE 副本。运行 `bash tools/build.sh package` 时，脚本将独立副本交给 UniXNU 的 `--local-package`，使用 [Mu Basecore](https://github.com/microsoft/mu_basecore/tree/cfb93724a06ff86ff5ba971413368a7809ee42a5) 编译 `MadridRamDiskDxe.efi`。上游目录保持不变。镜像检查另会拒绝在 BootShim 或固件中直接发现的已知字面值，无法借此排除压缩固件或分段生成的地址。
2. 真实固件须在确认完整 DDR、动态保留区和实际分配后，给出独立的、页对齐的载荷分配，写入 [PI 内存分配 HOB](https://uefi.org/specs/PI/1.8/V3_HOB_Code_Definitions.html) 和 [载荷 HOB](package/MadridHandoff.h)。前者必须为 `EfiReservedMemoryType`，长度向上取整到 4 KiB。后者必须给出与 `linux,initrd-start`、`linux,initrd-end` 相同的原始边界，结束地址不含在内。固件必须从自己掌握的分配记录取得边界。
   - 可在平台 PEIM 中引入生成目录的 [MadridPei.h](package/MadridPei.h)，链接 BaseLib、BaseMemoryLib、HobLib。调用 `MadridPublishPayload` 前先校验整个只读 FDT，传入真实放置记录、FDT 和总长，以及从同一份树中查到的两项属性指针和字节数。函数只创建私有 GUID HOB，不申请载荷页，也不读取载荷内容。缺失保留页、重复登记或任意检查失败时须停止交接。
   - [主机测试](tests/pei.c) 用实际生成的约束验证页边界、64 位高地址、失败分支和重复发布。ArmVirt 的 [PEI 测试实现](tests/qemu/PayloadHob.h) 只适用于虚拟机。手机仍需提供自身的可信加载记录、实时分配和固件实现。
3. [板级检查](package/MadridPayload.h) 在首次读取载荷前，核对上述信息和 DTB 中 64 个固定保留区，拒绝与 FDT 本身重叠。[运行时检查](package/MadridLiveMemory.h) 还会检查 FDT 所在页、载荷的完整 DRAM 范围、内存保留表和 `/reserved-memory`。载荷和 12 项动态申请必须各自由同一次 EFI 内存快照中的保留页覆盖。驱动拒绝重叠、缺项、重复、运行时页和禁止读取的页。检查通过后才会验证 `UNXNFAT1` 索引与填充。
4. 动态申请总计 459,608,064 字节。固件须在交接前解析每一项，在实时树中提供唯一的 `reg`，并保留原有大小、对齐和允许范围。模板仅生成约束，无实机分配地址。两项无盘 QEMU 测试将这 12 项放在虚拟机专用的 `[0x64000000, 0x80000000)` 保留池，远离 ArmVirt 的 PEI 设备树副本和压缩卷。测试验证缺项、错误对齐、越界和页属性不符等情况。测试不会将此内存布局用于手机。
5. 原厂 `fastrpc_far_region` 只描述 CDSP 的设备虚拟地址。DXE 与主机只承认原厂 `compute-cb@10` 对应的双向唯一引用、精确地址范围和显式单元宽度。该节点不能附加物理分配，也不提供可用内存。二进制 FDT 保留表单独检查，既不能覆盖卷，也不能覆盖已解析的动态分配。
6. 测试固件直接嵌入上述 Mu RELEASE 文件。无盘应用通过 [Firmware Volume 2](https://github.com/tianocore/edk2/blob/fbe0805b2091393406952e84724188f8c1941837/MdePkg/Include/Protocol/FirmwareVolume2.h) 读取唯一的驱动 PE32 节，逐字节比较后记录摘要。打包时两份日志、生成清单和交付文件必须一致。该驱动供固件集成使用，不能当作独立应用或整机固件。

上游的 `WindowSize.h` 和 `Test/window-size.c` 将内存窗口上限定为 16 GiB。随附生成器仍把 8 GiB 加 2 MiB 当作超限输入。本测试按当前上限生成 16 GiB 加 2 MiB 的越界样本，并保留原值作为格式正确但虚拟机没有足够内存的样本。两种错误必须由原始验证驱动分别判定。未修改加载器和验证驱动。

只构建测试程序时可运行 `python3 tests/qemu/run.py --dtb out/madrid.dtb`。独立程序依赖 QEMU virt 的串口和内存布局，不进入正式镜像。

### 用本地发布包复测虚拟计时器

解压同一提交的 `madrid-v57ap-offline`，在下列命令中用实际目录替换 `../private/verified`。命令需要可交叉编译 AArch64 的 Clang、LLD、llvm-objcopy、llvm-nm 和 `qemu-system-aarch64`。两份 64 MiB 文件分别是发行版 AAVMF 的代码和空白变量模板，测试时使用变量副本。Windows 上也可以显式指定这两个路径。

```sh
python3 tests/qemu/run.py --dtb ../private/verified/x86/madrid.dtb \
  --efi ../private/verified/efi --firmware ../private/AAVMF_CODE.fd \
  --variables ../private/AAVMF_VARS.fd --timers ../private/qemu-timers
```

该命令校验发布清单中的 DTB 和两个 EFI 摘要，编译测试程序，先后运行双核 `shift=1`、双核 `shift=2` 、单核反例和单成员集合的双核 `shift=1`。单核反例缺少 CPU1，必须在次核检查处仅出现一次 `MADRID-QEMU FAIL 08003`，不得出现双核和驱动成功标记。查看 `timers.json`、四份串口日志和对应的 `*.gic.clean.log`。三组双核日志各应包含两次应答，单核反例在指定范围内应为零次。这个本地复测无需 DarwinBootValidation 驱动，不能替代 CI 的完整 UEFI 测试。

Windows QEMU 11.2 随附的固件在进入 UniXNU 前会记录部分设备探测错误。对照使用 [Ubuntu Noble 的 AAVMF](https://packages.ubuntu.com/noble-updates/all/qemu-efi-aarch64/download) 2024.02-2ubuntu0.10，代码和空白模板摘要与 Linux 工作流相同。此时先前的八条早期诊断消失，两次独立内核观察的共有入口、panic 和停机位置相同。没有据此推断虚拟 TPM 或真机功能。

## 双屏触控

[MadridDigitizer](drivers/MadridDigitizer.cpp) 使用锁定版本的 [IOHIDDevice 接口](https://github.com/apple-oss-distributions/IOHIDFamily/blob/e31e90a24c27ad6cbe981650d12a1a4124065b03/IOHIDFamily/IOHIDDevice.h)。每屏一个实例，位置由 SPI 控制器区分。探测成功后固定该屏的描述符和最大触点报告。中断入口只记录首个有效的 `mach_absolute_time()` 时间戳，工作队列再读取触点，通过 `handleReportWithTime` 交付 62 字节输入。拒收时保留原时间戳。正常关闭先发送抬手，终止请求被拒绝时再次关闭不会重复发送。提供方已移除时释放本地引用，停止提交。主机和隔离的 EL1 测试客体模拟 IOKit 生命周期。[帧检查](tools/hid_trace.py)逐字节比对双屏与五个传感器的九帧报告。测试替身不进入 XNU。

macOS 上，`digitizer` 复用 XNU 生成的编译参数，并使用锁定的 IOHIDFamily 头文件和 SDK 的 HIDDriverKit 声明。[检查程序](tools/hid_target.py)核对目标版本、头文件来源、虚表、六个入口和十个已进入内核的板级接口，输出 `MadridDigitizer.o` 及 `digitizer.json`。缺少的符号列在 `missing_in_development`。这里统计的是 DEVELOPMENT 内核本身，不含预链接的系统组件。

### V57AP 触控与传感器的离线链接

完整预链接会用[接口核对程序](tools/hid_abi.py)比较两份真实的 arm64e 对象、原始 IOHIDFamily 和预链接后的组件。检查要求组件指令不变，抽象基类唯一，207 个方法槽的类型和顺序一致。每个客户端继承 149 个内核方法，重写 9 个方法，其余 49 个方法取自该组件。另核对父类、208 字节实例、受保护的构造和析构函数以及元类。触控重写厂商名称，QSH 重写 `setReport`，所以两个客户端各需 52 项，合计 53 个不同的组件符号。

macOS 的 `prelink` 步骤还会通过 [ld-classic 的 `-r` 选项](https://github.com/apple-oss-distributions/ld64/blob/main/doc/man/man1/ld-classic.1#L106-L107)临时合并两个客户端。[链接检查](tools/hid_link.py)会逐个比较导入目标，拒绝未解析的符号、空条目或消失的入口。结果分别在 `prelink.json` 的 `hid_abi` 和 `hid-link.json` 中。临时对象和地址表仅供本地检查。其他主机可以用 `tools/relink.py` 重算组件映射，再用 `tools/verify_outputs.py --linked` 与 macOS 构建比对。

上述检查不执行系统组件，两个客户端均未安装到启动内核。实际启用仍需完成注册时序、引脚与供电、实机中断、背屏校准和 SSC 服务核验。

主屏用 GT9926，背屏用 GT9615。固件校验包含对应 PID、VID、厂商校验和与文件 SHA-256。主机测试经过 QcomGeniSpi 的 FIFO 传输代码，在模拟寄存器上读取版本、IC 信息与多点事件。实现参照 [Goodix 适配指南](https://github.com/goodix/goodix_ts_berlin/blob/6c4b81587d43cf4ebf59cc63fe2916d77e4e8ce2/docs/Porting_Guide.md)、[SPI 封装](https://github.com/goodix/goodix_ts_berlin/blob/6c4b81587d43cf4ebf59cc63fe2916d77e4e8ce2/goodix_brl_spi.c#L61-L86) 和 [事件定义](https://github.com/goodix/goodix_ts_berlin/blob/6c4b81587d43cf4ebf59cc63fe2916d77e4e8ce2/goodix_brl_hw.c#L1152-L1170)。

每个控制器独立维护触点状态。驱动要求现场校准的坐标范围与 IC 信息一致，核对八字节帧头与触点长度，拒绝重复 ID、错误校验和、越界坐标和过期时间戳。仅处理标准手指事件，最多十点。手掌事件会释放活动触点。主屏使用原方向，背屏需明确指定顺时针或逆时针。未实测小米扩展帧、硬件供电、中断应答或 HID 发布。模拟数据不能用于设置实机坐标或方向。

[MadridHid](drivers/MadridHid.c) 为两个触控器各维护一份独立状态。报告按 [HID 1.11](https://www.usb.org/sites/default/files/hid1_11.pdf) 和 [Digitizers 用途表](https://www.usb.org/sites/default/files/hut1_5.pdf#page=171) 生成。各提供方在自己的串行工作队列中使用刚探测的 Goodix，提供已确认的物理尺寸和同步接收函数。主屏五种配置的原始 MDSS 数值均为 732、1590，背屏为 378、619。只有提供方确认以 0.1 毫米为单位时才能使用该描述符。当前尺寸的单位和背屏方向仅由合成测试指定。

每帧最多十个触点。根据[抬起与计数约定](https://learn.microsoft.com/en-us/windows-hardware/design/component-guidelines/touchscreen-required-hid-top-level-collections)，释放沿用上次成功交付的坐标，并计入该帧的触点数。接收方拒收时保留原状态，关闭前必须交付尚未上报的释放。未注册真实 IOHIDDevice，仍需验证 V57AP 服务接口、各自的接收方和中断处理。

轮询接口保持只读。可选的 `madrid_hid_irq_open` 需要已验证的固件、独占 SPI、独立确认的事件地址和 [Berlin 同步协议](https://github.com/goodix/goodix_ts_berlin/blob/6c4b81587d43cf4ebf59cc63fe2916d77e4e8ce2/goodix_brl_hw.c)。驱动会重新读取版本和 IC 信息并逐一比对。提供方屏蔽该路中断后，可调用 `madrid_digitizer_capture` 保存时间戳，在工作队列用 `madrid_digitizer_drain` 消费一次。也可以在工作队列直接调用 `madrid_hid_irq`。仅当标准触点帧校验通过时，才按 [SPI 写入格式](https://github.com/goodix/goodix_ts_berlin/blob/6c4b81587d43cf4ebf59cc63fe2916d77e4e8ce2/goodix_brl_spi.c#L115-L129) 向已确认的地址写入一个零字节。HID 拒收时用 `madrid_hid_retry` 重交原帧，不重复收发 SPI。只有 `MADRID_IRQ_HANDLED` 允许重新打开中断。传输失败或格式不符时须保持屏蔽，关闭原流，再以新的代次探测。该接口不会自动连接实机中断。

以下命令在 Python 虚拟环境中安装只供主机解析用的两个包。它们不会写入内核。解析器从编译后的驱动读取每屏一份 595 字节描述符、一份能力报告和两份 62 字节的对角触点报告。

```sh
python3 -m pip install --only-binary=:all: --no-deps --require-hashes -r tools/hid-requirements.txt
python3 tools/test_drivers.py --hid
```

## 视频请求检查

从四份 Art v2 的 `media_codecs` 配置取普通非安全条目的交集。当前包括 AVC、HEVC、APV 编解码与 AV1、VP9 解码。省略 VVC、低延迟专用条目、受保护会话和静态图像。计算参考 [AOSP 的视频块数与速率检查](https://github.com/aosp-mirror/platform_frameworks_base/blob/master/media/java/android/media/MediaCodecInfo.java#L2396-L2407)。每边向上对齐到 16 像素块，按原始分数比较帧率，并同时约束宽高、对齐、每帧块数、每秒块数和码率。

`madrid_video_request` 还要检查控制、码流、像素三个地址空间的 SID、映射边界和有效数据长度。接口只校验普通非空请求的参数。未选择 VPU 固件或创建硬件编解码会话，配置上限不能当作真机吞吐量。

[视频页表](drivers/MadridVideo.c) 在调用方确认使用 32 位输入和 4 KiB 叶项后，为三个普通上下文各建一套未激活的页表。输入缓冲区只读，编码时读像素，解码时读码流。控制区和输出缓冲区允许读写。每个上下文可有不同的分段和相同的 IOVA，但不能共享物理页。每段物理内存按 16 KiB 对齐，最多共 512 段。任何上下文代次失效、地址越界、权限不符或容量不足时均不发布结果。构造过程不写入硬件。

## 相机和闪光灯

本次 OTA 的 9 个 QTI 模组文件使用相同的 V7 结构前缀。读取器核对区段边界、配置名、传感器记录、EEPROM 和可选配件。以下数据来自配置文件和板级设备树，无法据此判断某台设备实际装了哪个模组。

| 插槽 | 模组 | GENI I²C 基址 | 7 位地址 | CSI PHY | ID 寄存器 | 配置中的 ID | 闪光灯 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | 主摄 a、b | `0x1984000` | `0x10` | 3 | `0x3107` | `0xbf89` | 1 |
| 0 | 主摄 c、d | `0x1984000` | `0x10` | 3 | `0x3107` | `0xbfa1` | 1 |
| 1 | 前摄 a、b | `0x884000` | `0x10` | 4 | `0x300b` | `0x5144` | 无 |
| 2 | 超广角 a | `0x880000` | `0x36` | 2 | `0x300b` | `0x5144` | 3 |
| 3 | 长焦 a、b | `0x1988000` | `0x2d` | 1 | `0x0000` | `0x1b75` | 仅 a 使用 2 |

提供方须从独立的校准信息确认模组后缀。驱动将后缀、总线、地址、CSI PHY、寄存器和传感器 ID 一同匹配。长焦 b 的模组配置没有声明 `flashName`，即使设备树中有相应连线也不会分配闪光灯。三路共用的 PMH0101 LED 只允许一个使用者，检查 500 mA 和 300 ms 的配置上限。实际限流、温控、关断、曝光同步和图像采集均未接通。Android 库和调校数据没有进入内核。

运行 `python3 tools/camera_bus.py ../stock-new` 核对[控制器与模组接线](dts/madrid-camera-buses.dtsi)。两组 GENI QUP 下的四条 1 MHz I²C 总线连接四个传感器、四个 EEPROM、四个对焦马达和两个防抖端点。原厂防抖节点的多个 `reg` 值或 `0x78` 只保留为元数据，不用于地址探测。32 组引脚状态均未激活。传感器时钟为 19.2 MHz。

`pm8010_m_l5` 的调节范围覆盖 1.8 至 3.3 V。十二个传感器、EEPROM 和马达端点都指定 1.8 V，长焦防抖的 `cam_v_custom3` 则指定 3.3 V。这两组请求没有共同电压。驱动会拒绝同时请求，具体设备是否分时使用或采用其他供电方案仍待核实。基于原厂表逐项检查 65,536 种组合，其中 8,194 种满足静态条件（含空闲），49,152 种包含不存在的端点，8,190 种发生冲突。

[相机探测](drivers/MadridCamera.c) 要求提供方先确认校准后缀、供电、时钟、复位、总线所有权和 16 位大端传输。只允许访问相应模组的 ID 寄存器。按 [I²C 组合事务](https://docs.kernel.org/6.19/i2c/i2c-protocol.html) 发送两字节寄存器地址并以重复起始条件读取两字节。探测结果和 `madrid_camera_light` 的占用令牌都要求操作前后的状态和代次一致。主机和虚拟机使用模拟接收函数，不会驱动 GENI、马达或防抖器件。

## 基带与 ADSP 通知

驱动按 [SMP2P v1 数据结构](https://github.com/torvalds/linux/blob/v6.19/drivers/soc/qcom/smp2p.c#L41-L79) 读取内核提供方取得的稳定副本。原厂设备树指定 modem 入站 SMEM 435、ADSP 入站 SMEM 443，IPCC 消息分别为 `<2 2>` 和 `<3 2>`。每一端单独追踪 `slave-kernel` 的 fatal、ready、handover、stop-ack 和 shutdown-ack 位。首次采样或重启标志翻转时只记录当前电平。看门狗走独立中断。

主机测试检查未对齐输入、截断和重复条目、过期样本、收发方向颠倒及重启。提供方需要在链路重置时清空本地记录。该路径不发确认信号，不访问实际共享内存，不启动 PAS 或射频。

### GLINK 接收

[接收器](drivers/MadridGlink.c) 读取已有连接的私有快照。按 [SMEM 描述符布局](https://github.com/torvalds/linux/blob/v6.19/drivers/rpmsg/qcom_glink_smem.c#L251-L280) 使用条目 478 中的 RX 尾、头游标和条目 480 的实际容量。[原生 v1 数据帧](https://github.com/torvalds/linux/blob/v6.19/drivers/rpmsg/qcom_glink_native.c#L843-L950) 支持首段、续段和 8 字节对齐的回绕。驱动逐段核对远端通道、本地接收缓冲编号、剩余长度、链路代次和快照序号。只有成功接收后才能提交下一条记录的位置。

| 处理器与通道 | 单个缓冲区字节数 × 数量 | 接收范围 |
| --- | --- | --- |
| MPSS `IPCRTR` | 2048 × 5，8192 × 3，17408 × 2 | 直连 QRTR 服务的上线和下线，仅读取元数据 |
| ADSP `IPCRTR` | 2048 × 5，8192 × 3，17408 × 2 | QSH 服务 400 及指定端口的普通消息，上限 2048 字节 |
| ADSP `adsp_apps` | 512 × 20 | 匹配已校准输出流的 GPR 完成通知 |

数量来自本次 OTA，不能据此推断运行时分配的通道和缓冲编号。提供方还需完成通道协商、分配接收缓冲、同步共享内存和发送确认。链路重启后须废弃未完成的数据并更换代次。此路径不写 SMEM，不处理无接收缓冲的传输模式，不会启动远端处理器。

### ADSP 发送

[内核发送端](drivers/MadridGlinkTx.c) 仅接收 [QSH 请求](drivers/MadridQrtr.c) 和[已校准音频图的写入请求](drivers/MadridPcm.c)。每条已协商的通道由一个串行工作队列持有。对端用 [GLINK INTENT](https://github.com/torvalds/linux/blob/v6.19/drivers/rpmsg/qcom_glink_native.c#L962-L1028) 公布可用缓冲区，整批通过后才加入列表。本地最多同时记录 32 个远端编号。发送时为完整请求保留一个足够大的空闲缓冲区，优先使用最小的合适项。MPSS 不接受发送绑定。

发送端按 [SMEM](https://github.com/torvalds/linux/blob/v6.19/drivers/rpmsg/qcom_glink_smem.c#L121-L181) 条目 478 的 TX 游标和条目 479 的实际长度计算剩余空间。为满队列状态和读取通知各保留 8 字节，按 [v1 数据格式](https://github.com/torvalds/linux/blob/v6.19/drivers/rpmsg/qcom_glink_native.c#L1389-L1459) 生成首段和续段。发布回调必须在同一锁下检查游标及代次，复制数据并完成内存排序后才能更新头指针并通知对端。明确未提交时可重试。提交状态不明时必须静止传输并重新建立会话。

只有匹配的 `RX_DONE` 才能移除已提交的编号，协商允许时 `RX_DONE_W_REUSE` 可将它归还列表。音频页仍须等 GPR 完成通知。主机和虚拟机测试在独立缓冲区执行回环，未向实体 ADSP 发布数据。

从 `madrid_glink_tx_pcm` 接收请求起，提供方须固定流、图和缓冲区，串行处理所有发送及回执。每次重试和每个分段提交前后都会复核端点、路由、代次及音量。最后一段成功后才把 480 帧计入硬件进度上限。尚未发完的令牌不能释放页面。若静音或停流与发布同时发生，`MADRID_GLINK_ABORT` 表示必须停止并排空传输，即便最后一段已到达对端也不得重试。待图、DMA 和回调全部静止后，`madrid_pcm_close` 清零独占页。再次启动须更换代次。

## Adreno 850 v2

[GPU 接线](dts/madrid-adreno.dtsi) 连接 GPUCC、GX、GMU、GEM 到 MC 的互连、QFPROM 分组字段、共享同步区和 GPU SMMU。部分寄存器窗口是同一硬件的不同视图。QMP 时钟参数个数为零，原厂时钟数组末尾的额外零不代表第四个时钟。只描述 user、LPAC 和 GMU 的流 ID 0、1、5。双端口 TBU 声明 49 位 IOVA，三级 4 KiB 页表仅接受 32 至 39 位输入。设备树保持禁用。

运行 `python3 tools/adreno.py ../stock-new` 会根据原厂基树和覆盖层核对[档位表](dts/madrid-gpu-levels.dtsi)，加 `--emit` 可再生成。六组内存池只保留配置。四组档位分别有 20、24、26、28 行。两个 speed bin 为 216、284，另两组分别使用 SKU 3 或 29 以及 SKU 0。四组初始频率均为 222 MHz。调用 `madrid_gen8_level` 必须明确传入选择器、分组值、DDR 表和行号。1025 MHz 在第一组和其余组的总线要求不同，内核仅合并 29 种完全相同的行，保留 98 个索引。

[固件检查](tools/gen8.py) 对照本机 OTA 的 KGSL 模块和五个候选文件，记录 AQE、SQE 的字数、ZAP 的 ELF 边界和 GMU 的 23 个记录头。两个 GMU 文件内容相同。[Gen8 公共头文件](https://github.com/OnePlusOSS/android_kernel_modules_and_devicetree_oneplus_sm8850/blob/4c03af1d6d462b9573a7a9f85b983c6bae49497a/vendor/qcom/opensource/graphics-kernel/kgsl_gmu_core.h) 仅用于核对记录格式。内核的 `madrid_gmu_index` 返回四段数据在文件中的位置。其中地址 `0x10007f98` 的 40 字节没有相应的预分配记录。文件摘要和结构匹配不能确认可装载性。该接口不写内存映射寄存器，不选择或加载固件，不控制电压或频率。

## 双屏扫描输出

### NativeMetal 呈现请求

在上游 NativeMetal 子模块处于固定提交时执行 `python3 tools/metal.py`。它离线编译 [Rust 测试](tests/metal/src/main.rs)，使用 [NativeMetal 规划器](https://github.com/UniXNU/NativeMetal/blob/100be55dc19f8387753a0dee00e3eee9fc9fedf5/rust/metal-plan/src/batch_builder.rs) 的 `present_drawable` 为两块屏各生成一个 384 字节请求。Rust 的严格序列化器、Python 读回程序和内核 C++ 使用同一份 v1.2 数据。上游固定尺寸 GOP 路径保留平板的限制。

[MadridMetal](drivers/MadridMetal.cpp) 只接收一次显式等待和一次线性 BGRA8 呈现。每块屏幕单独绑定 Adreno 850 v2、面板、频率、上下文与地址空间代次。提供方须从可信资源表独立取得批次号、纹理和生产者信号值。校验时先复制固定长度数据，核对表位置、校验和、字段及只读重定位。收到同一时间线的完成通知后才能取得帧，显示端交还匹配的 `NmRetireRecord` 后才能进入下一批。接口不接收渲染指令，也不向 GPU 发包。

QEMU 的 DSI-1 和 DSI-2 测试用独立 CPU 生产者填充按 256 字节对齐的纹理，随后由 `madrid_fb_present` 整帧复制进 GOP。只有合成测试程序保留这块零填充空间。实际映射两端各有一个空页，行尾填充带有检查值。每个纹理的 4 KiB 叶项都与 CPU 的 EL1 地址翻译对照。QMP 逐像素检查原有图卡，测试帧率参数不代表实测刷新率。

| 接口 | 源行跨度 | 源 16 KiB 页 | 源 4 KiB 叶项 | GOP 行跨度 | GOP 16 KiB 页 |
| --- | ---: | ---: | ---: | ---: | ---: |
| DSI-1 | 4864 | 779 | 3116 | 4832 | 774 |
| DSI-2 | 2560 | 153 | 612 | 2384 | 143 |

### 时序和映射

原厂 OTA 的五组主屏时序和一组背屏时序共含 30 条常规记录。两屏的 24、30、60、90、120 Hz 分别对应索引 4、3、2、1、0。主屏另有五条 120 Hz QSync 记录，索引为 5，不能仅按刷新率选中。设备树为每条链路保留独立的 PHY 参数。主屏是 DSC 1.1，每行两个 604 字节的压缩块。背屏是 DSC 1.2，每行一个 596 字节的压缩块，保留跳过 PPS 更新的要求。

`madrid_dsi_transfer` 接收屏幕坐标中的非空受损矩形，主屏按全宽和 16 行对齐，背屏按整帧处理。参考 [MDSS 区域参数的读取顺序](https://android.googlesource.com/kernel/msm/+/254332cac02452764e4f8a7757dd5d3e64e8d84e/drivers/video/msm/mdss/mdss_dsi_panel.c#1415) 和 [DRM 的 DSC 块长算法](https://github.com/torvalds/linux/blob/v6.18/drivers/gpu/drm/display/drm_dsc_helper.c#L1334-L1340)。返回值只统计压缩像素载荷，未计入包头、指令和链路切换时间。驱动不发出面板命令。

板级接口使用上游 NativeMetal 纹理描述符和 NativeGOPWire 模式。内核提供方须保证页面归属、缓存一致性、纹理与生产者完成序号的对应关系，并在显示释放前保留缓冲区。检查通过后，`madrid_scanout_tables` 为一到两块屏幕生成未安装的只读 GPU 页表。像素格式限制为线性 BGRA8，映射长度为单帧向上对齐至 16 KiB。主机测试穷举两屏的 25 种刷新率组合，逐页核对 932 个 CPU 页对应的 3,728 个 4 KiB 叶项，以及映射前后的空页。

`madrid_fb_blit` 在现有 CPU 映射上复制矩形。它检查目标物理范围、映射代次、源和目标行跨度、尺寸、对齐和虚拟地址重叠。越界时整次拒绝，行尾填充保持不变。`madrid_fb_present` 还要求纹理身份、GPU 地址、地址空间代次与完成序号匹配。两者均由调用者保证底层物理内存不重叠并持有相应的锁。该接口不自行映射启动参数中的物理地址，不提交 GPU 命令，也不修改面板状态。

原厂 SDE 非安全上下文通过 APPS SMMU 的 `<0x400 2>` 接口连接。显示侧需单独提供映射。`madrid_sde_validate` 校验纹理代次、时序、长度和两路地址是否重叠。当前只接受 32 位地址窗口，排除 `[0, 0x20000)` 与 `[0xf8c94000, 0xfb75c000)`。

在调用方明确提供 32 位输入配置时，`madrid_sde_tables` 可在独立内存池里构造一套未安装的显示页表。构造前按纹理偏移逐页读取本次生成的 GPU 表，核对物理页、共享属性、写回缓存和只读权限。主机和虚拟机测试使用不同顺序和分段的两套地址，检查末页错位、漏页或可写时输出表不变。该检查只覆盖传入的内存快照，无法证明真机映射或供电情况。控制器和 DMA 保持未激活。

## 扬声器与触觉

三颗功放共享 I²C 控制器 `0xa8c000`。本次 OTA 的 `tfa98xx.cnt` 使用 PM3 容器，设备顺序与 DTS 的地址顺序不同。扫描器按 [TFA 容器结构](https://github.com/Goodix-vas/tfa98xx/blob/9ae7cc60b4f5a8d4e4e68a65a813758ed669dc16/inc/tfa98xx_parameters.h#L616-L654) 核对大小、CRC、设备与配置表。[音频策略检查](tools/speaker.py) 将容器与本次 OTA 的 ODM 混音器及工厂测试路径交叉比对。工厂名称不能用作三路 PCM 或 TDM 时隙的排列顺序。

| I²C 地址 | 容器索引 | 诊断配置 | 诊断索引 | ODM 工厂路径 |
| --- | --- | --- | --- | --- |
| `0x34` | 0 | left | 2 | speaker-top |
| `0x36` | 1 | right | 3 | speaker-bot |
| `0x35` | 2 | bottom | 5 | speaker-back |

板级驱动要求三个地址分别确认就绪、容器索引匹配，并选择同一播放配置 `stereo` 或 `stereo-f`，才能发布 NativeIOA2Audio 扬声器。实际的固件装载、校准和 PCM 路由仍需硬件提供方完成。

Madrid 的 `odm/etc/audio/sku_art/resourcemanager_art_mtp.xml` 指定 `QAIF-QAIF_AUD-RX-4`、48 kHz、三个 S32_LE 声道并要求扬声器保护。通用 vendor 配置使用 RX-1、双声道和 S24_LE。板级 [DTSI](dts/madrid-audio.dtsi) 保留两个 TDM 引脚组、时钟投票、ADSP 的 `adsp_apps`、音频 SMMU 流和低 384 MiB 的 IOVA 禁用区。LPASS 引脚组只记录本地编号，不推断寄存器长度。

[内核 PCM 适配](drivers/MadridPcm.c) 仅接收已建立且有保护的 RX-4 播放图，要求明确确认 `stereo`、三颗功放、声道排列与校准矩阵。每次从 NativeIOA2 的 8192 帧立体声环形缓冲区读 480 帧，按实际音量和矩阵生成 5760 字节，输出到提供方保留的单独 16 KiB 页。代码检查读取前后的生产位置和端点代次，不能使用落后整个缓冲区以上的采样。

数据包遵循 [GPR 消息头](https://github.com/torvalds/linux/blob/v6.18/include/linux/soc/qcom/apr.h)、[AudioReach V2 共享内存协议](https://github.com/torvalds/linux/blob/v6.18/sound/soc/qcom/qdsp6/audioreach.h)和[异步写入过程](https://github.com/torvalds/linux/blob/v6.18/sound/soc/qcom/qdsp6/q6apm.c)。客户端使用单调递增的令牌。完成消息必须匹配图代次、方向、端口、令牌、映射句柄和页地址。它只释放缓冲区，只有另外观测到的硬件帧数才会传给 IOA2 时钟。建立音频图、映射和传输由硬件提供方完成。主机和 QEMU 均使用合成音频与模拟回执。

触觉控制器位于 `0x890000` 上的 `0x5a`。根据 [AW8693XS RAM 格式](https://github.com/NothingOSS/android_kernel_msm-6.6_nothing_sm8735/blob/031e8669eb198d93e69532b01af973a1c2a82710/drivers/misc/haptic_hv/aw8693xs.c#L1621-L1631) 和 [目录计数方式](https://github.com/NothingOSS/android_kernel_msm-6.6_nothing_sm8735/blob/031e8669eb198d93e69532b01af973a1c2a82710/drivers/misc/haptic_hv/haptic_hv.c#L530-L535)，两份候选的 RAM 基址均为 `0x800`，分别包含 11 段和 4 段波形。内核可以核对原始文件摘要、校验和及每一段地址。未选择默认马达、传输固件或声明 AHS 就绪。

[触觉适配](drivers/MadridHaptic.c) 使用 [NativeIOA2 的峰值提取器](https://github.com/UniXNU/NativeIOA2Audio/blob/7811db0fe7c533d1b0bffa2031682211769430c5/src/NativeIOA2Core.c#L544)。提供方须核对控制器和固件、回读 RAM，并为具体马达提供已校准的单次波形、时长、保护状态及 128 项增益表，再把 `motor.ops` 交给 `madrid_audio_publish`。音频线程只更新最近的幅度。工作线程调用 `madrid_haptic_pump`，按 48 kHz 的帧时钟限制每 369 帧最多一次，丢弃来不及完成的请求。静音、取消和故障都会停止输出。提供方负责独立执行截止时间并禁止循环播放。重启前先等旧回调结束并处理停止请求。硬件保护、时钟、校准和 I²C 传输仍须在 Madrid 上验证。

## 传感器

[MadridQshDevice](drivers/MadridQshDevice.cpp) 为加速度、陀螺仪、磁力计、前置光感及接近各提供一个独立的 IOHIDDevice 接口。它使用 [QcomQshSensors 的通用描述符](https://github.com/UniXNU/QcomQshSensors/blob/6fd6328913a59247ad386d10496faa49011738b8/SensorsHid.c)，输入报告 ID 为 2，特性报告 ID 为 1。不要混用同仓库 Fuxi 专用的报告格式。macOS 的 `digitizer` 步骤同时编译 `MadridQshDevice.o`，检查八个内核接口并保存 `qsh-device.json`。两个 HID 对象都保持独立。

每类传感器仅允许一个已核实的拥有者。提供方在同一串行队列中完成以下步骤。

1. 发现唯一 SUID、验证属性和接线后调用 `madrid_qsh_device_open`。运动报告间隔可通过 HID 写入，延迟必须为零。提供方定期调用 `madrid_qsh_device_update` 应用最后一次请求。接近检测由提供方显式控制，环境光由 SSC 的变化通知驱动。
2. 在样本回调中调用 `madrid_qsh_device_offer`，同时传入匹配的 Mach 绝对时间。每路保留八帧，QTimer 只用来核对 SSC 样本。若队列已满，暂停推进该路接收，在下一样本到来前腾出空间并重交当前样本。
3. 离开接收回调后调用 `madrid_qsh_device_drain`。仅在成功交付时移出队首。退订、重新订阅或 SSC 重启后均不得重放旧帧。旧设备通过 `madrid_qsh_device_close` 释放，重新发现后再绑定。连接换代会清除旧订阅，重复的同代公告保持当前连接。

运动轴从 16.16 转成带三位小数的有符号 16 位值，按最近值舍入并限制在 ±32767 内。队列保存原始定点值和发生限幅的轴位图。光感传递整数 lux，接近事件的接收器掩码为 `0x40`，对应 Consumer 报告的近值 `0xff`，远值为零。主机测试使用 hid-tools 解码编译产物的五种描述符和报告，测试输入均为合成数据。

`MadridSensors` 使用锁定的 QcomQshSensors 管理器和 SSC 协议。未提供经过校准的三组坐标轴映射时只发现服务并读取属性。经上层明确提供映射后才能进入数据模式。加速计、陀螺仪、磁力计、环境光和接近传感器的默认选择来自本次 OTA 的注册表。光感和接近传感器要求按变化上报。前后 TCS3760 的集线器总线分别为 5 和 3，地址均为 `0x39`，不能凭地址分配 SUID。

板级 [QRTR 适配](drivers/MadridQrtr.c) 对应本机 OTA 的两条 SMEM GLINK 通道。ADSP 使用 IPCC 客户端 3 的信号 0，网络编号 2，`qcom,no-wake-svc` 包含服务 400。基带使用客户端 2 的信号 0。两者与 SMP2P 的信号 2 分开，传感器路径只接受 ADSP。路由提供方需分配查询及五类传感器所用的六个本地端口，并提供节点编号和服务代次。节点编号不能从处理器编号或网络编号推算。

参考 Linux 的 [QRTR 帧格式](https://github.com/torvalds/linux/blob/v6.18/net/qrtr/af_qrtr.c#L29-L74) 和 [控制消息定义](https://github.com/torvalds/linux/blob/v6.18/include/uapi/linux/qrtr.h)。接收路径支持版本字节 1 和不带扩展头的 3，只接收直连服务的公告、下线、对端退出和已匹配的 QMI 响应与通知。发送路径将 QcomQshSensors 的普通请求编码为带 4 字节填充的 v1 帧。传输、流控确认和电源管理仍由 GLINK 提供方承担。

主机测试使用模拟对端完成发现、属性查询、接近订阅、近远事件、退订和重启。旧连接的数据、重复时间戳、错误端口和不完整消息会被拒绝。尚未接入 Art 实机 ADSP 路由器，未发布传感器 HID 服务。

[MadridSensorHid](drivers/MadridSensorHid.c) 连接固定版本的 `SensorsHid` 描述符和事件转换函数。提供方须先核对传感器的物理接线与当前 SUID。对于光感和接近服务，仅接受前置 TCS3760 的总线 5、地址 `0x39` 和中断 11，拒绝背面同地址的总线 3 和中断 224。绑定在服务重启后失效，同一时间戳的事件只消费一次。运动量保留 16.16 定点值。接近时输出掩码 `0x40`，远离时清零。

## 离线复核固件

使用 Rust 和 Python 读取本地完整 OTA。读取器直接查询 EROFS 文件和 FAT16 卷，不挂载分区。检查使用元数据指纹、对应操作的数据摘要和文件摘要。清单中标注候选的固件仍需由实际硬件选型确认。

```sh
cargo build --locked --manifest-path tools/erofs/Cargo.toml
python3 tools/firmware.py OTA.zip --reader tools/erofs/target/debug/inspect_erofs
python3 tools/test_camera.py OTA.zip --reader tools/erofs/target/debug/inspect_erofs
cargo test --locked --offline --manifest-path ../UniXNU/drivers/NativeMetal/Cargo.toml -p native-metal-schema -p metal-plan --lib
```

## 启动内存

运行 `python3 tools/memory.py` 会按 [DarwinBoot 的连续窗口分配规则](https://github.com/UniXNU/DarwinBoot/blob/e27fa7b0708023282b7bc9850e2b913efe96b51c/DarwinBootPkg/Driver/DarwinBoot.c#L565-L601) 检查本地固件清单。加 `--kernel ../private/check/kernel.macho` 可量出实际 Mach-O 映射跨度。256 MiB 默认窗口还需扣除加载器的 32 MiB 余量、其他输入和对齐。原厂 UEFI 表的 `Kernel` 行是静态模板。若仅有这一段可用，按 32 MiB 对齐并加上 V57AP 内核的低位偏移，会短 25,182,208 字节，向后延伸还会覆盖 `TAGS`。

Madrid 从固定版 UniXNU 引用 [XNU 12377 的内存排除补丁](https://github.com/UniXNU/UniXNU/blob/1fdfbc52d9d3aa72e29ac7ff686a02887d22c1eb/profiles/os/macos-27.3-26C5035r/patches/xnu-12377/window-memory-excluded-ranges.patch)，搭配架构系列里的 `memwired-booter-size-accounting.patch`。只有带 `/chosen/darwinboot-memory-excluded` 属性的测试设备树才让加载器选择分段窗口。实机配置仍走连续分配，未从模板推算可用 DRAM。

在上面的源码内核命令中增加 `--span` 并使用新的输出目录，可单独测量 768 MiB 虚拟窗口。脚本在虚拟 CPU 停下后只读取 `vm_page_excluded_pages` 这一项 VM 计数，比较 EFI 区间向外对齐到 16 KiB 后的总页数。计数不一致或出现内核 panic 均返回失败。这个测试与 256 MiB 的 EL1 交接实验使用不同的客体和内存布局。

在 QEMU 8.2.0 和 11.2.0 的一次对照中，4 段共 8,192,000 字节，向外取整后占 8,224,768 字节。XNU 报告排除 502 页。两次都停在同一处 Image4 缺失检查。页数随 EFI 内存图变化，脚本从当次串口记录计算期望值。离线包的 `observation/span` 保存这项对照，核验时根据锁定的生成器重新计算剔除随机种子后的两份 ADT 摘要。

离线复核同一次启动保存的文件时，除 `--kernel` 外提供 `--fdt boot-fixed.dtb --map GetMemoryMap.bin --stride SIZE --version VERSION`。后两个参数必须来自该次 [GetMemoryMap 调用](https://uefi.org/specs/UEFI/2.11/07_Services_Boot_Services.html)。工具检查实际 DDR 边界，合并相邻的普通可用页，排除运行时内存、读写受限的页、[FDT 保留表](https://devicetree-specification.readthedocs.io/en/stable/flattened-format.html)、板级和实机的固定保留区。

`loader_descriptor_starts` 是 [DarwinBoot 的 AllocateWindow](https://github.com/UniXNU/DarwinBoot/blob/e27fa7b0708023282b7bc9850e2b913efe96b51c/DarwinBootPkg/Driver/DarwinBoot.c#L565-L617) 可能尝试的起点数。`possible_descriptor_starts` 只计入通过 DRAM、保留区和页属性检查的起点。若两者有差异，`unsafe_descriptor_starts` 会指出有多少次选择可能不安全。即使存在合格的连续空间，固件也可能先尝试另一段。只要存在这样的候选、DRAM 分多段、动态申请尚未解析或缺少整段 EFI 保留内存覆盖，`eligible_descriptor_starts` 即为零。即使有候选，仍需核对实际页分配与退出固件时的内存图。

在提供全部采集文件时，可加 `--compare-span fileset-volume.json`，配合本地复核过的 `--kernel kernel.macho`。独立 DEVELOPMENT 输入使用同次构建的 `volume.json`。工具从相符的传输报告推算增加 64 项排除表后的占用，调用锁定的 [MemoryWindow.h](https://github.com/UniXNU/DarwinBoot/blob/e27fa7b0708023282b7bc9850e2b913efe96b51c/DarwinBootPkg/Driver/MemoryWindow.h) 和 `DescribeWindow`。两组试算分别使用自动高地址内存策略和配置值，报告首选窗口大小、连续头部、合并损失、按 16 KiB 保留的字节数和冲突。最多重放 2048 个 EFI 描述符。仅比较同一快照，不生成物理地址、不执行分配，也不改变连续窗口检查的退出状态。

### 复核同一轮固件交接

[handoff.py](tools/handoff.py) 只读取已保存的本地文件。将以下输入放在同一私有目录，使用调用者独立取得的值。采集文件可能含有地址、设备标识和随机数据，不应提交到仓库。

| 文件 | 来源与格式 |
| --- | --- |
| `hobs.bin` | [PI v9](https://github.com/tianocore/edk2/blob/fbe0805b2091393406952e84724188f8c1941837/MdePkg/Include/Pi/PiHob.h) 从 PHIT 开始，至末尾 8 字节 END 记录结束的完整列表。保留原始字段，不根据副本地址修正指针 |
| `boot-fixed.dtb`、`GetMemoryMap.bin` | 同一次交接的完整设备树和原始描述符数组，含实际 DDR 与 12 个已解析的动态区间 |
| `placement.bin`、`payload.packed` | 加载器独立保存的两个小端 UINT64，分别为起点和末字节之后的地址。压缩卷必须覆盖这段区间的全部字节 |
| `lun0-primary.bin`、`lun0-backup.bin`、`lun4-primary.bin`、`lun4-backup.bin`、`media.json` | 下文的两套主备 GPT 和独立介质容量 |

```sh
python3 tools/handoff.py ../private/capture --variant madrid-16gb-1tb \
    --kernel ../private/check/kernel.macho --stride "$DESCRIPTOR_SIZE" --version "$DESCRIPTOR_VERSION"
```

程序检查两个 GUID 的唯一性、分配与页边界、FDT、EFI 描述符、压缩分块索引、GPT 和 Mach-O 的内存需求。文件一致性无法证明采集来源或内核实际获分配，也不验证卷内容或执行资格。输出不会改动 `board.toml`。

两项 ArmVirt 无盘测试还会在同一次虚拟启动中保留 PI 列表、FDT 和 EFI 内存图的副本。EL1 测试程序到达终点后，主机用 [QMP pmemsave](https://www.qemu.org/docs/master/interop/qemu-qmp-ref.html#command-pmemsave) 回读副本和整个测试卷，核对 CRC、逐字节比较原卷，随后按上述规则独立解析。虚拟机专用入口只接受指定的虚拟 DRAM。原始副本不进入产物，`uefi-test.json` 的 `handoffs` 保存两次检查的字节数、记录数与摘要。

## 无线与蓝牙资源

[板级接线](dts/madrid-wireless.dtsi) 保留原厂 FIG WLAN、WCN8850 蓝牙、PCIe RC0、两条 32 MHz SPI 控制链、APPS SMMU、MSI、MHI 和 PMH0104 第 9 号外设的 GPIO 关系。这里的 `smmu_iova_ipa` 只描述 IOVA。检查会将它与普通无线缓冲区分开。无线和蓝牙共享六个供电资源，`pmh0104_c_s3` 的两个消费者都记录了 1.328 至 1.400 V，而供电器只允许至 1.372 V。[交叉检查](tools/wireless.py) 保留原始数据，计算共同范围 1.328 至 1.372 V，不发起供电操作。

本地 OTA 的 `cnss2.ko` 具有 `17cb:1111` 的 PCI 别名。蓝牙和 SPI 驱动只有对应的字符串证据。复核程序检查 `modem/image/fig` 下全部 70 个文件，单独记录四个地区的 Madrid 板级文件及两组固件候选。未选择射频固件、校准或地区，未启用 PCIe、蓝牙或无线收发。

## 只读存储校验

[MadridUfs](drivers/MadridUfs.c) 直接为两种只读 SCSI 命令构造 UFSHCI 传输描述符。队列只占用一个槽和两页 16 KiB 映射。控制器交还两页、请求标识与代次一致、响应状态和长度全部通过后，才复制数据。无法确认 DMA 已停止时，提供方必须隔离两页。SM8975 的主控、PHY、供电和 SMMU 仍需单独接入。

可用 Clang、LLD 和 QEMU 11 在 EL1 下直接测试这条路径。测试只接入两份按需生成的只读 qcow2 文件。命令需要新的输出目录。

```sh
python3 tests/qemu/ufs.py --output ../private/ufs-qemu-11
```

[测试客体](tests/qemu/ufs_el1.c) 只操作虚拟 PCI UFS。主机核对 16 条容量和读取请求、响应头、两个卷的跨页内容检查结果以及磁盘摘要。破坏 LUN 4 备用分区表的用例必须在第 10 条请求后停止，不能读根卷。工作流上传 `madrid-qemu-ufs`，仅含串口记录和报告。 汇总离线包时再次独立校验，文件位于 `efi/ufs`。

QEMU 8.2.0 的 [逻辑单元](https://github.com/qemu/qemu/blob/v8.2.0/hw/ufs/lu.c#L51-L54) 和 [响应头编码](https://github.com/qemu/qemu/blob/v8.2.0/hw/ufs/ufs.c#L415-L420) 各转换一次长度字段的字节序。小端主机上首次容量查询会返回 `02 00`，驱动按 512 字节拒绝它。[QEMU 11](https://github.com/qemu/qemu/blob/v11.0.0/hw/ufs/lu.c#L51-L53) 返回 `00 02`。若要在未回移修复的 8.2.0 上复现，给上述命令另选目录并加 `--legacy-control`。这个反例要求首次请求就被拒绝，不能计作读盘或启动通过。

`root-device` 使用固定版本的 [IOBlockStorageDevice](https://github.com/apple-oss-distributions/IOStorageFamily/blob/7edb88fbae296fb7c8ce2f64e115e116e566d51c/IOBlockStorageDevice.h) 头文件和同一次 XNU 的编译参数。板端 [MadridRootDevice](drivers/MadridRootDevice.cpp) 为两份卷提供只读接口。两者共用一把锁和两页临时空间，全部初始化完成后才发布。每次接受的请求都在释放锁后回调一次。拒绝的请求由上层完成。关闭两个设备前先断开底层介质，避免遗留引用触发新传输。

`root-device.json` 记录独立对象，`prelink.json` 的 `storage_abi` 对照 190 个虚函数槽位和 144 字节的父类实例。13 个内联实现须位于该客户端的代码段内，15 个来自 IOStorageFamily 的导入包含父类虚表。`storage-link.json` 记录 Apple 链接器的临时链接。设备尚未安装到启动内核。合成测试覆盖读请求、拒绝写入、部分初始化失败、关闭重试和过期引用。实机还需要可用的 UFS 控制器、GPT 和正常的根卷验证。

主机和内核使用同一份 [16 GB + 1 TB 参考布局](package/layout.toml)。[内核代码](drivers/MadridStorage.c) 只接收同一控制器代次的不可变元数据。它对照独立取得的块大小和末尾 LBA，检查两块逻辑盘各自的 [GPT 头与表项](https://uefi.org/specs/UEFI/2.11/05_GUID_Partition_Table_Format.html)、主备一致性、分区范围和唯一性。只有 LUN 0 第 36 项 `userdata` 和 LUN 4 两槽的 `boot`、`init_boot`、`vendor_boot` 全部符合时，才允许计算相对页号。只有 GPT 文件时可做结构检查。加 `--media media.json` 会额外核对独立采集的容量。文件顶层使用 `lun0`、`lun4` 两个键，各含整数 `block_bytes` 和 `last_block`。不要从 GPT 反填这些值。

- 16 KiB 页 0 从 LBA 4870151 开始。末页从 LBA 257824759 开始，只读 3 个 4 KiB 扇区，余下的 4096 字节置零。代次失效或超出范围不提交读取。回调失败时清空整页。接口没有写入操作，也不会自动配置 `[userdata]`。
- [SCSI 读取端](drivers/MadridStorage.h)依据 [EDK II 的命令格式](https://github.com/tianocore/edk2/blob/fbe0805b2091393406952e84724188f8c1941837/MdePkg/Library/UefiScsiLib/UefiScsiLib.c#L843-L859)仅构造 `READ CAPACITY(16)` 和 [`READ(16)`](https://github.com/tianocore/edk2/blob/fbe0805b2091393406952e84724188f8c1941837/MdePkg/Library/UefiScsiLib/UefiScsiLib.c#L1143-L1156)。先从两个逻辑盘分别取得末扇区和块大小，再读 LBA 1 和最后一个扇区。两个表头一致且 CRC、位置、表大小通过检查之后才读取表项。每次传输最多 16 KiB。返回长度、逻辑盘、代次或状态不符时终止探测。已打开的卷遇到传输错误会停止后续 I/O，直到关闭并重新检查。控制器、电源、DMA 和代次检查由底层提供方负责。
- 虚拟机的 [SCSI I/O](https://github.com/tianocore/edk2/blob/fbe0805b2091393406952e84724188f8c1941837/MdePkg/Include/Protocol/ScsiIo.h) 测试仅接收两块合成盘的 16 条预期命令。2 次容量查询、8 次 GPT 读取、首尾页各 1 次和两个卷跨页读取共 4 次。程序将 81,920 字节的两套主备 GPT 和两页结果与独立的 Block I/O 请求逐字节比较。两个接口共享虚拟 UFS 控制器。
- 分区只读传输层根据上游 [SHNGROOT 格式](https://github.com/UniXNU/UniXNU/blob/1fdfbc52d9d3aa72e29ac7ff686a02887d22c1eb/scripts/unixnu/userdata.py) 解析 v1 和 v2 清单。检查主备 GPT、清单摘要、两份原始磁盘的预期摘要字段和全部对象边界，仅允许读取 `OS` 和 `SystemOS`。每次最多读取 32 个 512 字节扇区，跨 16 KiB 页时拆为两次传输。合成盘已覆盖第二次传输失败、过期映射和越界请求。清单字段匹配不能证明卷内容已经认证，真机 UFS、`IOMedia` 发布与 APFS 挂载均待验证。
- 根镜像也可以放在安卓 `userdata` 内一个固定位置的文件里，不需要改分区表。用 `python3 tools/extents.py extents.json --output root.extents` 把保存下来的 [FIEMAP](https://docs.kernel.org/filesystems/fiemap.html) 清单转成位置表，输入格式与 [pinfile](https://github.com/ShueiTsuki/data-a-live/blob/d2c7089/tools/pinfile/pinfile.c) 的 `extents --json` 相同，偏移量以 `userdata` 起点为零。`madrid_file_open` 核对校验和、分区长度、文件连续性、越界与重叠，通过后页号改从文件开头算起，直到关闭前都无法请求文件以外的块。一页跨越多段时拆成多条 `READ(16)`，任一条失败则清空整页并停用该卷。每张表最多 8192 段。此功能默认不启用，没有写入接口。位置表本身无法发现文件后来被安卓移动或删除，可写文件还需要下面的归属检查。
- 位置表经 ADT 的 `/chosen/madrid-root-extents` 传给内核。用 `python3 tools/extents.py extents.json --adt kernel.macho.adt --output kernel-file.macho.adt` 从已生成的 ADT 得到一份带表的副本，原文件不变。也可以在私有的 `board.toml` 副本里把表的十六进制写入 `[adt.chosen.bytes]`，上游生成器会得到逐字节相同的结果。内核版 `madrid_root_open` 自动查找此属性。没有属性时仍从 `userdata` 第一个扇区读取。属性存在但校验不通过，或者读不到 `/chosen` 时直接失败，不发出根镜像读取命令，也不会退回去读安卓占用的扇区。QEMU 的可写差分盘按整个分区换算地址，因此拒绝与位置表同时使用。物理启动还缺 UFS 控制器来调用这条路径。不要把某台手机的位置表提交到仓库。
- 将来存放 Data 的可写文件用 `madrid_data_owned` 检查归属。它只读取数据，只返回是或否，目前没有调用者，也不开放写入。安卓分配新文件时可以不写零，所以旧标记还在并不能证明文件没有丢。这里改为依靠 F2FS 的规则：上一个检查点里的有效块，要等下一个检查点完成后[才会被重新分配](https://github.com/torvalds/linux/blob/v6.18/fs/f2fs/segment.c)，而每个检查点都会先[改写两份检查点之一的首块](https://github.com/torvalds/linux/blob/v6.18/fs/f2fs/checkpoint.c)。文件第一个 16 KiB 页存放封存信息，包括位置表的校验和与这两个首块的原始副本。内核重新读取它们，任何一个字节不同就拒绝。比较的是磁盘上的密文，因此不需要安卓的密钥。
- 封存必须在安卓端按顺序完成：确认文件仍被钉住且位置与表一致，用 `F2FS_IOC_SHUTDOWN` 的 `FULLSYNC` 写完最后一个检查点并停止后续检查点，再确认一次，绕过 `dm-default-key` 读取两个首块并写入封存页，然后重启。停止检查点后 `F2FS_IOC_GET_PIN_FILE` 返回 EIO，第二次确认只能用 `FIEMAP` 和 `FS_IOC_GETFLAGS`。之后只要安卓再写过一个检查点，封存就失效，需要重新封存。连续启动 iOS 不受影响。安卓端工具还没有写，[ownership.py](tools/ownership.py) 是格式的参考实现。规则来自 Linux v6.18 源码，并在真实 F2FS 上验证过。
- [f2fs.py](tests/qemu/f2fs.py) 在一次性的 Linux 6.18.15 虚拟机里反复增删文件、预留更新空间、回收、断电和重新挂载，每一步都调用同一份 `madrid_data_owned`。`dm-log-writes` 记录每次写入，主机逐条重放，相当于在每次写入处断电，再抽取镜像重新挂载核对。三分之一的卷用 `dm-crypt` 加密，代替安卓的 `dm-default-key`。需要两个 Debian 软件包，脚本按 SHA-256 核对，只解包不安装：

  ```sh
  python3 tests/qemu/f2fs.py --linux linux-image-6.18.15+deb13-arm64_6.18.15-1~bpo13+1_arm64.deb \
    --f2fs-tools f2fs-tools_1.16.0-1.1+b1_amd64.deb --output f2fs.json
  ```
- [虚拟 UFS 检查](tests/qemu/UfsProbe.c) 只编入一次性测试环境。Linux 用两个临时稀疏文件模拟 [QEMU PCI UFS](https://www.qemu.org/docs/master/system/devices/ufs.html) 的 LUN 0 和 LUN 4。使用 EDK II 的 UFS 和 SCSI 驱动读取主备 GPT，并用与 XNU 一致的 C 代码读取合成的首尾页。这些地址和内容均为测试数据。硬件仍需验证 SM8975 UFS 控制器、PHY、时钟、SMMU、供电和实机 GPT。
- 仅在 ArmVirt 临时副本中调整 [EDK II 的 UFS 枚举循环](https://github.com/tianocore/edk2/blob/fbe0805b2091393406952e84724188f8c1941837/MdeModulePkg/Bus/Ufs/UfsPassThruDxe/UfsPassThru.c)。[描述符读取失败时会把缓冲区长度清零](https://github.com/tianocore/edk2/blob/fbe0805b2091393406952e84724188f8c1941837/MdeModulePkg/Bus/Ufs/UfsPassThruDxe/UfsPassThruHci.c)，因此每次查询前都重新设置长度。测试要求 LUN 1 至 3 缺席，LUN 4 仍可独立读取。

## 固件与实机边界

- [固件清单](firmware.toml) 对应 OS4.0.31.0.XEOCNXM。使用 `python3 tools/stock.py OTA.zip ../stock-new` 写入全新目录，将输出与 [参考摘要](evidence/stock.json) 比对。用 `python3 tools/compare_stock.py out/madrid.dtb ../stock-new` 重做 overlay 并比对 35 条显示时序、硬件端点和保留区。也可单独运行 `python3 tools/reservations.py ../stock-new/merged-0.dtb --check`。
- `python3 tools/power.py ../stock-new` 重新推导 33 个用电端到 64 个电源资源的 126 条直接连接。加 `--emit` 可更新供电设备树。GPU、相机和视频时钟的独立投票节点保留上级供电关系。ARC 使用性能等级，触控的三个 GPIO 电源无电压信息，无线校准使用 PBS 资源。生成器不发起电源请求。
- `python3 tools/verify_ipsw.py --ipsw RESTORE.ipsw --kernelcache kernelcache.decompressed` 检查整包、两种安装身份、七个成员和原厂 fileset。五个 IM4P 文件直接对照两种安装身份中的 SHA-384。两个 AEA 成员用独立的 SHA-256 核对，清单中的卷摘要则在解包后的原始 APFS 上核对。
- 主屏 1208×2624，背屏 596×976，均校验 24、30、60、90、120 Hz。背屏 Goodix 原始坐标为 976×596，旋转方向须经真机校准。三路闪光灯共享一个物理 LED，驱动仅仲裁占用。VIDC 校验非安全缓冲区，基带和 ADSP 分开解析 SMP2P 事件。功放、触觉、摄像头和传感器均未验证硬件启动。
- CPU 使用 16 KiB 页，GPU 使用 4 KiB 三级页表。板级接口校验 Adreno 850 v2 的芯片 ID、NativeMetal 线性 BGRA8 描述符、地址空间代次和双屏扫描尺寸。上游硬件后端依赖 Adreno 740，当前未启动该运行时或挂接 GPU 上下文。
- 仅 16 GB + 1 TB 型号使用 [参考布局](package/layout.toml)。离线执行 `python3 package/check.py --variant madrid-16gb-1tb --gpt DIR`。每个 LUN 提供 `lun0-primary.bin`、`lun0-backup.bin` 和对应的 `lun4-*.bin`。主副本从 LBA 1 开始，含头和紧随的分区表。备份含分区表和最后一扇区的头。检查只读文件，不自动写回板级配置。
- `python3 package/check.py --boot boot.img --payload payload.json` 核对最终 ASCII 参数、v4 头、分段填充、gzip 完整性、附加 DTB 和嵌入载荷的分块表。提供 `--boot-report boot.json` 可核对 FD、内核、DTB 与整包摘要。加 `--edk PATH` 可用 EDK II BaseTools 读回 FAT 并与 `payload.json` 的摘要比对。可加 `--trailer FILE` 计入槽内尾部数据。完整镜像上限 100597760 字节，为 96 MiB 槽预留 64 KiB。缺少实机 DRAM 时，正式 ADT 生成应当停止。测试内存仅存在于临时目录。

参考 [UniXNU 移植指南](https://unixnu.com/porting/) 和 [V57AP 配置来源](https://github.com/UniXNU/UniXNU-fuxi/blob/d08cae9ddeb20d9f0df73639fa47c41fe0998d79/os-profiles/ios-27.0.1-24A446-v57ap/profile.toml)。
