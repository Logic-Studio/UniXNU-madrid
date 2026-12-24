# v0.5.6 · iOS 27 正式启动链

**已在 QEMU 命中两组 XNU 的物理入口、`_arm_init` 和 `_PE_init_platform`。** 通过 AArch64 UEFI → UniXNU 图形菜单 → DarwinBoot → XNU，覆盖[官方检查点](https://unixnu.com/porting/bring-up) 1–4 和第 5 项的入口部分。平台初始化返回、内核运行时版本输出、时钟中断、根卷和用户态待验。以下地址仅适用于本次虚拟机。

> 后续的[平台初始化实验](platform-init.md)已定位原生异常并补充第 5 项证据。以下为 v0.5.6 当时结果。

## 输入与版本

- [手机配置](../os-profiles/ios-27.0.1-24A446/profile.toml)选择 iPhone17,1 / D93AP 的 iOS 27.0.1（24A446）。参照[官方 arm64e 基线](https://unixnu.com/porting/arm64e)，使用开源 XNU 12377.121.6（Darwin 25.5.0）和 Darwin 26 兼容补丁。官网同版本示例针对 iPadOS。Madrid 单独维护手机的 IPSW、内核缓存摘要和预链接参数。尚未验证与[原厂 XNU 13432.2.10](collection.md) 的完整 ABI 兼容性。
- [本轮 EFI 构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51604925346)使用 [UniXNU main 的 0c125dc](https://github.com/UniXNU/UniXNU/tree/0c125dcbc14713d484c1af0867b30b2981103e51)、DarwinBoot `28bf7aead2e1aa5db8433c58db5d3c9bad8bc71d`、XnuPrelink `0ac4483f0ae82dda136c6fb831e43ddeb7924c30`。依赖见 [unixnu.lock](../unixnu.lock)。设备库的 `os-profiles` 由主框架直接发现。
- 本次入口证据使用此前 [v0.5.2 的 24A446 严格预链接集合](collection.md)。每组含内核及 Libm、corecrypto、IOStorageFamily、CoreTrust 共五项，缺失引用和桩均为零。保留原报告中未通过运行时资格的状态。默认的 [macOS 构建](../.github/workflows/kernel.yml)另产出原生 `MH_EXECUTE`，两类输入分开验收。
- [公共测试](qemu.md)的合成交接与兼容补丁均不进入这条链。没有使用直接装载、跳板或模拟成功标记。上游通用探针的内核审计针对普通 arm64。本次对 arm64e 使用上游 XnuPrelink 解析 Mach-O，再调用原版 ESP 和 QEMU 工具。

## 复现

1. 按[路线图步骤 4](roadmap.md)和[组件工作流](../.github/workflows/boot-chain.yml)解析设备、构建 package。使用同一工作树的 `scripts/build-darwinboot.sh` 和解析出的 edk2。以下命令从设备库根目录执行，假设已将两份构建结果置于 `../efi`。
2. 按[官方 QEMU 指南](https://unixnu.com/reference/qemu)准备 AArch64 QEMU、EDK2、Python 3.12、dtc 和上游子模块。确保 `qemu-system-aarch64` 在 PATH 中，程序安装前缀下的 `share/qemu` 有 `edk2-aarch64-code.fd` 及 `edk2-arm-vars.fd`。本次使用 QEMU 11.2.0、virt / TCG、Cortex-A710 × 2、GICv3、1 GiB RAM、512 MiB 交接窗口和 ramfb。
3. 本地提供 24A446 的 `StaticTrustCache` 和配套的 `kernel.macho`、`kernel.json`。下面以 `../inputs/16k`、`../inputs/4k` 为例。输出目录须为新路径，避免混入旧的 ESP 或断点记录。原厂输入和生成的内核不入库。

```sh
set -e
for k in 16 4; do
  python3 tools/official_boot.py --upstream ../UniXNU \
    --unixnu-efi ../efi/UniXNU.efi --darwinboot ../efi/DarwinBoot.efi \
    --kernel "../inputs/${k}k/kernel.macho" --page "$((k * 1024))" \
    --trust ../inputs/StaticTrustCache --out "../run-${k}k"
done
```

[设备侧验证脚本](../tools/official_boot.py)先核对输入摘要、页大小与 Mach-O 可执行范围。经上游 `make-dt.py --armvirt --armcpu` 生成模拟 ADT，`bundle-ipsw-trust.py` 打包手机静态信任缓存并核对模块摘要。通过 `package/Scripts/stage-esp.py` 组装下列目录，每项复核 SHA-256。QEMU 通过只读 FAT 盘提供 ESP，变量盘使用副本。

```text
EFI/BOOT/BOOTAA64.EFI                 UniXNU.efi
EFI/UniXNU/unixnu.toml                madrid-ios27 / type = "xnu"
EFI/UniXNU/Payloads/DarwinBoot.efi
EFI/UniXNU/Payloads/kernel.macho
EFI/UniXNU/Payloads/kernel.macho.adt
EFI/UniXNU/Payloads/kernel.macho.trustcache
```

## 验证结果

EDK2 启动 UniXNU 0.1.0，读取 `\EFI\UniXNU\unixnu.toml`。菜单显示一个条目，驱动加载 1、失败 0。倒计时两秒后选择 `madrid-ios27`。DarwinBoot 在 EL1 验证输入、退出引导服务并交接。显示参数为 800 × 600、32 bpp、每行 3200 字节，属于虚拟 GOP。固件早期有 TRNG 与 TPM 探测警告，未阻止进入菜单。

每组由原版 `scripts/qemu-entry/gdb-stop.py --esp` 独立启动两次。首次在 `_arm_init` 核对 `boot_args` 版本、地址、窗口、ADT 长度与命令行。第二次按 `物理基址 + LC_UNIXTHREAD.pc - 虚拟基址` 设置物理断点，跟踪 X0 指针转换与 `_arm_init`，再停在 `_PE_init_platform`。三个虚拟地址各比对 16 字节来宾指令。拒绝超时中断、合成标记和入口地址不一致的结果。

| CPU 页 | 物理入口 PC | 入口 X0 | `_arm_init` | `_PE_init_platform` |
| --- | --- | --- | --- | --- |
| 16 KiB | `0x4cd71490` | `0x4e958000` | `0xfffffff00b42ffbc` | `0xfffffff00b38b700` |
| 4 KiB | `0x4cd82490` | `0x4e95c000` | `0xfffffff00b449d54` | `0xfffffff00b3a43b4` |

[机器可读记录](../evidence/official-boot.json)含各文件摘要、断点与寄存器。原始输出为每组的 `entry.json`、`discovery/` 和 `replay/` 下的 `gdb-uart.log` 与 `gdb-stop.json`。两组均已开启 MMU，TCR 页粒度与所选配置一致，TTBR0/1 非零。CNTFRQ_EL0 为 62.5 MHz，仍需观察首次定时器中断。

- **重复构建与复跑**　[提交锁文件后的组件构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51605724804)产出的两份 EFI 与首次构建逐份 SHA-256 相同。在新目录再次组装两组 ESP 后，入口、X0 和符号停点均相同。两组 ADT 相对各自首轮的差异均仅位于 `/chosen/random-seed` 的 256 字节数据区。上游 [make-dt.py](https://github.com/UniXNU/UniXNU/blob/0c125dcbc14713d484c1af0867b30b2981103e51/scripts/qemu-entry/make-dt.py#L97) 每次生成新值，核对本轮生成与装盘的完整摘要时应使用同一轮的 `entry.json`。
- **反例**　在 16 KiB ESP 的临时副本中仅移除 `kernel.macho.adt`。DarwinBoot 返回 `Not Found`，保留固件控制权。菜单再次出现并停用倒计时。
- **原生对照**　此前的 16 KiB 原生内核在独立试跑中到达 `_arm_init`。继续到平台入口的试跑超时，观察到 ESR `0x96000006` 和 FAR `0x150`，原因待查。复现此对照请指定 `--native-entry-only`。该选项只验收到 `_arm_init`。
- **下一步**　按[路线图](roadmap.md)继续第 5 项。模拟 ADT、ESP 和这些地址均不得用于手机。Madrid 真机仍只有原厂 Android 只读证据。
