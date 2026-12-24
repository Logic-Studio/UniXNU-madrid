# UniXNU 公共 QEMU 环境

> 本页覆盖公共测试和合成交接。[v0.5.6 正式启动链](official-boot.md)单独使用实际 XNU 和配套载荷，不应用公共测试的兼容补丁。

以[官方 QEMU 指南](https://unixnu.com/reference/qemu)和[启动检查点](https://unixnu.com/porting/bring-up)为准。新环境从独立的 UniXNU 主仓库运行，使用上游公共测试包，不读取手机、IPSW、物理磁盘或旧实验的跳板。默认测试的 ESP 通过只读 vvfat 提供。AAVMF 变量仅使用临时副本。

## 在干净的 Linux 主机复现

[工作流](../.github/workflows/qemu.yml)列出 Ubuntu 24.04 的安装包及完整命令。使用 Python 3、Clang/LLD/LLVM 18、AArch64 QEMU、AAVMF、dtc、mtools 与 dosfstools。使用 mtools，避免在缺少 FAT 工具时跳过块切片。以下从三个仓库的共同父目录执行，假定已有本设备库。每次验证记录 main 实际提交。复核下方记录时可在初始化子模块前切到对应提交。

```sh
set -e
git clone https://github.com/UniXNU/UniXNU.git
git clone https://github.com/microsoft/mu_basecore.git mu
git -C mu checkout --detach 6500085b307d2ff2b3631d58a53a48e6719a3a32
git -C mu submodule update --init --depth 1 \
  MdePkg/Library/BaseFdtLib/libfdt MdePkg/Library/MipiSysTLib/mipisyst \
  BaseTools/Source/C/BrotliCompress/brotli
export UNIXNU_EDK2="$PWD/mu" CLANG_BIN=/usr/lib/llvm-18/bin/
export PATH="$CLANG_BIN:$PATH"
cd UniXNU
git rev-parse HEAD
git submodule update --init --depth 1 drivers/DarwinBoot
git submodule status drivers/DarwinBoot
JOBS=8 bash ../UniXNU-madrid/tools/reference-qemu.sh
```

[验证脚本](../tools/reference-qemu.sh)首先运行官方 ADT 生成器，再执行原版 `JOBS=8 bash package/Scripts/smoke.sh`。独立运行原版命令可直接取得上游退出状态。调试自定义 ESP 时使用 [stage-esp.py 和 qemu-run.py](https://unixnu.com/reference/qemu#stage-an-esp)，为每条路径指定预期标记、拒绝标记与超时。检查日志，禁止仅凭截屏认定交接完成。

## 三类实验的边界

| 路径 | 输入和验收 |
| --- | --- |
| 公共 UEFI | `virt`、Cortex-A72、1 GiB、默认双核，加载 UniXNU.efi、SampleDriver、HelloPayload。检查默认项、键盘、无 GOP 回退、只读 GPT 切片、14 个 kext 样本和两种布局。保留 `package/Build/Smoke/*.log`、`menu.png` 与 `portrait.png`。 |
| DarwinBoot 合成接收器 | 使用上游 `build-darwinboot.sh` 与 `test-darwinboot.py --gop`。独立目录把测试脚本所需的 `unixnu/Scripts` 指到实际 `package/Scripts`，不覆盖根目录同名 CLI。单核，使用 DarwinBoot 自带的配套 Mach-O、ADT 和测试信任缓存。核对拒绝样本、EL1 和退出固件后的 GOP。 |
| 真实 XNU 的 ADT 准备 | `scripts/qemu-entry/make-dt.py --armvirt --armcpu --smp 2 --owned-memory-size 0x20000000 --output build/qemu-test.adt` 只生成虚拟 ADT。需另备匹配 virt、GICv3 和双核的 ARM64 内核及 DarwinBoot，记录内核与 ADT 摘要、入口、期望停点和寄存器。不能把这份 ADT 替换进合成测试或 Madrid 真机。 |

## 测试偏差与审计

[首次原版运行](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51599834477)在 UniXNU [0c125dc](https://github.com/UniXNU/UniXNU/tree/0c125dcbc14713d484c1af0867b30b2981103e51) 上通过前两组，第三组返回 1。[内置配置](https://github.com/UniXNU/UniXNU/blob/0c125dcbc14713d484c1af0867b30b2981103e51/package/UniXNUPkg/Library/UniXNULib/Config.c#L35-L59)含 Return to firmware、Restart、Power off、Tools。[测试](https://github.com/UniXNU/UniXNU/blob/0c125dcbc14713d484c1af0867b30b2981103e51/package/Scripts/smoke.sh#L65-L75)仍期待 3 项。40 秒超时停止 QEMU 前已记录超时选择 exit 及返回固件。原始失败为条目数不符。

复核脚本保留原始 `build/smoke.txt`。只有前两组通过、唯一失败恰为这条旧断言，才单独检查四个菜单项和默认项，并执行原脚本第 4–6 组。检查 `build/result.txt` 区分原版通过与兼容复核。其他失败均须调查，不能依据剩余场景末尾的成功提示覆盖原始结果。

### DarwinBoot 合成测试

[独立运行记录](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51600546664)显示 DarwinBoot 28bf7ae 安装在 EL1，打印了内核入口与退出固件服务标记，但验证驱动和接收器都报告 FAIL。上游的 [WindowSize.h](https://github.com/UniXNU/DarwinBoot/blob/28bf7aead2e1aa5db8433c58db5d3c9bad8bc71d/DarwinBootPkg/Driver/WindowSize.h) 允许至 16 GiB。[加载器实现](https://github.com/UniXNU/DarwinBoot/blob/28bf7aead2e1aa5db8433c58db5d3c9bad8bc71d/DarwinBootPkg/Driver/DarwinBoot.c) 将 RAMDisk 大小按 16 KiB 对齐。

在保留原版失败日志 `build/original-gop.txt` 后，仅对上述版本和这两处失败启用[独立测试副本](../tools/qemu-fixture.patch)。将超限样本从 8 GiB + 2 MiB 调到 16 GiB + 2 MiB，要求 4,097 字节测试盘实际占用 16 KiB，地址也按 16 KiB 对齐。再次使用相同的加载器、验证驱动和上游运行器。不同版本或其他失败须重新分析。合成输入调整不会进入设备固件或 XNU 补丁序列。

### 运行记录的复核

在工作流的 `unixnu-qemu` 归档查看 `build/versions.txt`、`build/result.txt` 和原始串口日志。工作流成功仅表明全部检查已按记录完成，须逐项查看是否使用兼容复核。ADT 的 `/chosen/random-seed` 每次生成 256 字节随机值，保留每次的原始摘要。跨主机比对时单独检查这个字段。

### 已验证的基线

[工作流 51601791773](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/51601791773)使用 Madrid `c863308`、UniXNU `0c125dc` 和 DarwinBoot `28bf7ae`。Linux QEMU 8.2.2 通过公共测试的单独复核与合成 GOP 复核。原版的两处失败见上文。Windows QEMU 11.2.0 用相同 EFI 复跑六组共 20 次，另跑一次合成 GOP 交接。Windows 主机用 Winsock 连接 QMP，生成的测试文本统一为 LF，使用 Linux 生成的只读合成 GPT。Windows 路径仅作交叉检查。

合成测试在 EL1 安装加载器，33 个非法请求及 8 组非法 GOP 参数均被拒绝。最后标记为 `DARWINBOOT-FIXTURE: actual GOP boot video after ExitBootServices PASS`。下表文件来自该次 Linux 归档，前两项配套使用。

| 输入 | SHA-256 |
| --- | --- |
| 合成 kernel.macho | `8efd47fd0647bdd0963473086bbb236b8eaa4c866d197aeb24c0f7fe44eb4ca4` |
| 合成 kernel.macho.adt | `4bfe3a9fa116aa180851205725b3a7128ab7d0c108809b41c779b34443c49b1c` |
| 另行生成的双核 ArmVirt qemu-test.adt | `efca064dce0e92dfdbebfc41b6ef26483f3929f64917eb25ad6c40d15c73a507` |

## 与既有资料的关系

[旧直接装载实验](ios26.md)和 [Madrid 固件交接实验](roadmap.md)保留历史证据。公共 UEFI 使用测试程序，DarwinBoot 合成测试使用接收器。二者都不验证 iOS 服务、完整根卷、SpringBoard、手机显示或安全启动能力。
