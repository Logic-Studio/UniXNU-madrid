# Madrid v0.5.0 · XNU Kernel Build

> 此页保留当时的构建流程和结果。当前 iOS 27 验证见 [v0.5.6 正式启动链](official-boot.md)。

目标为 iPhone17,1 / D93AP 的 iOS 27.0.1（24A446）。[UniXNU 开发配置](https://github.com/UniXNU/UniXNU/tree/185d7baba4d5402c680982607f5dc7d68f119336/profiles/os/ipados-27.0.1-24A446) 使用 [Apple XNU 12377.121.6](https://github.com/apple-oss-distributions/xnu/tree/ac9718fb1af618d5ce8678d0dc6e8a58f252216f) 和 Darwin 26 兼容补丁。源码基线为 Darwin 25.5.0，无法据此确认 Apple 24A446 出厂内核的完整 ABI。Madrid 保留手机身份，未导入 iPad 的缓存或重定位参数。

## 构建结果

[工作分支 f9a4136](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50506372654) 在 macOS 26、Xcode 26.6 和 iPhoneOS SDK 26.5 上完成两组构建。编译目标为 arm64e-apple-ios27.0，24A446 由手机 profile 标识。上游首轮仅生成编译记录与头文件，日志中的 bootstrap 链接报错发生在依赖库生成前。最终链接均为 MH_EXECUTE、CPU subtype 0xc0000002、NOUNDEFS PIE，boot_args 布局检查通过。

| CPU 页 | kernel.macho 字节数 | 入口虚拟地址 | SHA-256 |
| --- | ---: | --- | --- |
| [16 KiB](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50506372654/job/155840736817) | 25769480 | 0xfffffff00752d490 | 7e1752af24c147f29228622b618827a0b05ee82ddcff39afbb61dce073c4e24f |
| [4 KiB](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50506372654/job/155840736575) | 25856760 | 0xfffffff007536490 | 0cc39aad476b1b6e4c690e81a361bd18e766e4aad7e1250a346a65f6034cf189 |

Actions 保存 kernel.macho 和 kernel.json 七天。表中的摘要对应解压后的内核，入口虚拟地址不能用于指定真机物理加载位置。

## 构建输入

- UniXNU main 实测 185d7baba4d5402c680982607f5dc7d68f119336，SM8975 公共树 5176230be635d8ea5c54af475d7ab642c3f2717e。
- [有序摘要](../evidence/patches-v2.json) 对两种配置使用同一组 99 项输入。上游 zzz-boot-progress 在 bsd_init 中引用条件编译的 PMGR 调用。先应用上游 sheng-platform-power 补丁提供上下文，XNU_SHENG_PMGR 保持 0。保留上游 24A446 的系统调用、KPI、启动约束、共享区域和兼容挂载补丁。
- DEVELOPMENT_ARM64_BCM2837 是上游编译目标名。板级描述仍取自 Madrid 和 SM8975，未引入其他板的物理地址。UFS 和 Adreno 均关闭。

## 链接差异

[原生链接记录](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50505344532)显示八个未解析符号。两组配置共用以下处理。

- source_corecrypto14_original 和 source_corecrypto14_start_once 由 XNU 的 prng_random.c 提供。prelinked 模式会排除这段实现。独立构建选择 source 模式，按上游流程构建 corecrypto、隔离命名空间并使用写入完整性字段的 unstripped 文件。运行时自检有待启动验证。libpthread 跟随 24A446 的 539.100.4。
- ArmCpu 的 arm64_platform_sleep_hook、arm64_platform_idle_enter_hook 和 arm64_platform_idle_resume_hook 需要存放函数指针的位置。[板级补丁](../patches/xnu/madrid-armcpu.patch)提供初值为空的弱定义，没有接入低功耗调用路径。
- native_legacy_panel_off、sheng_system_sleeping 初始为零，sheng_sched_has_active_gpu_render 返回 false。它们仅适用于本阶段未启用显示电源管理、系统休眠和 GPU 的配置。启用这些功能前必须由真实状态提供者接管。

## 复现

按[工作流](../.github/workflows/kernel.yml)准备 macOS、Xcode、iPhoneOS SDK 和工具。每次使用独立干净的上游检出，脚本会在其 profiles/os 下安装 Madrid profile。从三个仓库的父目录运行，第二组改用另一份上游检出。

```sh
bash UniXNU-madrid/tools/kernel.sh unixnu-upstream UniXNU-sm8975-common madrid_ios27_defconfig
bash UniXNU-madrid/tools/kernel.sh unixnu-upstream-4k UniXNU-sm8975-common madrid_ios27_4k_defconfig
```

上游 build kernel --skip-prelink 将原生链接结果暂存到 out/madrid/ios-27.0.1-24A446/配置名（去掉 _defconfig）/kernel。脚本对照补丁后的 XNU 与 DarwinBoot 头文件，按 arm64 检查 boot_args 全部 13 个字段的偏移、宽度和结构长度 0x480。检查不覆盖寄存器传递、指针映射或运行时内容。另核对页模式标记、原生与暂存文件、SHA-256 及 LC_UNIXTHREAD 的 PC 所在可执行段。

后续需独立验证 iPhone 内核缓存、XnuPrelink、符号和驱动 ABI、PAC、单核入口、GIC 与时钟。v0.4.1 的 QEMU 记录来自合成入口。这里没有手机启动证据或刷写镜像。
