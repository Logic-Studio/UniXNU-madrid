# Madrid v0.5.2 · CoreTrust 与单核启动

> 此页保留当时的构建流程和结果。当前 iOS 27 验证见 [v0.5.6 正式启动链](official-boot.md)。

**最小集合已预链接，运行时仍阻塞。** 目标为 iPhone17,1 / D93AP，iOS 27.0.1（24A446）。原厂内核版本串为 Darwin 27.0.0、XNU 13432.2.10~2、RELEASE_ARM64_T8140。UniXNU 使用 [XNU 12377.121.6 和兼容补丁](kernel.md)。两者存在版本差距，静态重定位成功不能证明调用约定或数据结构兼容。

## 输入与结果

从指定恢复包按需读取 kernelcache.release.iphone17。核对 BuildManifest SHA-384 和 profile 中解压后的 SHA-256。原始 MH_FILESET 有 305 个条目。同版本 iPad 输入用于对照上游审查过的导入槽和 AMFI 注册包装函数。函数需核对大小、参考摘要和屏蔽重定位后的指令，数据限于对应元类。对八个已核对的导入，允许两至四处 32 位 LDR/STR 的立即数按同一差值变化。该规则不允许寄存器、指令类型或分支发生变化。构建时在独立工具副本内生成手机映射，CI 只归档原生构建结果和统计摘要，不发布映射、原厂数据或合成集合。

在 v0.5.1 的 Libm、corecrypto 和 IOStorageFamily 基础上增加 CoreTrust。算上 KPI 有 10 个依赖节点，连同内核共 5 个 fileset 条目。启用 chained fixups，按页大小分别构建 RELEASE LTO 参考。严格检查输入、依赖集合、段、摘要和入口，缺失引用或桩函数均使主流程失败。

| 本地结果 | 16 KiB | 4 KiB |
| --- | ---: | ---: |
| 最小集合字节数 | 93,667,328 | 93,683,712 |
| 最小集合缺失引用 / 桩 | 0 / 0 | 0 / 0 |
| 扩展集缺失引用 / 不同目标 | 55 / 38 | 61 / 42 |
| 其中 AppleImage4 依赖闭包 | 2 / 2 | 2 / 2 |
| 其中 Image4 依赖闭包 | 6 / 6 | 6 / 6 |
| 其中 AMFI 依赖闭包 | 25 / 23 | 27 / 25 |

扩展集加入 APFS、AMFI、sandbox、IOHIDFamily 和 IOSurface，共 27 个依赖节点、21 个条目。上表各子集按所属组件过滤同一份报告，彼此重叠，不能相加。仅诊断时在上游布局检查下为常量段选择只读空间。CI 对缺失总数做回归检查，诊断命令则只要存在缺失就返回失败。扩展集不作为加载输入。

## 注册位置和调用验证

扩展集合通过上游 early_security_init 元数据传递 D93AP 的 AMFI 注册包装入口。工具逐一核对两个版本的 917 个函数边界、包装函数的单一调用、目标函数的 16 个组件内调用以及指令差异。只在手机输入中取地址，再从产物读回重定位后的元数据。这个实验没有执行 AMFI。

诊断工具在主集合检查 CoreTrust，在扩展集合检查 CoreTrust、AppleImage4、Image4 和 AMFI。对每个组件分别验证原始导入槽、原生符号和集合重定位后的实际目标。两组检查均通过。AppleImage4 依赖集仍有两处未解析引用，AppleImage4 和 IOCryptoAcceleratorFamily 各一处。应先取得两个目标的可靠符号和 ABI 证据，再扩大可执行集合。

## 模拟验证

本地实验使用 UniXNU `271650a256ba40daa01e7e67990965a64790619e`、XnuPrelink `1e1e0f006da7a807e96e91f5919cff16255aa514` 和 DarwinBoot `28bf7aead2e1aa5db8433c58db5d3c9bad8bc71d`。以下验证相互独立。

1. DarwinBoot 解析器接受两组完整集合并拒绝截断输入。Unicorn 在 EL1 执行首核入口，前 13 条指令读取 boot_args，随后核查 TTBR0 和 TTBR1 的引导映射。
2. QEMU virt 单核直接装入集合，使用合成内存、Madrid 模拟 ADT 和校验过的两份信任缓存。保留虚拟地址在 32 MiB 窗口内的偏移。模拟器给 phandle 补充同值 AAPL,phandle，避免中断父节点解析失败。未运行完整 UEFI 或 DarwinBoot 链路，virt 的 GIC 地址与 Madrid 不同。
3. 在 QEMU 的 CPU 日志中按重定位后的 PC 确认执行块入口。两组均依次观察到 arm_init、arm_vm_init、pmap_bootstrap、kernel_bootstrap_thread、coretrust_interface_register、trust_cache_runtime_init、panic。未观察到 Image4 或 AMFI 注册入口。进入 CoreTrust 注册函数只能证明控制流到达该处。
4. 两组 panic 入口的 X0 均指向 `image4 interface not available`。XNU 在 bsd/kern/kern_trustcache.c 中先检查 Image4，再检查 AMFI 和 TrustCache 接口版本。缓存本身不能注册接口。

[双配置 CI](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50570658334) 跟随上游 main。CI 的 `--check-coretrust` 仅验证 CoreTrust 入口在信任缓存初始化前出现。已知 Image4 panic 会产生警告，其他 panic 或缺少预期入口会失败。常规诊断遇到任何 panic 均失败。

## 复测

按 [macOS 工作流](../.github/workflows/kernel.yml) 准备工具。每个配置使用独立、干净的上游副本。从三个仓库的父目录执行，4 KiB 改用 madrid_ios27_4k_defconfig。

```bash
config=madrid_ios27_defconfig
bash UniXNU-madrid/tools/kernel.sh unixnu-upstream UniXNU-sm8975-common "$config"
bash UniXNU-madrid/tools/kernel_collection.sh unixnu-upstream UniXNU-sm8975-common "$config"
work="unixnu-upstream/out/madrid/ios-27.0.1-24A446/${config%_defconfig}"
```

以下两条诊断命令分别执行，目前都应返回非零。第二条需要 dtc 和 qemu-system-aarch64，可用 --ipsw 指定本机的 24A446 恢复包，默认按 profile 从 Apple 获取信任缓存。QEMU 不挂接磁盘或网络，临时文件在退出后清理。

```bash
python3 UniXNU-madrid/tools/qemu_dependencies.py --work "$work"
python3 UniXNU-madrid/tools/qemu_entry.py --work "$work" --upstream unixnu-upstream --soc UniXNU-sm8975-common
```

下一步需核实缺失目标的符号身份、类型和 ABI，按依赖顺序验证两个接口实际注册，再检查中断、时钟、根卷及用户空间。当前 loadable 和 runtime_qualified 均为 false。没有真机启动或恢复证据，禁止将模拟地址、集合或跳转代码用于手机。
