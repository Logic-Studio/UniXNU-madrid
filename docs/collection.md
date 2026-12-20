# Madrid v0.5.1 · XnuPrelink 与 Kernel Collection

**最小集合已预链接，运行时仍阻塞。** 目标为 iPhone17,1 / D93AP，iOS 27.0.1（24A446）。原厂内核版本串为 Darwin 27.0.0、XNU 13432.2.10~2、RELEASE_ARM64_T8140。UniXNU 使用 [XNU 12377.121.6 和兼容补丁](kernel.md)。两者存在版本差距，静态重定位成功不能证明调用约定或数据结构兼容。

## 输入与结果

从指定恢复包按需读取 kernelcache.release.iphone17。核对 BuildManifest SHA-384 和 profile 中解压后的 SHA-256。原始 MH_FILESET 有 305 个条目。另一份同版本 iPad 输入只用于对照上游已审查的导入槽。函数需核对大小、参考摘要和屏蔽重定位后的指令，数据限于对应元类。构建时在独立工具副本内生成手机映射，CI 只归档原生构建结果和统计摘要，不发布映射、原厂数据或合成集合。

最小集合选用 Libm、corecrypto 和 IOStorageFamily。算上 KPI 有 9 个依赖节点，连同内核共 4 个 fileset 条目。启用 chained fixups，按页大小分别构建 RELEASE LTO 参考。严格检查输入、依赖集合、段、摘要和入口，缺失引用或桩函数均使主流程失败。

| 本地结果 | 16 KiB | 4 KiB |
| --- | ---: | ---: |
| 最小集合字节数 | 93,667,328 | 93,683,712 |
| 最小集合缺失引用 / 桩 | 0 / 0 | 0 / 0 |
| 扩展集缺失引用 / 不同目标 | 65 / 46 | 71 / 50 |
| 其中 AppleImage4 依赖闭包 | 3 / 3 | 3 / 3 |
| 其中 Image4 依赖闭包 | 8 / 7 | 8 / 7 |
| 其中 AMFI 依赖闭包 | 30 / 26 | 32 / 28 |

扩展集加入 APFS、AMFI、sandbox、IOHIDFamily 和 IOSurface，共 27 个依赖节点、21 个条目。上表各子集按所属组件过滤同一份报告，彼此重叠，不能相加。仅诊断时在上游布局检查下为常量段选择只读空间。CI 对缺失总数做回归检查，诊断命令则只要存在缺失就返回失败。扩展集不作为加载输入。

## 模拟验证

本地实验使用 UniXNU `271650a256ba40daa01e7e67990965a64790619e`、XnuPrelink `1e1e0f006da7a807e96e91f5919cff16255aa514` 和 DarwinBoot `28bf7aead2e1aa5db8433c58db5d3c9bad8bc71d`。以下验证相互独立。

1. DarwinBoot 解析器接受两组完整集合并拒绝截断输入。Unicorn 在 EL1 执行首核入口，前 13 条指令读取 boot_args，随后核查 TTBR0 和 TTBR1 的引导映射。
2. QEMU virt 单核直接装入集合，使用合成内存、Madrid 模拟 ADT 和校验过的两份信任缓存。保留虚拟地址在 32 MiB 窗口内的偏移。模拟器给 phandle 补充同值 AAPL,phandle，避免中断父节点解析失败。未运行完整 UEFI 或 DarwinBoot 链路，virt 的 GIC 地址与 Madrid 不同。
3. 两组 TCG 翻译记录都依次命中 arm_init、arm_vm_init、pmap_bootstrap、kernel_bootstrap_thread、trust_cache_runtime_init、panic。跟踪按原生符号入口与代码段偏移匹配，不能用来统计执行次数。16 KiB 的 panic 参数指向 `image4 interface not available`，4 KiB 命中相同冷路径。XNU 在 bsd/kern/kern_trustcache.c 中先检查 Image4，再检查 AMFI 和 TrustCache 接口版本。提供缓存本身无法注册接口。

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
