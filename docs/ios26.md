# Madrid · iOS 26.5 与 XNU 12377

设备为 Xiaomi 18 Pro Max（SM8975 / madrid）。[手机 profile](../profiles/os/ios-26.5-23F77/profile.toml) 使用 iPhone17,1 / D93AP 的 [iOS 26.5 正式版](https://updates.cdn-apple.com/2026SpringFCS/fullrestores/122-75601/BB8D0F8A-1430-4123-8782-563C2005AF64/iPhone17,1_26.5_23F77_Restore.ipsw)。不需要手机降级或写入任何分区。

| 用途 | 系统或来源 | XNU |
| --- | --- | --- |
| 手机内核扩展和信任缓存 | iOS 26.5 / 23F77 | 12377.122.4~1 / RELEASE_ARM64_T8140 |
| Madrid 编译源码 | [Apple 公开源码](https://github.com/apple-oss-distributions/xnu/tree/ac9718fb1af618d5ce8678d0dc6e8a58f252216f) | 12377.121.6 |
| 仅对照导入与注册入口 | 上游 iPadOS 26.5.2 / 23F84 | 12377.122.8~1 / RELEASE_ARM64_T8142 |

三者都属于 Darwin 25.5.0，补丁级别不同。编译参数沿用上游 arm64e 的 iOS 26.0 最低部署目标。手机输入固定为 23F77。按需读取 KernelCache 并核对 BuildManifest SHA-384，解压后 72,531,968 字节，302 个 fileset 条目，SHA-256 由 profile 固定。未下载或验证整个 IPSW。

## 构建与验收

从三个仓库的父目录执行。macOS 工具链见 [工作流](../.github/workflows/kernel.yml)。两个配置分别使用干净的上游副本。4 KiB 对照改用 madrid_ios26_4k_defconfig。

```bash
python3 UniXNU-madrid/tools/test_hardware.py
python3 UniXNU-madrid/tools/check_board.py --upstream unixnu-upstream --soc UniXNU-sm8975-common
config=madrid_ios26_defconfig
bash UniXNU-madrid/tools/kernel.sh unixnu-upstream UniXNU-sm8975-common "$config"
bash UniXNU-madrid/tools/kernel_collection.sh unixnu-upstream UniXNU-sm8975-common "$config"
work="unixnu-upstream/out/madrid/ios-26.5-23F77/${config%_defconfig}"
python3 UniXNU-madrid/tools/qemu_entry.py --work "$work" --upstream unixnu-upstream --soc UniXNU-sm8975-common
```

基线 UniXNU `c452a4faa60d76de661c27c9a6567e189f3bb767`。移除旧目标的 7 个补丁，保留 boot-progress 所需的条件编译上下文。两种页大小均核对 92 个补丁的顺序和摘要。

[首轮构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50580271815) 两组主集合各缺 123 处引用。根据同一导入槽的函数长度和指令检查 kprintf，核对元类指针的间接目标，并用相邻六个虚方法和七个槽描述核对 IOSubMemoryDescriptor::redirect。主集合严格要求零缺失、零桩。AppleImage4 依赖 IOCryptoAcceleratorFamily，23F77 不包含独立的 Image4 v2 扩展。

扩展诊断使用 `python3 UniXNU-madrid/tools/qemu_dependencies.py --work "$work"`。其统计与 24A446 不可直接通用。23F77 首轮 16 KiB 和 4 KiB 分别缺 561 / 584 处，CI 要求两组分别至少消除 400 处且主组件没有缺失。诊断命令存在任何未解析引用均返回失败。

CI 的 `--check-coretrust` 只检查 CoreTrust 执行顺序，已知 Image4 或 AMFI 初始化中止会报警。默认 QEMU 命令遇到 panic 会失败。模拟环境不验证真实固件交接、SM8975 物理内存或手机启动。

## 23F77 双配置结果

[远端构建 50595921580](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/50595921580) 使用 Madrid `90372655bea0cab00673a9a28fb34633a50bc208`、UniXNU `f6d2ecbb5efb16acddbdfba6dba3b93abda0a144`、XnuPrelink `1e1e0f006da7a807e96e91f5919cff16255aa514` 和 DarwinBoot `28bf7aead2e1aa5db8433c58db5d3c9bad8bc71d`。

| CPU 页 | 主集合缺失 / 桩 | 扩展集合缺失 | 主集合 SHA-256 |
| --- | --- | ---: | --- |
| 16 KiB | 0 / 0 | 135 | `903bc76cecd69754738e28806859b8a972f25365f0e2f0f0b17c6cc8f48e4f25` |
| 4 KiB | 0 / 0 | 158 | `912f45ca8104e4cf09e63f672a9c2dfe642e16ead7336f226ef974f7b83a9f01` |

两组均通过 71 项 XnuPrelink 测试、DarwinBoot 解析、EL1 参数和 TTBR0/TTBR1 检查。主集合包含内核、Libm、corecrypto、IOStorageFamily、CoreTrust、IOCryptoAcceleratorFamily、AppleImage4。扩展集合共 20 项，AMFI 注册元数据重定位通过，尚未加入可执行主集合。

QEMU 依次观察到 CoreTrust、Image4 注册入口和信任缓存初始化，随后两组都因 `amfi interface not available` 中止。下一步优先核对 AMFI 依赖并验证注册调用。两组 runtime_qualified 均为 false。
