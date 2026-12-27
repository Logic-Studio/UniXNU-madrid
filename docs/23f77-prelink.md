# D93AP 23F77 严格预链接对照

本项只在主机检查 XNU 与扩展的接口。[两版原厂卷](restore-variants.md)中，23F77 采用同一款 iPhone17,1 和更接近 Madrid 的 XNU。原厂手机内核为 12377.122.4，当前 UniXNU 源码为 12377.121.6。24A446 的原厂内核为 13432.2.10。版本接近程度无法预测装配与根认证是否成功。

## 实测结果

[原始报告](../evidence/23f77-prelink.json)按扩展集合分别统计。目标数按所有引用方去重。每个目标可以被多个模块或同一模块的多个位置引用。

| 选择范围 | 起点 / 依赖闭包 | 原有缺失目标 / 引用 | 复核后缺失目标 / 引用 |
| --- | ---: | ---: | ---: |
| 手机配置原有起点 | 5 / 13 | 15 / 156 | 11 / 24 |
| 加载存储所需的完整起点 | 8 / 23 | 66 / 609 | 32 / 88 |

两次计算使用完全相同的起点和依赖闭包。扩展后的范围包括 APFS、AppleFSCompressionTypeZlib、AppleImage4 和 AppleMobileFileIntegrity。普通存储模块的引用均已定位。其余 88 次引用来自 AppleMobileFileIntegrity 64 次、IOCryptoAcceleratorFamily 2 次、corecrypto 4 次、AppleImage4 18 次。这里统计的 23F77 缺项和 [24A446 的四个 Image4 缺项](stage6.md)来自不同的文件集，不能相加或互换。

两项严格检查均不通过。没有生成占位接口、可装载集合或 ESP，没有接入原盘或执行 23F77。24A446 正式启动路径没有改动。EAUTH 80、ignition_blob 和 PID 1 以 [QEMU 实测](stage6.md)为准。

## 对照方法

[31 项复核记录](../evidence/23f77-imports.json)只含公开接口名、来源模块、相对槽位和比对依据。输入锁定为 D93AP 23F77 与 J820AP 23F84。平板只作符号比对，不参与手机系统卷交接。工具逐一检查下列证据。

- 同一接口在九个普通扩展中的全部引用须指向同一目标。两份原厂文件的常量段长度和槽位须可对应。开发版和同轮 RELEASE 必须各有唯一符号。再次检查函数长度、摘要与上游已有匹配。
- 对 IOSubMemoryDescriptor 和 IOCPU，按原始子类覆盖位置与全部继承项识别唯一父表，再检查开发版方法和指针属性。保留 IOCPU 第 109 项已匹配的等价叶函数。三项元类指针分别核对已知的类对象。
- 对释放、文件 I/O、通知与处理器接口核对同版伴随文件的已知名称、调用、访问位移或方法签名。[CPU 拓扑](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/arm64/machine_routines.c#L1415-L1468)、[设备树键](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/iokit/Kernel/IODeviceTreeSupport.cpp#L160)和[内存释放](https://github.com/apple-oss-distributions/xnu/blob/ac9718fb1af618d5ce8678d0dc6e8a58f252216f/osfmk/kern/kalloc.c#L3561-L3578)还参照 Apple 对应公开源码。记录里提及的 24A446 相邻槽位来自前期独立复核，以下命令只重放 23 系列和配对构建的检查。BCM2837 的 `ml_set_reset_time` 直接返回，未提供硬件复位时间功能。
- 在原厂 IOStorageFamily 中找到唯一符合[公开存储接口记录](../evidence/d93-storage-abi.json)的 190 项方法表。核对 162 个继承项、14 个纯虚方法、14 个本地方法的位置和整表指针属性。原始偏移为常量段内的 4880 字节。该结果只涉及原厂方法表。

给隔离的上游匹配器增加 25 个函数与 6 个数据项的证据后，整张映射表新增 31 个函数、8 个数据项。其余新增项由上游自动推导。已有目标没有改指。全局映射同时失去 `_Idle_context`、`_OSSynchronizeIO`、`_machine_idle`、`_machine_switch_perfcontrol_context` 和 `_ml_dbgwrap_halt_cpu` 五项。逐一检查所选扩展的原始链式指针及两次未解析清单，没有丢失已保留模块的引用。其他闭包需要独立验证。

## 本地复验

取 [23F77 构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52031748010)的原生内核与同轮 RELEASE，设备代码 `0109385`，UniXNU `988d8aff`，XnuPrelink `0ac4483`。两份原厂文件须与手机及[上游平板配置](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/profiles/os/ipados-26.5.2-23F84/profile.toml)指定的已解包 kernelcache 摘要一致。不得混用不同构建的内核和符号。仓库不包含原厂文件。

```sh
python3 tools/phone_prelink26.py --upstream "$UP" \
  --phone "$D93_23F77" --tablet "$J820_23F84" \
  --kernel "$NATIVE" --reference "$RELEASE/mach.release.bcm2837.unstripped.noctf" \
  --out "$NEW_REPORT"
```

[检查器](../tools/phone_prelink26.py)使用临时目录中的原版工具副本和 Madrid 16 KiB 只读常量布局。对照用符号表仅在临时目录生成，未修改上游源码。报告拒绝覆盖现有文件。当前预期先生成仅含摘要、模块名与统计的 JSON，再以状态 1 退出并报告映射未完成。不同系统的源码检出换行符可能影响上游匹配器签名，比较时需核对提交、输入和统计。

## 原生存储对象的独立检查

[第一轮编译](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52041690318)生成两个 `arm64e-apple-ios26.0.0` 对象。两者均报告 6 个相同来源的存储头文件。额外负例发现，已包含全部必需文件时，新加一个目录名不为 `storage` 的同名头文件可能漏检。修订版逐项核对依赖中的文件名、解析后的路径与内容，并拒绝重复项。

[23F77 内核工作流](../.github/workflows/components-23f77.yml)在现有原生构建完成后，另用同一份 `IOPlatformExpert.cpo.json` 临时编译上游 [NativeVirtioBlock.cpp](https://github.com/UniXNU/VirtioMmioBlock/blob/4e1013eb8c45077b57f8d38d61b389fe899ea1c3/NativeVirtioBlock.cpp) 和 Apple 的 [IOBlockStorageDevice.cpp](https://github.com/apple-oss-distributions/IOStorageFamily/blob/e45fbe30a7879e0b16e26dddb78538f1b00e0bff/IOBlockStorageDevice.cpp)。单独检查对象，不追加内核链接输入。正式手机 profile 的组件清单保持不变。

[检查脚本](../tools/virtio_abi26.py)逐项核对已解析的 IOStorageFamily 提交、上游生成的头文件清单和 clang 实际依赖文件，确认两次编译都消费相同目录中的四份关键存储头文件。核对 16 KiB 构建标记、arm64e iOS 26.0 编译目标与两个 Mach-O 对象的部署目标，比较方法声明、重定位属性、覆盖位置和存储导入。24A446 的原有检查仍要求 iOS 27.0。工作流只随内核归档增加一份 `virtio-abi.json`，不保留临时对象。成功只代表编译与公开接口检查通过。

[修订版构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52043725774)的 [编译报告](../evidence/23f77-virtio.json) 与首轮逐字段比较，仅 Madrid 提交和原生内核摘要变化。两轮编译记录、两个独立对象的摘要、头文件来源、方法表、指针属性和导入均相同。两份对象各自实际包含 6 个存储头文件，包含上文要求的 4 个关键文件。

| 23F77 核对项 | 两轮结果 |
| --- | --- |
| 目标与页大小 | arm64e-apple-ios26.0.0，16 KiB |
| 方法表 | 190 项，继承及纯虚方法摘要和整表指针属性摘要均与原厂表匹配 |
| 驱动覆盖 | 25 项，含父类全部 14 个纯虚方法 |
| 驱动未定义符号 | 202 个，其中 11 个为存储接口 |

将两轮内核分别配对同轮 RELEASE 参考，按上文命令复跑严格检查。两轮都在手机配置剩 24 次引用、完整存储闭包剩 88 次引用时以状态 1 停止，没有输出内核集合。将两次摘要与[原始对照](../evidence/23f77-prelink.json)比较，只有设备提交及内核、参考和配对清单的摘要不同。这条检查不能证明驱动在 23F77 运行，也没有对 23F77 做原厂根认证。
