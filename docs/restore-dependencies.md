# 从原厂预链接元数据核对扩展

## 2026-12-27 更正 D93AP 的依赖统计

原路线图把缺少独立 `LC_FILESET_ENTRY` 的 `com.apple.iokit.IOHIDEventDriver` 计为缺失。五份原厂集合都在 `_PrelinkInfoDictionary` 中列出了这个扩展。它声明了 `_CodelessKextBundlePath`，没有 `CFBundleExecutable`。其 11 条 IOKit 匹配规则都指向 `com.apple.iokit.IOHIDFamily`。能看到规则尚不足以确认驱动匹配或触控可用。

[上游依赖解析器](https://github.com/UniXNU/XnuPrelink/blob/0ac4483f0ae82dda136c6fb831e43ddeb7924c30/fileset_emit.py#L63-L86)使用预链接元数据。[布局阶段](https://github.com/UniXNU/XnuPrelink/blob/0ac4483f0ae82dda136c6fb831e43ddeb7924c30/fileset_layout.py#L108-L121)才枚举独立映像。[上游无代码扩展测试](https://github.com/UniXNU/XnuPrelink/blob/0ac4483f0ae82dda136c6fb831e43ddeb7924c30/test_fileset_emit.py#L152-L184)覆盖了保留元数据和筛选匹配目标的行为。

[主机检查](../tools/restore_dependencies.py)只从同期 iPadOS 的 [23F84](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/profiles/os/ipados-26.5.2-23F84/profile.toml) 或 [24A446](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/profiles/os/ipados-27.0.1-24A446/profile.toml) 配置取出 31 个扩展名，各自对照原厂集合。没有把平板的地址、卷、设备身份或初始化参数用于手机。

| 原件 | 起点 | 含递归依赖的标识数 | 其中有独立文件集入口 | 只从统计中去掉无代码起点后的标识数 |
| --- | ---: | ---: | ---: | ---: |
| D93AP 24A446 | 31 | 39 | 31 | 38 |
| J820AP 24A446 | 31 | 39 | 31 | 38 |
| V57AP 24A446 | 31 | 39 | 31 | 38 |
| D93AP 23F77 | 31 | 38 | 30 | 37 |
| J820AP 23F84 | 31 | 38 | 30 | 37 |

逐项比较[五份统计](../evidence/restore-dependencies.json)，去掉这个标识仅使集合少一项。具有独立入口的成员未变。三份 24A446 的原厂内核构建 UUID 均不同，APFS、IOStorageFamily、AppleImage4、Image4、AppleARMPlatform 和 AppleMobileFileIntegrity 六个扩展的构建 UUID 逐一相同。两份 26 系原件都包含 AppleImage4，没有单独的 Image4 文件集入口。摘要按 `components` 的顺序串联实际存在的 16 字节 `LC_UUID` 后计算 SHA-256，`no_entry` 记录未参与项。相同的构建标识不能推出加载地址、外部提供方或运行结果相同。

### V57AP 来源

[hanzi123-bilp](https://github.com/hanzi123-bilp/unixnu-fuxi/blob/7ad2052a5ee8883a4abd0f97b46b203f241f6213/os-profiles/ios-27.0.1-24A446-v57ap/profile.toml#L12-L40) 和 [Kerfand](https://github.com/Kerfand/UniXNU-fuxi/blob/9cecebecf498cc7027f40e632d2694a8e4e5ecf3/os-profiles/ios-27.0.1-24A446-v57ap/profile.toml#L12-L37) 列出了同一 Apple 官方恢复包、板号、芯片及启动成员摘要。仅使用这部分资料。用上游 RangeFile 读取 iPhone18,3 24A446 的公开 ZIP，在内存中用 [examine](../tools/check_variants.py) 复核两种正常安装身份、一致的九个成员及其中七个非磁盘成员的内容。清单 SHA-256 为 `95a130d72725e419abc21554a56ccc524f563b7f6ff2c8432fd647fc679efb4b`。核对原厂 KC 的摘要与内核构建 UUID，均匹配 [XnuPrelink 的 V57AP 资料](https://github.com/UniXNU/XnuPrelink/blob/0ac4483f0ae82dda136c6fb831e43ddeb7924c30/fixtures/fileset-24A446-v57ap-symbols.json#L1-L8)。未读取完整 OS 和 SystemOS 逻辑盘或采用适配者的二进制文件。没有构建或启动 V57AP。

## 同轮 D93AP 24A446 严格检查

使用 [主分支 35e6fb2 构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52049489495)的 16 KiB 原生内核与 RELEASE，以及 D93AP 原厂集合。先用 [存储检查](stage6.md#独立的主机严格预链接)复核同轮输入。31 个起点均显式保留。以下两种布局的统计分开记录。

1. 上游原版 `emit_prelink.py` 使用完整 31 项、同轮参考、对应的 D93AP 初始入口和上游配置的 slide。工具在校验 `__DATA_CONST` 时发现原生常量与保留段重叠，尚未生成映射报告。该轮未解析数量未知。
2. 复用本板既有的 [16 KiB 只读布局](../tools/d93_layout.py)和同次 [严格存储映射](../evidence/root-io.json)。核对输入、原生内核、参考、匹配器以及初始化项的身份。以相同的 31 个名称调用原版 `emit_images`，只取返回的报告，没有调用镜像写入器。未修改原厂输入、原始映射或上游源码。

[第二组结果](../evidence/d93-profile-roots.json)有 40 个未解析目标，共 51 处引用。其中 IOAVFamily 15 处、IOGPUFamily 5 处、IOHIDFamily 9 处、IOSurface 9 处、Image4 4 处、sandbox 9 处。同次存储集合为 4 个目标、4 处引用，全在 Image4。两组均未生成替代入口。历史 38 项子集所用的原生构建和匹配资料不同，不能将引用数差异归因于这一项元数据。

### 旧版根卷的独立抽查

为了判断是否值得切换到 [J120AP 21H461](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/profiles/os/ipados-17.7.11-21H461/profile.toml#L1-L22)，另行检查 iPad7,1 17.7.11 的公开 ZIP。此项未参与上面五份内核的比较。

- 两次分别以 1 MiB 和 2 MiB 范围缓存读取，核对更新与抹除安装的同名 OS 成员和清单摘要。ZIP 清单 SHA-256 为 `199fb5de41c26d86c080b4e8e402c40309c5f42e7bda18c210451b09bcb49bf7`。
- OS 成员 `044-76040-038.dmg` 的逻辑盘大小为 6,077,580,800 字节。按 [UDIF 块表](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/scripts/unixnu/udif.py#L29-L71)分段读取分区及文件系统元数据。主备 GPT 头和分区表均通过 CRC 检查，APFS 范围一致。用 [活动检查点解析器](../tools/apfs_checkpoint.py)验证 APFS 对象校验和，最高完整事务为 418。活动 APSB 的 SHA-256 为 `efcf02dcb69032a1118fc8aac80e4e85d46ee95076655d8eb0985ff4afc34dc5`。
- OS 卷 UUID 与上游配置相同，卷组标识为空，封印标志未置位，快照数和完整性对象号均为 0。没有验证整个磁盘的摘要，没有构建 J120AP 内核，也没有测量该版本的根认证返回码。

## 离线复核

在 Madrid 仓库运行，参数为未经修改的 UniXNU 和解包后的原厂 Mach-O 集合。可以只给出手头的一个或多个原件。检查器按 SHA-256 识别输入，未知或重复输入会失败。

```sh
python3 tools/restore_dependencies.py --upstream "$UP" "$D93AP24" "$J820AP24" "$V57AP24" "$D93AP23" "$J820AP23"
python3 tools/test_stage5.py RestoreDependencies -v
```

第一条只复核上表的元数据。第二条验证归档关联和异常输入。两者都不执行预链接或启动来宾。这里没有根认证、`ignition_blob` 返回或用户态入口的新运行记录。
