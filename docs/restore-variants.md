# Stage 6 跨版本输入预检

正式配置保持 iPhone17,1。为了在改变产品或系统版本时分清选根错误与原厂认证失败，[主机工具](../tools/check_variants.py)用临时设备目录解析两个上游 iPadOS 配置。它只调用 `defconfig` 和 `status`，不生成启动镜像。没有连接手机。

## 2026-12-27 实测

[结果与成员摘要](../evidence/restore-variants.json)来自 UniXNU `988d8aff`、SM8975 `36007f9` 和 XNU `12377.121.6` 的配置。四组都解析成 arm64e、16 KiB，SM8975 的 UFS、GPU 和 sheng PMGR 均未启用。

| 系统 | 恢复身份 | 选中的 OS 卷 UUID | 补丁数 | 配置中的 board-id |
| --- | --- | --- | ---: | --- |
| iOS 27.0.1 · 24A446 | iPhone17,1 · D93AP | `C3A4D926-411E-4365-9855-1B66A5CE0263` | 111 | 12 |
| iOS 26.5 · 23F77 | iPhone17,1 · D93AP | `03E1C08F-2100-4D68-A2AC-175EEF4985CE` | 104 | 12 |
| iPadOS 27.0.1 · 24A446 | iPad17,3 · J820AP | `2F8E6EED-68D5-4261-B8A3-12571BAA2DD4` | 110 | 12 |
| iPadOS 26.5.2 · 23F84 | iPad17,3 · J820AP | `546DFF4A-4172-4026-9F1B-7FDAD45F3D2E` | 104 | 未声明 |

原 Madrid 板级配置直接传入两版 iPadOS 全名，均在查找 `os:configs/ios.config` 时中止。临时副本按[上游的分层规则](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/docs/reference/configuration.md#L58-L67)使用各版自己的 `ipados.config`、OS 补丁系列、公开的 8142 芯片型号和包配置映射，排除 D93AP 专用 RPC。工具逐项核对合并后的型号、根 UUID、窗口和 XNU 来源。它不写入唯一身份，不改变 QEMU 虚拟平台属性，临时目录退出时回收。

[sheng 的 23F84 板级覆盖](https://github.com/UniXNU/UniXNU-sheng/blob/82b9ecf61bb4509fd69581cc8e160cc4a2e81272/board.toml#L262-L263)指向旧的 04769D26 开头的卷。实际用上游解析器合并该历史配置后，选根规则与[23F84 的 OS 卷](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/profiles/os/ipados-26.5.2-23F84/profile.toml#L106-L118)不符。本次直接继承所选 OS 配置的 UUID。Madrid 既有 D93AP 实验已按自己的 UUID 挂载，不能用 sheng 的差异解释其 EAUTH 80。

## D93AP 23F77 对照

同一次提交构建两种系统时，设备、主框架和子模块的版本可以完全相同。新生成的原生内核和 RELEASE 参考各自携带同一份 `native-inputs.sha256`，记录内核、内核元数据和实际生效的配置。组装前逐项核对。任一侧带有配对记录时，另一侧也必须有相同记录。历史归档两侧都没有该记录时，仍按原有的三个版本与文件摘要检查，仅用于复核既有结果。

Madrid 默认仍选 24A446。显式选择 `--os ios-26.5-23F77` 时，使用[独立的手机配置](../os-profiles/ios-26.5-23F77/profile.toml)。通过 `os_overrides` 选择 12377 对应的上游 26 系列补丁和 Madrid 公共平台补丁。该配置不加载 24A446 的 DriverKit RPC 或 Darwin 26 兼容补丁。内核与 RELEASE 符号参考均从同一个构建目录生成。构建工作流只上传原生组件与编译记录。

23F77 的 D93AP 清单含两行 Erase。正常 Erase 和 Upgrade 安装身份的 OS 为 `094-55947-099.dmg.aea`，SystemOS 为 `094-56848-100.dmg.aea`。另一个 Recovery 身份使用不同的 OS 且不含配对 SystemOS。检查按完整身份名区分，并验证两种正常安装方式的成员路径与摘要一致。原始逻辑盘的 UUID 与 SHA-384 见[离线记录](../evidence/active-checkpoints.json)。本地整包与四个启动文件、两个压缩卷文件均已由主机复核。

```sh
python3 tools/check_inputs.py --os ios-26.5-23F77 --upstream ../UniXNU --ipsw ../iPhone17,1_26.5_23F77_Restore.ipsw
```

在 UniXNU 工作树里用 `./unixnu defconfig madrid_defconfig -D ../UniXNU-madrid --os ios-26.5-23F77` 选择该配置。上游的 `--os` 只对当前命令有效，后续 `fetch`、`status`、`tree` 和 `build` 都要传入同一参数。手机集合使用 T8140 的 XNU 12377.122.4，公开源码为 12377.121.6。历史 J820AP 23F84 集合使用 T8142 的 12377.122.8，不能充当同源 RELEASE 符号参考。历史单卷测试不计入当前双卷结果。版本对照尚须核对预链接、存储驱动和同次冷启动记录。

## iPad17,3 的 23F84 原生对照

[独立工作流](../.github/workflows/components-23f84.yml)在新目录复用上述平板配置。选取上游 [J820AP 的 23F84 配置](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/profiles/os/ipados-26.5.2-23F84/profile.toml#L13-L34)，保留原版 `ipados.config`、31 个起始模块和补丁顺序。首次构建按[上游内核构建要求](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/scripts/build-xnu-4k-baseline.sh#L162-L165)只在临时设备的 `madrid_defconfig` 中增加 `CONFIG_XNU_KERNEL_CHAINED_FIXUPS=y`。主机在 988d8aff 上核对了有效配置的全部键。变化仅此一项，16 KiB 页、104 项补丁及两卷身份一致。设备的默认配置仍选 iPhone17,1。

[首轮原生构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52044434996)使用了 iPadOS 配置的默认 `prelinked` 启动提供方。16 KiB 的 arm64e 内核含 102276 项链式修正，RELEASE 符号与内核清单一致。两次 31 起点严格预链接均在[上游文件集头检查](https://github.com/UniXNU/XnuPrelink/blob/0ac4483f0ae82dda136c6fb831e43ddeb7924c30/fileset_segmented.py#L322-L325)中止，原生内核缺少生成器要求的 32 字节校验字段。工具尚未写出映射报告，缺失引用数未知。没有保留候选镜像。

后续对照按[上游 16 KiB 设备示例](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/examples/device/configs/example_defconfig#L3-L7)仅在临时设备配置增加 `CONFIG_XNU_CRYPTO_BOOTSTRAP="source"`，从源码构建启动提供方，使用新的同轮内核和参考。保留上游原生校验与全部 31 个起点。[NativeAES](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/scripts/build-xnu-4k-baseline.sh#L200-L205)及[专用探针](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/scripts/build-xnu-4k-baseline.sh#L305-L313)要求 prelinked，若选择这两个选项之一则停止此项主机对照。该工作流不生成供启动使用的存储内核。

按[原版依赖解析](https://github.com/UniXNU/XnuPrelink/blob/0ac4483f0ae82dda136c6fb831e43ddeb7924c30/fileset_emit.py#L69-L86)对上游摘要固定的原厂 iPad17,3 集合检查元数据。23F84 和 24A446 均可找到全部 31 个起点，递归依赖分别为 38 和 39 项。两版均有 7 个 KPI 和仅提供匹配信息的 IOHIDEventDriver 没有独立文件集条目。这一步没有执行预链接或安装系统卷。

工作流只生成原生内核、同轮 RELEASE 符号文件、菜单和加载器。设备配置、内核来源、所有归档摘要与同轮输入清单必须相符。D93AP 的内核或两份原盘均不得用于 J820AP 启动验证。

### 编译时限与同轮配对

[一次 23F77 构建](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52044434938/job/160920580289)在运行约 60 分钟时被取消。原生内核已上传，RELEASE-LTO 参考仍在构建。该内核不作为预链接输入，也不从其他轮次补配参考。共享组件工作流将原生内核及其同轮参考的合计时限调至 90 分钟，菜单和 DarwinBoot 的任务仍为 60 分钟。两个构建阶段保留原有检查。

### 用同轮参考核对 J820AP 的链接输入

[检查工具](../tools/tablet_prelink.py)在主机运行未经修改的 [XnuPrelink](https://github.com/UniXNU/XnuPrelink/tree/0ac4483f0ae82dda136c6fb831e43ddeb7924c30)，只接受本次平板配置的原生内核和同轮生成的 RELEASE 符号。以 16 KiB 页分别检查官方配置的 31 个起点及与 D93AP 对照的 8 个存储起点。后一组只复用包名，仍使用原厂 J820AP 文件集、平板配置和本次匹配结果。两组分别展开为 38 项和 23 项依赖。

在设备仓库中运行以下命令。`$J820AP` 为 iPad17,3 23F84 的原始 Mach-O 集合。`$KERNEL` 和 `$REFERENCE` 为同轮归档的解包目录，`$NEW_REPORT` 必须是新文件。所有原厂输入都保留在本地。

```sh
python3 tools/tablet_prelink.py --upstream "$UP" --kernel "$KERNEL" --tablet "$J820AP" \
  --reference "$REFERENCE/mach.release.bcm2837.unstripped.noctf" --out "$NEW_REPORT"
```

检查在临时目录执行，保留依赖、计数和摘要。映射不完整会以状态 1 结束，其他错误不会生成比较报告。两个独立负例分别使用配对的手机内核和参考，以及平板内核搭配相同 Madrid 提交的手机 RELEASE 文件。前者未通过平台检查，后者因编译输入不匹配停止，均未开始预链接。

### 两轮源码构建的严格结果

[第一轮](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52051556503/job/160943569782)和[第二轮](https://github.com/Logic-Studio/UniXNU-madrid/actions/runs/52052580414/job/160946871308)分别使用各自的 16 KiB arm64e 内核与 RELEASE-LTO 参考。两轮均有 103242 项链式修正，均通过原先停止的文件集头检查。配置与构建环境的本地对照中，启动提供方从 `prelinked` 改为 `source`，其余配置相同。工作流没有逐项归档全部工具链输入，不能据此保证逐字节复现。

[第二轮脱敏报告](../evidence/23f84-prelink.json)只保留归档身份和汇总统计。两轮更换了设备提交、原生内核、参考文件和配对清单，其余字段一致。两组均以状态 1 拒绝输出。未生成内核集合，未在 J820AP 上验证根认证或用户进程。

| 检查范围 | 起点 | 含依赖的标识数 | 未解析的唯一目标 | 未解析的引用 |
| --- | ---: | ---: | ---: | ---: |
| 官方平板配置 | 31 | 38 | 51 | 141 |
| 存储对照 | 8 | 23 | 39 | 96 |

存储对照中，IOStorageFamily 有 3 个目标、3 处引用，APFS 有 6 个目标、10 处引用。这里没有应用 D93AP 的人工核对结果。与 [23F77 的主机报告](../evidence/23f77-prelink.json)比较时应查看其 `before.storage`，并保留两者不同的原厂集合、内核和构建条件。

[上游先把集合移到内核链接基址](https://github.com/UniXNU/XnuPrelink/blob/0ac4483f0ae82dda136c6fb831e43ddeb7924c30/fileset_emit.py#L715-L752)，再按输出地址统计未解析目标。本次两个基址不同。工具核对报告的地址空间、输出基址和有符号差值，摘要不保存实际地址。

另作只读核对时，先将[普通接口清单](../evidence/23f77-imports.json)对应的 J820AP 目标换算到输出地址。IOStorageFamily 的三个数据槽分别对应 `IOSubMemoryDescriptor::redirect`、`OSString::metaClass` 和 `IOService::metaClass`。两轮均能用同轮符号和 J820AP 方法表或元类关系交叉核实。APFS 有两个数据槽指向相同的两个元类。另有两处与 `vnode_setmountedon` 候选重合，第二轮只读跟踪显示一处来自链式修正，另一处来自[分支处理](https://github.com/UniXNU/XnuPrelink/blob/0ac4483f0ae82dda136c6fb831e43ddeb7924c30/fileset_segmented.py#L154-L202)。缺少能够独立区分挂载标志设置与清除的同伴证据，保留为未确认项。这些观察未写入预链接映射，也未从原始计数中扣除。

## 可复验范围

从设备仓库运行下列命令。默认只读本地仓库，自动检查不访问苹果服务器。

```sh
python3 tools/test_variants.py -v
python3 tools/check_variants.py --upstream ../UniXNU --soc ../UniXNU-sm8975-common
```

第二条命令加 `--public-components` 会用[上游 RangeFile](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/scripts/unixnu/ipsw.py#L31-L94)按范围读取 Apple 公开恢复包。四组分别核对 Erase 和 Update 两个正常安装身份、九个成员的路径及清单摘要。每组读取内核缓存、设备树、两份信任缓存、两份卷摘要文件和规范元数据，七个成员的 SHA-384 均匹配。手机的四个启动文件还核对已固定的 SHA-256。两个 24A446 产品的九项清单摘要逐项不同，即使长度相同也不能混用。仓库只保存长度与摘要。

OS 与 SystemOS 行的 `size` 是 ZIP 成员长度，`manifest_sha384` 记录逻辑盘的预期值。本工具没有读取整盘、生成已安装卷或核验安装授权。iPadOS 两版均选择 prelinked 启动提供方，公共配置同时启用源码构建，且没有显式声明 chained fixups。23F84 的 IPSW 板号为 12，所选 ADT 配置没有声明该字段。后续需要核对真正的链接产物、最终设备树和对应的原厂卷。这里的两项 iPadOS 记录仅描述输入预检。23F84 的原生编译与预链接对照另列在上文。

[Stage 6 的实际结果](stage6.md)继续以同次启动的原厂根认证、`ignition_blob` 返回及 PID 1 的用户态执行为准。
