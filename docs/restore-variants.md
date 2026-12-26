# Stage 6 跨版本输入预检

正式配置保持 iPhone17,1。为了在改变产品或系统版本时分清选根错误与原厂认证失败，[主机工具](../tools/check_variants.py)用临时设备目录解析两个上游 iPadOS 配置。它只调用 `defconfig` 和 `status`，不生成启动镜像。没有连接手机。

## 2026-12-27 实测

[结果与成员摘要](../evidence/restore-variants.json)来自 UniXNU `988d8aff`、SM8975 `36007f9` 和 XNU `12377.121.6` 的配置。三组都解析成 arm64e、16 KiB，SM8975 的 UFS、GPU 和 sheng PMGR 均未启用。

| 系统 | 恢复身份 | 选中的 OS 卷 UUID | 补丁数 | 配置中的 board-id |
| --- | --- | --- | ---: | --- |
| iOS 27.0.1 · 24A446 | iPhone17,1 · D93AP | `C3A4D926-411E-4365-9855-1B66A5CE0263` | 111 | 12 |
| iPadOS 27.0.1 · 24A446 | iPad17,3 · J820AP | `2F8E6EED-68D5-4261-B8A3-12571BAA2DD4` | 110 | 12 |
| iPadOS 26.5.2 · 23F84 | iPad17,3 · J820AP | `546DFF4A-4172-4026-9F1B-7FDAD45F3D2E` | 104 | 未声明 |

原 Madrid 板级配置直接传入两版 iPadOS 全名，均在查找 `os:configs/ios.config` 时中止。临时副本按[上游的分层规则](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/docs/reference/configuration.md#L58-L67)使用各版自己的 `ipados.config`、OS 补丁系列、公开的 8142 芯片型号和包配置映射，排除 D93AP 专用 RPC。工具逐项核对合并后的型号、根 UUID、窗口和 XNU 来源。它不写入唯一身份，不改变 QEMU 虚拟平台属性，临时目录退出时回收。

[sheng 的 23F84 板级覆盖](https://github.com/UniXNU/UniXNU-sheng/blob/82b9ecf61bb4509fd69581cc8e160cc4a2e81272/board.toml#L262-L263)指向旧的 04769D26 开头的卷。实际用上游解析器合并该历史配置后，选根规则与[23F84 的 OS 卷](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/profiles/os/ipados-26.5.2-23F84/profile.toml#L106-L118)不符。本次直接继承所选 OS 配置的 UUID。Madrid 既有 D93AP 实验已按自己的 UUID 挂载，不能用 sheng 的差异解释其 EAUTH 80。

## 可复验范围

从设备仓库运行下列命令。默认只读本地仓库，自动检查不访问苹果服务器。

```sh
python3 tools/test_variants.py -v
python3 tools/check_variants.py --upstream ../UniXNU --soc ../UniXNU-sm8975-common
```

第二条命令加 `--public-components` 会用[上游 RangeFile](https://github.com/UniXNU/UniXNU/blob/988d8affbe863b62a4101cef5164b8acfd1e555e/scripts/unixnu/ipsw.py#L31-L94)按范围读取 Apple 公开恢复包。三组分别核对 Erase 和 Update 两个正常安装身份、九个成员的路径及清单摘要。每组读取内核缓存、设备树、两份信任缓存、两份卷摘要文件和规范元数据，七个成员的 SHA-384 均匹配。手机的四个启动文件还核对已固定的 SHA-256。两个 24A446 产品的九项清单摘要逐项不同，即使长度相同也不能混用。仓库只保存长度与摘要。

OS 与 SystemOS 行的 `size` 是 ZIP 成员长度，`manifest_sha384` 记录逻辑盘的预期值。本工具没有读取整盘、生成已安装卷或核验安装授权。iPadOS 两版均选择 prelinked 启动提供方，公共配置同时启用源码构建，且没有显式声明 chained fixups。23F84 的 IPSW 板号为 12，所选 ADT 配置没有声明该字段。后续需要核对真正的链接产物、最终设备树和对应的原厂卷。两项 iPadOS 记录均止于预检。

[Stage 6 的实际结果](stage6.md)继续以同次启动的原厂根认证、`ignition_blob` 返回及 PID 1 的用户态执行为准。
