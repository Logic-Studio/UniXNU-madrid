# Madrid 硬件调查 · v0.0.1

调查对象是国行 Xiaomi 18 Pro Max。31、36 分别表示 OS4.0.31.0.XEOCNXM 和 OS4.0.36.0.XEOCNXM。下文地址和 GPIO 均是离线描述。未连接真机做寄存器读写、驱动加载或启动测试。

## 固件与板型

两份 OTA 的机型路径均为 Xiaomi/madrid/madrid，Android 17、SDK 37、A/B。每版重建 11 个分区，各压缩操作与最终分区 SHA-256 均和固定清单匹配。详见 [固件清单](../evidence/firmware.json)。

| 内容 | 31 | 36 |
| --- | ---: | ---: |
| Android 安全补丁日期 | 2026-09-01 | 2026-11-01 |
| boot v4 内核字节数 | 42,674,688 | 42,674,688 |
| init_boot v4 ramdisk 字节数 | 2,588,339 | 2,588,412 |
| vendor_boot v4 DTB 起点 | 76,161,024 | 76,173,312 |
| DTB 区字节数 | 2,148,948 | 2,148,992 |
| vendor_dlkm EROFS 字节数 | 78,323,712 | 78,336,000 |

两版 boot 分区哈希不同，提取的内核体 SHA-256 相同。ARM64 Image flags 为 `0xa`，内核版本串以 `-4k` 结尾。vendor_boot 都有默认、recovery、16K 三个 ramdisk 片段，bootconfig 均为 311 字节。不能由片段名推断设备当前使用的页大小。vendor_dlkm 原始字节中命中 4K vermagic，31 含 `g74f1da10461f`，36 含 `g6d7e0134c093`。文件名和字符串命中只能说明镜像中存在相关内容。

两版分别反编译 28 份原始 FDT。按来源和序号比对，四份基础树及一个 DTBO 的哈希均变化。uefi_dtb 中的 12 份、xbl_config 中的 10 份和 cpucp_dtb 中的一份 FDT 均未变化。两版的原始分区仍须分开使用。

| 索引 | 基础树 | qcom,msm-id 两个单元 | Adreno compatible 后缀 | qcom,chipid |
| ---: | --- | --- | --- | --- |
| 0 | Art v2 | 0x2c3 0x20000 | gen8-11-1 | 0x44051401 |
| 1 | Art | 0x2c3 0x10000 | gen8-11-0 | 0x44051400 |
| 2 | ArtP v2 | 0x2c4 0x20000 | gen8-11-1 | 0x44051401 |
| 3 | ArtP | 0x2c4 0x10000 | gen8-11-0 | 0x44051400 |

两版 DT 表均仅有条目 0，起点 64，表项 ID、revision 和 custom 均为零。FDT 根节点明确标注 Madrid based on SM8975，`qcom,board-id = <0x10008 0>`、`xiaomi,miboard-id = <1 0>`，支持表中四组 msm-id。libfdt 分别合并成功，每版输出四份合并树。条目索引 0 无法区分四份基础树。

## CPU 与控制器

原始属性可在 [hardware.json](../evidence/hardware.json) 按节点路径查找。地址是原厂树的 reg 值，中断保留原始单元。长中断数组只记录单元总数。GPIO 与 IOMMU 引用已解析到节点路径。

| 资源 | 八组共同的观察 | 使用限制 |
| --- | --- | --- |
| CPU | /cpus 下 8 个 CPU，reg 从 0x0 到 0x700，步长 0x100 | 不代表实测 MIDR、核心分组或在线状态 |
| PSCI / timer | PSCI 1.0，smc。ARMv8 timer 为 19,200,000 Hz | 需核实实际计时与固件接口 |
| GICv3 | 0x17000000 长 0x10000，0x17080000 长 0x200000，中断描述 3 个单元 | 未显式给出 redistributor-stride |
| 应用与 GPU SMMU | apps 0x02e00000，KGSL 0x03da0000，均有 qsmmu-v500 | 不推定已建立 DMA 映射 |
| UFS | std 0x01d84000、mcq 0x01da0000、ice 0x01d88000，apps SID 0x60 | 中断原始值为 2、0x149、4 |
| 调试串口 | GENI 0x00a9c000，chosen 指向 115200n8 | 引脚和输出能力尚未确认 |
| USB | DWC3 0x0a600000，apps SID 0x40 | PHY、角色切换与调试待查 |
| 电源 | PMK8850 节点，SPMI arbiter 0x0c400000。BQ27Z561 主从分别位于 I²C 0xa94000、0xa98000，地址均为 0x55 | 不能据此选择供电时序 |
| 无线 | cnss-fig、wcn8850-bt、PCIe 0x01c00000，另一 PCIe 节点为 disabled | 尚无总线枚举证据或已确认的 WLAN 固件版本 |
| 音频 | LPASS CDC、I²C 0xa8c000 的三个 TFA98xx 节点，地址 0x34 至 0x36 | DSP 路由、实际 codec 和校准未验证 |

## 保留内存

八份合并树的 [内存表](../evidence/memory-map.json) 对所选字段一致。77 个直接子节点中，64 个声明定址 reg，按左闭右开区间检查无相互重叠。12 个声明 size，需动态分配。余下 fastrpc_far_region 只有 IOMMU 地址描述等属性。主 /memory 的 reg 全零，另有 0x38000000 长 2 MiB 的 memory 节点。不能据此还原 DRAM 总量、空闲空间或固件动态保留区。

splash_region 为 [0xf8c60000, 0xfb760000)，共 43 MiB。它是保留区，不能直接作为可用显存或帧缓冲首地址。usable_ram 保持 null，禁止用保留区之间的空隙分配 UEFI、XNU 或 RAM Disk。

## 双屏与触控

显示栈为 qcom,sde-kms-hfi，两个 DSI 控制器标注 HFI v2.10，PHY v7.2。主屏有默认、P10、P11、P12、P21 五个候选，背屏有一个候选。各自时序均列出 24、30、60、90、120 Hz。两路显示都引用两个控制器，实际路由和刷新率需查运行中面板。

| 位置推断 | 面板模式 | Goodix 与坐标上限 | GENI SPI 控制器 | TLMM IRQ / Reset |
| --- | --- | --- | --- | --- |
| 正屏 | 1208 × 2624 | GT9926，1208 × 2624 | 0x01a80000 | 158 / 66 |
| 背屏 | 596 × 976 | GT9615，976 × 596 | 0x01a84000 | 174 / 221 |

两个 SPI 子设备均为片选 0，最高 15 MHz。根据坐标上限和[既有 Android 显示记录](https://github.com/Logic-Studio/device_xiaomi_madrid/blob/9dd208030dee2e010ee6fbba8d10b00b9e9678ca/README.md)推断正背屏归属。历史记录为 DSI-1 与 Input_0、DSI-2 与 Input_1，背屏逻辑顺时针旋转 90°。仍需验证具体面板、控制器固件与触控事件，未将 Android 模块或配置写入设备。

## Stage 6 的 UFS 板级资源

按 [UniXNU UFS 硬件清单](https://unixnu.com/porting/ufs#hardware-inventory)检查了两版固件各四份基础树。对 [firmware.json](../evidence/firmware.json) 中每一份 vendor_boot DTB 和对应 DTBO 先校验 SHA-256，再由 libfdt 在内存重放覆盖层。八组 [UFS 资源](../evidence/ufs.json) 一致。当前 [SM8975 公共树](https://github.com/Logic-Studio/UniXNU-sm8975-common/tree/36007f910e32fad4331ccf1e4f435aaaa4af3a2c) 声明共用控制器与时钟，Madrid 增加 PHY 型号和主控复位线路。既有 QEMU 使用 VirtIO，未涉及这些 MMIO 地址。

| 项目 | 原厂静态描述 | 验证边界 |
| --- | --- | --- |
| 主控与 PHY | PHY 为 `qcom,ufs-phy-qmp-v5-art`，主控复位为 GCC 31 和 TLMM 226、标志 1 | 原厂覆盖后状态为 `ok`。Madrid 两节点仍为 `disabled`，没有 ADT 导出 |
| 中断与 DMA | GIC 类型 2，扩展 SPI 索引 0x149，标志 4。ITS DeviceID 为 0x60，apps SMMU 的参数为 0x60、0 | 两个 0x60 分属不同提供方，尚无中断或上下文接管记录 |
| 地址范围 | `ufshc_dma_resv_region` 描述从 0 开始的 4096 字节 IOVA，缺少 `reg` 和 `size` | 没有据此预留任何物理页 |
| 电源和互连 | 八项供电引用对应七个稳压器。VCCQ 与代理投票指向同一提供方，`depends-on-supply` 指向 SMMU | 清单保留供电约束和两条互连路径，未执行上电或投票 |
| 时钟与调校 | OPP 2 的 core、UniPro、ICE 均为 100 MHz，OPP 6 分别为 450、403、403 MHz | 未测运行频率。`dev-ref-clk-freq` 的原始值 0 保留，三个厂商调校表仅记录摘要 |

GIC 类型解释见 [GICv3 绑定](https://github.com/torvalds/linux/blob/a79543c10b2022bbe6bc557a4c2f945f3b959e9e/Documentation/devicetree/bindings/interrupt-controller/arm%2Cgic-v3.yaml#L46-L53)，IOVA 语义见 [reserved-memory 规范](https://github.com/devicetree-org/dt-schema/blob/7f5e7dc518de66b6ca1ad04fbefb60af09b84fdf/dtschema/schemas/reserved-memory/reserved-memory.yaml#L111-L119)。[小米 17 Pro Max 的主控代码](https://github.com/melvincarroz/ios-hyper/blob/56d2293cc3137c549457c3d5816d9dd6e5d043b4/drivers/board/ufshc.c#L2-L22)和 [sheng 的发布流程](https://github.com/UniXNU/ShengUfs/blob/d9cdb02ce0f9a601224612cbbc791dc71c101801/RootPublication.h#L9-L71)供结构对照。没有套用其寄存器偏移、DMA 地址、GPT 范围或电源序列。

复验时，把[提取结果](reproduce.md)按版本放入 `$HW/31` 与 `$HW/36`。在本仓库运行 `python3 tools/ufs_inventory.py "$HW"`，将标准输出与清单按 JSON 对象比较。可用 `--libfdt` 指明本机库。每个目录只需 `vendor_boot-0.dtb` 到 `vendor_boot-3.dtb` 和 `dtbo-0.dtb`。常规 CI 无需原厂文件。
