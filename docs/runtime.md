# Madrid 运行时硬件记录 · 2026-12-14

在一台运行 OS4.0.36.0.XEOCNXM 的 Madrid 上，通过已授权的 ADB 连接只读采集。两次采集在同一次开机内完成，[筛选结果](../evidence/runtime.json) 逐字段一致。此记录只代表这台样机当前的 Android 会话。未测试跨重启稳定性或任何替代引导链。所有区间均为左闭右开。

## 板型与引导交接

| 来源 | 实测 | 解释 |
| --- | --- | --- |
| soc0 的 machine、soc_id、revision | ART、707（0x2c3）、2.0 | 对应 msm-id 0x2c3 / 0x20000 |
| bootconfig | dtb_idx 0，dtbo_idx 0 | 匹配 [36 版基础树 0](../evidence/firmware.json)，Art v2 |
| 运行树 GPU | gen8-11-1，0x44051401 | 与基础树 0 一致。仅凭 GPU 无法排除 ArtP v2 |
| 运行树根节点 | Madrid，board-id 0x10008 / 0，四组 msm-id | 合并树的支持列表无法独自选择版本 |
| CPU | 0–7 在线，MIDR 依次为 0x512f0031 × 3、0x511f0031 × 3、0x510f0031 × 2 | 4 KiB 系统页，运行树计时器为 19.2 MHz，未实测 CNTFRQ |
| 交接 FDT | 1,154,871 字节，头部保留表为空，另有 reserved-memory 子树 | 未见 EFI 接口或 simple-framebuffer，无法读取原始 x0 |
| chosen 的 64 位 initrd | [0xd183a000, 0xd77ff338)，100,422,456 字节 | 页对齐后恰好对应 iomem 的 [0xd183a000, 0xd7800000) |

FDT 长度向上按页对齐得到 0x11a000，与 initrd 下方唯一同长的匿名保留段 [0xd1639000, 0xd1753000) 相符。仅在模型中排除这段已保留的内存。没有证据证明它存放 FDT，故 `fdt_physical` 保持 null。不能据此断言 Bootloader 可接受临时固件或把 Android initrd 区交给 UniXNU。

## DRAM 核对

小米 DDR sysfs 与运行树分别给出 ddr_size 16、ddr_type 8。本机为 16 GB 规格。以下数量的统计口径不同。

| 来源 | 字节或 KiB | 核对方式 |
| --- | ---: | --- |
| 主 /memory 的 reg | 16,362,764,288 字节 | 22 对起点和长度，包含一个零长条目 |
| /proc/iomem 的 System RAM | 16,362,758,144 字节 | 20 段，约 15.239 GiB，包含部分 reserved |
| /proc/meminfo 的 MemTotal | 15,424,300 KiB | Linux 报告值，不能当成连续区间 |
| /proc/meminfo 的 CmaTotal | 542,720 KiB | 14 个 CMA 池，共 530 MiB |

将主 reg 排序，忽略 0xd8800000 的零长项，0x82488800 向上按页对齐到 0x82489000，扣除 2048 字节。合并 0xa00000000 处相邻两段，再排除高端 [0xbfffff000, 0xc00000000) 的 4096 字节保留页，逐段匹配全部 20 段 System RAM。另一个 memory 节点 [0x38000000, 0x38200000) 整段为 reserved。

完整的 22 对原始数值及 20 段规范化区间分别见 JSON 中的 `memory_reg` 和 `system_ram`。前者为起点与长度交替排列，后者为起点与排他终点。Linux 视图不能说明所有安全世界和虚拟机占用，`usable_ram` 保持 null。

## 保留区与动态分配

运行树与 [原厂内存清单](../evidence/memory-map.json) 的 64 个固定区、12 个动态声明及 1 个其他节点匹配。14 个 CMA 池都通过 total_pages × 4096 校验。固定的 OEM VM、QDSS、SHM 和 Trust UI VM 共 156 MiB，下面的 10 个动态 CMA 池共 374 MiB。fastrpc_far_region 只有 IOMMU 地址描述，未分配物理范围。

**下表地址均为模型推算，不可用于固件配置。** 当前 CMA sysfs 只提供计数，早期启动日志已经轮转，debugfs 未挂载。未挂载文件系统或修改日志设置。根据[上游 Linux 6.18 的动态保留区处理](https://github.com/torvalds/linux/blob/v6.18/drivers/of/of_reserved_mem.c)，采用一组可复核的假设。按运行 FDT 中的节点顺序自高向低分配，遵循 alloc-ranges 和 alignment，CMA 最小对齐假定 2 MiB。排除固定区、initrd 和前述同长匿名保留段。下表每个结果均被 iomem 的 reserved 覆盖，多个池可处于同一大段中。内核的实际分配方向、先后顺序及厂商改动仍可能改变对应关系。

| 动态节点 | 容量依据 | 推算区间 |
| --- | --- | --- |
| qseecom_region | CMA 20 MiB | [0xfbc00000, 0xfd000000) |
| qseecom_ta_region | CMA 30 MiB | [0xee000000, 0xefe00000) |
| vm_comm_mem_region | CMA 8 MiB | [0xff000000, 0xff800000) |
| cdsp_eva_region | CMA 4 MiB | [0xfb800000, 0xfbc00000) |
| non_secure_display_region | CMA 200 MiB | [0xe1800000, 0xee000000) |
| adsp_heap_region | CMA 12 MiB | [0xf8000000, 0xf8c00000) |
| qmc_dma_region | CMA 16 MiB | [0xe0800000, 0xe1800000) |
| linux,cma | CMA 36 MiB | [0xde400000, 0xe0800000) |
| debug_kinfo_region | 运行树 4 KiB | [0xbfffff000, 0xc00000000) |
| va_md_mem_region | CMA 16 MiB | [0xd0600000, 0xd1600000) |
| dump_mem_region | 运行树 0x4050000 字节 | [0xcc5b0000, 0xd0600000) |
| cnss_wlan_region | CMA 32 MiB | [0xca400000, 0xcc400000) |

## 双屏

启动参数中两路 dsi_display 的面板名和小米 panel_info 相符。DRM 两路均 connected，模式均包括 24、30、60、90、120 Hz。下表的 stride 来自 SurfaceFlinger 的 LegacyFramebufferSurface 分配记录，旋转来自 framebufferSpace。

| 字段 | DSI-1 主屏 | DSI-2 背屏 |
| --- | --- | --- |
| 面板名 | mdss_dsi_MADRID_42_02_0a_prim_dsc_cmd | mdss_dsi_MADRID_42_06_0a_sec_dsc_cmd |
| 缓冲尺寸 | 1208 × 2624 | 596 × 976 |
| 行跨度 | 1216 像素，4864 字节 | 640 像素，2560 字节 |
| 旋转 | 0° | 90° |
| 缓冲个数 | 3 | 3 |

两路请求格式 1，FourCC 为 [AB24 / ABGR8888](https://github.com/torvalds/linux/blob/v6.18/include/uapi/drm/drm_fourcc.h#L178)，modifier 0，未压缩。字节跨度按每像素 4 字节计算。Android 合成目标并不保证对应当前 DRM 扫描平面或启动固件的帧缓冲。原厂 [0xf8c60000, 0xfb760000) 的 43 MiB splash 区实测仍为 reserved。不能从中推导任一屏的物理首地址，也不能套用 QEMU 的紧密行距。

## 复核与限制

默认仅处理仓库内的摘要。推算结果只输出到 `inferred_only`，未写入硬件证据、板级 DTS、UEFI 或启动参数。

```sh
python3 -B tools/runtime.py
python3 -B tools/test_hardware.py -v
```

已授权且只连接一台匹配设备时，可用 `python3 -B tools/runtime.py --collect` 打印筛选后的 JSON。采集器固定 ADB transport，校验产品、SoC 和版本，要求当前会话已有所需读取权限。权限不足或证据冲突时停止。只读访问设备属性、内核运行树、内存统计、白名单启动字段、面板与显示服务。无提权、上传、设备文件写入、挂载、刷写、分区访问或重启操作。原始 FDT 和 SurfaceFlinger 输出只在主机内存中解析。不得提交原始日志、设备唯一标识、应用图层或完整启动参数。

下一步需要带名称和物理起止地址的分配证据、原厂固件内存图以及各屏的启动扫描缓冲描述。保持 `example = true`，不得用推算范围填充 UEFI FD、XNU 或 RAM-disk 地址。

## 交互补测 · 主屏五点与显示电源

[补测摘要](../evidence/interaction.json) 来自同一台 36 版设备。两次读取每组显示状态，按 SurfaceFlinger 的分辨率匹配 DSI-1 和 DSI-2。下表为 panel_power_state 的样本值。两路 DPMS 在 Off 时为 Off，在 On 和 DozeSuspend 时均为 On。

| 主屏 / 背屏 | On | DozeSuspend | Off |
| --- | --- | --- | --- |
| On | 0 / 0 | 0 / 1 | 0 / 5 |
| Off | 5 / 0 | 5 / 2 | 5 / 5 |

背屏在两组 DozeSuspend 中的读数不同，尚不能据此定义驱动枚举。主屏 DozeSuspend 未捕获。双屏 Off 时两路仍报告 enabled、dynamic_fps 120，合成缓冲各保留三份。这些字段不能直接用来判断扫描是否开启。

主屏竖屏测试使用临时本机网页和 ADB 反向转发。仅在用户点选目标时匹配 Xiaomi_Touch_Input_0 的首个触点与浏览器 pointerup。按左上、右上、中心、左下、右下顺序，五个目标全部匹配。早先未逐点配对的样本未计入。触点槽为 0–9，事件节点编号可能变化。

摘要的每行依次为首触 X、Y（原始坐标整除 100 后的像素）和浏览器抬起位置相对首触点的 X、Y 差值。声明范围对应 1208 × 2624，横轴向右、纵轴向下，无需交换。单轴差值最大 9 像素，包含手指移动和事件时序差异，不能作为触控精度指标。未验证原厂控制器固件、UEFI 输入或背屏触控方向。

## 显示内存交叉检查

对 OS4.0.36.0 运行 FDT 与 31、36 两版各四份合并树分别解析 phandle。九份输入的以下关系完全一致，详见 [display_memory](../evidence/runtime.json)。本次复采的其余字段与前次摘要相同。

| 来源 | 直接证据 | 可确认的范围 |
| --- | --- | --- |
| qcom,display 的 memory-region | 指向 non_secure_display_region | 动态 CMA 容量 200 MiB，未公开物理基址 |
| SDE 两个上下文的 memory-region | 均指向 /soc/smmu_sde_iommu_region_partition | 该节点有 iommu-addresses，无 reg |
| 非安全上下文 | [0, 0x20000) 和 [0xf8c94000, 0xfb75c000) | 设备地址描述，未验证实际页表映射 |
| 安全上下文 | [0, 0x20000) | 设备地址描述 |
| splash_region 的 reg | [0xf8c60000, 0xfb760000) | 43 MiB 物理保留区，未标明主屏扫描起点 |

非零设备区间在数值上较 splash 首端偏移 208 KiB，末端相差 16 KiB。此厂商节点位于 /soc，不能直接套用 [reserved-memory 通用绑定](https://github.com/devicetree-org/dt-schema/blob/main/dtschema/schemas/reserved-memory/reserved-memory.yaml) 推断恒等映射。设备虚拟地址、CMA 池物理地址和扫描缓冲起点分别保留，后两项为 null。

对照实验只修改主机内存中的假设分配顺序。交换 non_secure_display_region 与 qmc_dma_region 的顺序后，显示池从 [0xe1800000, 0xee000000) 移至 [0xe0800000, 0xed000000)，只有这两个池的位置变化。两组均满足大小、对齐、分配范围与 iomem 覆盖检查。该实验说明仅靠覆盖关系无法证明实际基址，不表示设备选择了第二种顺序。原始顺序和推算模型均未改变。

再次只读检查运行树的 12 个动态节点均无 reg，未发现 CMA 的 base_pfn 或 ranges 接口。chosen 未公开 FDT 自身地址，当前内核日志也未保留启动初期记录。保持所有真机分配和启动保护，不挂载 debugfs 或读取物理内存。
