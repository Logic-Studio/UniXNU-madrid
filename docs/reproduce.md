# 离线复现

使用 Python 3.12、dtc 和 libfdt 1.8.1。主机脚本不联网，不调用 ADB 或 fastboot，不挂载镜像。仅在新输出目录创建本地文件。请在仓库外准备至少 2 GiB 可用空间及以下原厂输入。

| 版本 | 完整 ZIP 名称 | 固定前缀字节数 |
| --- | --- | ---: |
| 31 | madrid-ota_full-OS4.0.31.0.XEOCNXM-user-17.0-f68143ee30.zip | 450033 |
| 36 | madrid-ota_full-OS4.0.36.0.XEOCNXM-user-17.0-b5a7b1ef20.zip | 450367 |

31 使用完整 ZIP，36 使用首 450367 字节和精确的分区数据区间。两版均支持完整 ZIP 或预先准备的本地区间。前缀 SHA-256 见 [extract.py](../tools/extract.py)。区间名称中的两个数字表示 ZIP 内绝对起点和字节数。

## 从完整 ZIP 生成

在仓库根目录运行。将下列路径改为实际的本地文件路径。Windows 需要显式传入可信的 `--dtc` 及 `--libfdt` 绝对路径，例如 dtc.exe 与 libfdt-1.dll。

```sh
python3 tools/trees.py ../31.zip --out ../work/31
python3 tools/trees.py ../36.zip --out ../work/36
python3 tools/inventory.py ../work --out ../results
git diff --no-index -- evidence ../results
```

如已有 36 版前缀和区间文件，第二条可以替换为下面两条。第一条只列出所需文件。缺失或错误的区间将导致提取中止，重试时使用新目录。

```sh
python3 tools/extract.py ../range-0-450367
python3 tools/trees.py ../range-0-450367 --ranges ../ranges --out ../work/36
```

1. 提取器只接受两份固定清单。先核对每个操作的 SHA-256，再解压 XZ 或 BZ2，按 4096 字节块拼接，复核每个目标分区的 SHA-256。未验证整包签名、AVB 信任链或未选分区。
2. 从 vendor_boot v4 表头计算 DTB 区，按每份 FDT 的 totalsize 依次切分。读取 DT 表并验证单条目，再用 libfdt 在独立的可写副本上合并。Windows 版 fdtoverlay 曾发生文件读取截断，正式脚本通过库接口处理。其他固件中的 FDT 按魔数和长度定位，再交给 dtc 解码，不推断固件选择顺序。
3. 每版输出 11 份镜像和 32 对 DTB/DTS，含四份 merged。inventory.py 解析二进制，归一化 GPIO、IOMMU、DSI 引用，核对八份结果的公共字段。对各候选不同的 GPU 信息分开记录。只比较所列字段，不假定完整硬件行为相同。
4. 两轮独立提取的 64 个 DTB 和三个 JSON 均逐字节一致。CI 同时运行 [v0.0.2 板级验证](ios27.md)，不下载原厂镜像。

## 无固件检查

相邻的 UniXNU 主仓库使用 [记录的提交](sources.md)。本地运行以下检查。

```sh
python3 tools/test_hardware.py -v
python3 ../unixnu-upstream/scripts/porting-record.py check --device . --base origin/main
```

CI 固定可复用工作流的提交。该上游工作流内部仍使用 UniXNU 主分支的检查脚本。记录校验通过只说明结构和变更覆盖符合要求。构建、签名、设备启动安全均需另外验证。
