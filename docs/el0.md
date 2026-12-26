# QEMU 独立 EL0 与权限测试

[两轮本地实测](../evidence/el0.json)均在 16 KiB 映射上进入用户态，两次同步异常均从 EL0 到达 EL1h，返回到准确的下一条用户指令。只读和禁止执行两个负例都产生了预期的权限异常。

这个测试只检查 CPU、地址翻译与异常往返。它从头构建一份独立的 QEMU 测试 ELF，仅包含开放源码。每次运行完整执行两轮，各自新建三个 QEMU 进程。结果在 observations 中逐轮保存，本地与 CI 使用相同的检查。没有加载 Mu、ESP、XNU、IPSW 或任何系统卷，也没有挂载磁盘。结果不计入 [Stage 6 原厂启动验收](stage6.md)。

## 复现

需要 Python 3.11 或更新版本、带 AArch64 和 Mach-O 支持的 LLVM、内置 Darwin 链接器的 LLD 以及支持 Cortex-A710 的 QEMU。将 `clang`、`ld.lld`、`llvm-nm` 和 `qemu-system-aarch64` 放入 PATH，再从本仓库运行以下命令。

```sh
python3 -B tools/qemu_el0.py --upstream ../UniXNU
```

Windows 实测使用 Android NDK r29 的 LLVM 21 和 QEMU 11.2.0。可用 `--toolchain` 指向 LLVM 的 bin 目录，`--qemu` 指向 QEMU 可执行文件。脚本只在临时目录编译，调试连接绑定 127.0.0.1，不连接真机。

测试跟踪上游 main，记录实际提交，并核对 [native-user.S](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/qemu-entry/native-user.S#L1-L44) 和 [调试协议读取器](https://github.com/UniXNU/UniXNU/blob/ef97191f9624513d043f72de91f778d8e3f4f3d3/scripts/qemu-entry/gdb_packets.py) 的原始摘要。链接器产生的 Mach-O 段位置、88 字节用户代码或数据布局发生变化时会停止。未启用附加 APFS 或文件测试。

## 证据边界

[测试程序](../tools/el0/cpu.S)在 [QEMU virt](https://www.qemu.org/docs/master/system/arm/virt.html) 上配置 Cortex-A710、GICv3、2 GiB、8 个 vCPU，实际只使用启动核。它在 EL1 设置 16 KiB 页表并返回 EL0。用户代码只读可执行，数据和栈可写且禁止执行。EL1 异常处理仅采集寄存器并在 SVC 后恢复上下文。

| 用例 | 来宾实测 | 判定 |
| --- | --- | --- |
| 标准权限 | 两次 `ESR_EL1=0x56000080`，EL0 返回地址分别为 `0x100004008` 和 `0x100004048` | 返回点、x0 至 x19 与用户程序末尾写入符合预期 |
| 数据只读 | 首次写入 `0x100008000` 产生 `0x9200004f` | 下级数据写权限错误 |
| 代码不可执行 | 从 `0x100004000` 取指产生 `0x8200000f` | 下级取指权限错误 |

调试器可能在指令取出前因 PC 相等先停住。不可执行负例仅在异常路径判断结果。正常路径核对两次返回和最终数据写入。

上游程序用 x16 值 20 和 202 请求 Darwin 系统调用。这里不实现这两项服务。首个 x0 保留输入标记，第二个 x0 保留参数指针，页大小输出保持零。页面大小来自运行时 TCR_EL1 的 TG0 字段。实验没有取得 PID、BSD 返回值、XNU 进程上下文或 launchd 入口。
