"""Render a portable, offline index of a completed ARM64 hardware suite."""
from html import escape


def write(folder, result, cases):
    rows = result["cases"]
    if not result["passed"] or result["xnu_executed"] or result["hardware_tested"]:
        raise ValueError("Expected a completed virtual peripheral suite")
    smp = " / ".join(str(row["smp"]) for row in rows["smp"]["cases"])
    usb = rows["usb"]
    names = {
        "endpoint": ("同时收发", f'{len(rows["endpoint"]["queues"])} 个 VirtIO 设备并行接入'),
        "smp": ("多核", f'{smp} 核 · 定时器和核间中断'),
        "power": ("副核电源", f'关停后重新上线 · {rows["power"]["cpu1_wfi_timer_wakes"]} 次定时唤醒'),
        "usb": ("USB", f'键盘 {usb["keyboard"]["interrupt_reports"]} 份报告 · 平板 {usb["tablet"]["interrupt_reports"]} 份报告'),
        "clock_rng": ("时钟与随机数", f'PL031 闹钟 · {rows["clock_rng"]["rng_bytes"]} 字节随机数'),
        "touch": ("双屏多点触控", "两块屏幕分别校验触控和像素"),
        "tablet": ("绝对坐标输入", "双屏点击、抬起与按键"),
        "sound": ("声音", f'{rows["sound"]["frames"]:,} 帧 · {rows["sound"]["rate_hz"]:,} Hz · 双声道'),
        "haptic": ("触觉时序", f'{rows["haptic"]["pulses"]} 次合成脉冲 · {rows["haptic"]["stops"]} 次停止'),
        "modem": ("基带通信", "合成服务断线和重连 · 未连接蜂窝网络"),
        "net": ("虚拟网卡", f'受限网段 · {rows["net"]["rx_replies"]} 次 ARP 应答'),
        "camera": ("相机预览", f'{rows["camera"]["frames"]} 帧合成 NV12 · 软件缩放'),
        "sensor": ("传感器", f'{len(rows["sensor"]["reports"])} 类合成输入转换为 HID 报告'),
        "sdl": ("窗口程序", "SDL 虚拟显示后端 · 自动输入"),
    }
    if "ufs" in rows:
        ufs = rows["ufs"]
        names["ufs"] = ("虚拟 UFS", "仅验证旧版长度错误被拒绝" if ufs["legacy_rejection_only"] else
                        f'{ufs["cases"]["read"]["requests"]} 次请求 · 损坏的备份 GPT 被拒绝')
    entries = []
    for key, _, name, *_ in cases:
        title, text = names[key]
        entries.append(f'<a class="row" href="{key}/{name}.json"><strong>{title}</strong>'
                       f'<span>{escape(text)}</span><b>通过 ↗</b></a>')
    page = """<!doctype html>
<html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Madrid · 虚拟硬件报告</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#F6F6F2;color:#162926;font:15px/1.6 "Segoe UI","Microsoft YaHei",sans-serif}
main{max-width:1150px;padding:40px clamp(16px,4vw,58px);margin:auto}
header{display:flex;justify-content:space-between;align-items:center;gap:16px;border-bottom:1px solid #acc2bd;padding-bottom:14px}
h1{font-size:clamp(25px,4vw,42px);letter-spacing:-.03em;margin:18px 0 0}h2{font-size:17px;margin:0 0 10px}
p{color:#49615d;margin:8px 0 25px}a{color:#036857;text-decoration:none}b{font-size:13px;white-space:nowrap;color:#00775d}
article{display:grid;grid-template-columns:minmax(290px,4fr) 6fr;gap:32px;align-items:start}
aside{padding:20px;border-radius:14px;background:#132a30;color:#edf7f5;position:sticky;top:12px}
section{display:flex;align-items:end;justify-content:center;gap:14px;margin:25px 0;text-align:center}
section a{max-width:62%;color:#ccece4;font:12px/1.8 monospace}section a+a{max-width:30%}
img{display:block;width:100%;height:auto;margin-bottom:12px;border:1px solid #4d736c;border-radius:6px}
nav{display:flex;gap:14px;flex-wrap:wrap;font-size:13px}nav a{color:#97dacc;text-decoration:underline}audio{width:100%;margin-top:14px;height:38px}
.row{display:grid;grid-template-columns:125px 1fr auto;gap:12px;color:#1a3432;align-items:center;border-bottom:1px solid #d1d9d3;padding:12px 4px}
.row:hover,.row:focus{background:#e0f0eb}.row span{font-size:14px;color:#46635c}
footer{padding-top:18px;color:#536462;font:13px/1.6 monospace}
@media(max-width:850px){article{display:block}aside{position:static;margin-bottom:18px}section{max-width:380px;margin:20px auto}.row{grid-template-columns:1fr auto;gap:3px}.row span{grid-column:1/3;grid-row:2}}
</style>
<main><header><strong>MADRID　/　ARM64</strong><a href="hardware.json">完整 JSON ↗</a></header>
<h1>虚拟硬件测试　@COUNT@ 组通过</h1>
<p>每组在独立的 ARM64 客体中运行。测试未加载 XNU 或 iOS，也未接入手机。点击项目查看实测数据。</p>
<article><aside><h2>双屏触控回读</h2>
<section><a href="touch/dsi-1-touch.png"><img alt="主屏触控后" src="touch/dsi-1-touch.png">1208 × 2624</a>
<a href="touch/dsi-2-touch.png"><img alt="背屏触控后" src="touch/dsi-2-touch.png">596 × 976</a></section>
<nav><a href="touch/dsi-1-initial.png">主屏初始帧</a><a href="touch/dsi-2-initial.png">背屏初始帧</a>
<a href="sound/sound.wav">音频回读</a></nav>
<audio controls preload="none" src="sound/sound.wav"></audio></aside>
<div>@ENTRIES@</div></article><footer>@VERSION@</footer></main></html>
"""
    (folder/"index.html").write_text(page.replace("@COUNT@", str(len(rows))).replace("@ENTRIES@", "\n".join(entries))
                                     .replace("@VERSION@", escape(result["qemu"])), encoding="utf8")
