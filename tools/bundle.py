"""Bundle only Madrid sources, source-built artifacts and their verified reports."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile

from check_board import DEVICE, PROFILE
from package_runs import WORKFLOWS
from stage_ramdisk import DRIVER
from verify_efi import CASES, PANELS, TIMED
from verify_outputs import arguments, digest, inspect_outputs
from wiring import require


PORTABLE = ("madrid.dtb", "libMadridPortable.a", "objects.json")
EFI = ("DarwinBoot.efi", "UniXNU.efi", DRIVER, "uefi-test.json",
       "fv/firmware.json", "fv/firmware.clean.log",
       "ufs/ufs.json", "ufs/read.log", "ufs/backup.log",
       *[f"qemu-{mode}.gic.clean.log" for mode in TIMED], *[f"qemu-{name.lower()}.clean.log" for name in CASES],
       *[f"qemu-{name.lower()}{suffix}.png" for name in PANELS for suffix in ("", "-scanout")])
KERNEL = ("madrid.development.macho", "madrid.release.noctf", "libMadrid.a", "prelinked.sha256",
          "MadridDigitizer.o", "digitizer.json", "MadridQshDevice.o", "qsh-device.json", "hid-link.json",
          "MadridRootDevice.o", "root-device.json", "storage-link.json",
          *[name + ".json" for name in ("kernels", "objects", "standalone", "signing", "prelink", "frameworks",
                                         "audio-verification", "ioaudio2", "donor", "volume", "fileset-volume")])
STANDALONE = ("madrid.qemu.macho", "standalone.json")
OBSERVATION = ("native.json", "serial.log", "collection/native.json", "collection/serial.log",
               "span/native.json", "span/serial.log", "small/native.json", "small/serial.log",
               "firmware/native.json", "firmware/serial.log")
FILES = {"x86": PORTABLE, "arm": PORTABLE, "efi": EFI, "xnu": KERNEL, "standalone": STANDALONE,
         "observation": OBSERVATION}


def build_id(manifest, revision):
    repo, runs = manifest["repository"], manifest["runs"]
    require(re.fullmatch(r"[\w.-]+/[\w.-]+", repo) and re.fullmatch("[a-f0-9]{40}", revision)
            and manifest["revision"] == revision and set(runs) == set(WORKFLOWS)
            and all(type(value) is int and value > 0 for value in runs.values())
            and len(set(runs.values())) == 3, "inconsistent release identity")
    return {"repository": repo, "revision": revision,
            "workflows": {k: f"https://github.com/{repo}/actions/runs/{value}" for k, value in sorted(runs.items())}}


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf8", newline="\n")


def copy_products(target, args):
    # Enumerate the files. Never upload a working directory, donor, compressed
    # FAT, candidate kernel.macho, raw disk snapshot, trust bundle or debug trace.
    for label, names in FILES.items():
        dest = target / label
        dest.mkdir()
        for name in names:
            f = getattr(args, label) / name
            require(f.is_file() and not f.is_symlink() and not f.parent.is_symlink()
                    and f.stat().st_size, "missing artifact " + name)
            (dest / name).parent.mkdir(exist_ok=True)
            shutil.copyfile(f, dest / name)
    return argparse.Namespace(**{label: target / label for label in FILES}, linked=args.linked)


def checksums(folder):
    paths = sorted(p for p in folder.rglob("*") if p.is_file())
    for p in paths:
        require(not p.is_symlink(), "unexpected symlink")
    return "".join(f"{digest(p)}  {p.relative_to(folder).as_posix()}\n" for p in paths if p.name != "SHA256SUMS")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    arguments(cli)
    cli.add_argument("--runs", type=Path, required=True)
    cli.add_argument("--out", type=Path, required=True, help="New output directory")
    args = cli.parse_args()
    require(args.standalone and args.observation and not args.out.exists(),
            "standalone, boot observation and new output directory required")
    rev = subprocess.check_output(["git", "-C", DEVICE, "rev-parse", "HEAD"], text=True).strip()
    require(not subprocess.check_output(["git", "-C", DEVICE, "status", "--porcelain", "--untracked-files=no"]),
            "tracked sources have changed")
    origin = build_id(json.loads(args.runs.read_bytes()), rev)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.out.parent, prefix=".madrid-") as temp:
        stage = Path(temp) / "results"
        stage.mkdir()
        checked = inspect_outputs(copy_products(stage, args))
        write_json(stage / "verification.json", checked)
        write_json(stage / "build.json", origin)
        archive = stage / "UniXNU-madrid.zip"
        subprocess.run(["git", "-C", DEVICE, "archive", "--format=zip", "--prefix=UniXNU-madrid/",
                        "--output", archive.resolve(), rev], check=True)
        with zipfile.ZipFile(archive) as source:
            require(source.testzip() is None and source.comment.decode("ascii") == rev
                    and source.read("UniXNU-madrid/AGENTS.md") == (DEVICE / "AGENTS.md").read_bytes(),
                    "source archive mismatch")
        observed = ("独立源码内核的早期观测窗口没有记录到异常。"
                    if checked["observation"]["early_execution_passed"] else
                    "独立源码内核启动失败。初始化信任缓存时 Image4 接口不可用，未进入 BSD 初始化。")
        summary = f"""# Madrid · {PROFILE}

**{observed}** `observation` 和 `observation/collection` 分别记录独立内核和单成员源码集合的执行轨迹与串口日志。`observation/span` 核对 EFI 保留区和 XNU 排除页数。`observation/small` 和 `observation/firmware` 在同一 256 MiB 窗口下比较 AAVMF 和无外接 EFI 分区的固件启动。五组均未加载原厂扩展、信任数据或根卷。

源码版本 [`{rev[:12]}`](https://github.com/{origin['repository']}/commit/{rev})。

**仅供离线检查，不能刷机。** 主机验证不代表手机已启动。没有附带 boot.img、原厂固件、信任缓存、用户数据或预链接的 kernel.macho。

- 解压 UniXNU-madrid.zip 后查看 README.md、AGENTS.md 和 porting.toml。
- build.json 记录三个构建任务。verification.json 汇总交叉核验结果。可在此目录执行 `sha256sum -c SHA256SUMS`。
- x86 和 arm 包含两种 Linux 主机编译的同一设备树和 arm64e 库。
- efi/ufs 包含独立 EL1 测试的两份串口记录和报告。核对了虚拟 UFS 的 16 次正常传输，以及损坏 LUN 4 备用 GPT 后在第 10 次请求停止的反例。
- efi 包含 UniXNU.efi、DarwinBoot.efi、{DRIVER} 及 {len(CASES)} 组虚拟交接测试记录。每种屏幕尺寸有一张菜单截图和一张交接后的测试图，后者按可见像素核验。chosen32 和 chosen64 从压缩内存卷启动，并逐字节比对固件卷内的 Mu RELEASE 驱动。DXE 只供固件集成，依赖受信任的 PEI 分配记录。不要直接启动它或使用与 ADSP/SLPI 冲突的上游固定邮箱。
- xnu 包含预链接输入、RELEASE 参考内核、板级库和报告。prelinked.sha256 指向未随包发布的本地文件。
- MadridDigitizer.o 和 MadridQshDevice.o 是触控和传感器的独立客户端。digitizer.json 和 qsh-device.json 记录源码编译，prelink.json 中的 hid_abi 核验 V57AP 虚函数和类布局，hid-link.json 记录 Apple 链接器的临时对象验证。客户端均未安装到启动内核。
- MadridRootDevice.o 为两个只读磁盘提供 IOBlockStorageDevice 接口。root-device.json、prelink.json 中的 storage_abi 和 storage-link.json 分别记录编译、虚函数布局和离线链接检查。实机没有发布这两个设备。
- standalone 仅供断网 QEMU 测试。独立源码内核没有原厂 AppleImage4 提供方。内核测试与 EFI 交接测试相互独立。

实机仍需确认 DDR 和保留区、专用 BootShim 与 UEFI FD、平台身份、两份 LUN 的主备 GPT 以及各外设。请勿据此写入任何分区。
"""
        (stage / "README.md").write_text(summary, encoding="utf8", newline="\n")
        manifest = checksums(stage)
        (stage / "SHA256SUMS").write_text(manifest, encoding="ascii", newline="\n")
        require(checksums(stage) == manifest, "staged file digest mismatch")
        stage.rename(args.out)
    print("Offline package", rev, len(manifest.splitlines()), "checksums", sha256(manifest.encode()).hexdigest())


if __name__ == "__main__":
    main()
