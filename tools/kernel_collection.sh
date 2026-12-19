#!/usr/bin/env bash
set -euo pipefail
device=$(cd "$(dirname "$0")/.." && pwd)
soc=$(cd "$2" && pwd)
cd "$1"
work="out/madrid/ios-27.0.1-24A446/${3%_defconfig}"
tree="$work/tree"
case "$3" in
  madrid_ios27_defconfig) export XNU_ARM64_16K_PAGES=1; page=16384 ;;
  madrid_ios27_4k_defconfig) export XNU_ARM64_16K_PAGES=0; page=4096 ;;
  *) exit 2 ;;
esac
export UNIXNU_XNU_ARCH=arm64e UNIXNU_IOS_VERSION=27.0
git -C kits/XnuPrelink rev-parse HEAD
git -C drivers/DarwinBoot rev-parse HEAD
python3 scripts/build-fileset-release-reference.py --tree "$tree" --lto
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "RELEASE_IMAGE=upstream/$tree/build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf" >> "${GITHUB_ENV:-}"
fi
if ! ./unixnu build prelink -D "$device" --local-module "soc:sm8975=$soc"; then
  if [ -f "$work/kernel/kernel.map.json" ]; then
    python3 "$device/tools/kernel_collection.py" "$work" "$page" --diagnose
  fi
  exit 1
fi
python3 "$device/tools/kernel_collection.py" "$work" "$page"
python3 drivers/DarwinBoot/Test/test-kernel-parser.py "$work/kernel/kernel.macho"
python3 -m pip install --only-binary=:all: unicorn==2.1.4
python3 "$device/tools/kernel_entry.py" "$tree/kits/XnuPrelink" "$work/kernel/kernel.macho"
