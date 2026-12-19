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
python3 scripts/build-fileset-release-reference.py --tree "$tree" --lto
./unixnu build prelink -D "$device" --local-module "soc:sm8975=$soc" || { python3 "$device/tools/kernel_collection.py" "$work" "$page"; exit 1; }
python3 "$device/tools/kernel_collection.py" "$work" "$page"
