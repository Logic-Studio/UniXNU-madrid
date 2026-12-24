#!/usr/bin/env bash
set -euo pipefail
device=$(cd "$(dirname "$0")/.." && pwd)
soc=$(cd "$2" && pwd)
cd "$1"
work="out/madrid/ios-26.5-23F77/${3%_defconfig}"
tree="$work/tree"
case "$3" in
  madrid_ios26_defconfig) export XNU_ARM64_16K_PAGES=1; page=16384 ;;
  madrid_ios26_4k_defconfig) export XNU_ARM64_16K_PAGES=0; page=4096 ;;
  *) exit 2 ;;
esac
export UNIXNU_XNU_ARCH=arm64e UNIXNU_IOS_VERSION=26.0
git -C kits/XnuPrelink rev-parse HEAD
git -C drivers/DarwinBoot rev-parse HEAD
python3 scripts/build-fileset-release-reference.py --tree "$tree" --lto
# Add the phone identities to a clean copy, leaving the upstream checkout untouched.
kit=$(mktemp -d "$PWD/$work/XnuPrelink.XXXXXX")
git -C kits/XnuPrelink archive HEAD | tar -x -C "$kit"
python3 "$device/tools/kernel_inputs.py" "$kit" "$tree"
(cd "$kit" && python3 -m unittest discover)
if ! ./unixnu build prelink --os ios-26.5-23F77 -D "$device" --local-module "soc:sm8975=$soc" --local-module "kit:XnuPrelink=$kit"; then
  if [ -f "$work/kernel/kernel.map.json" ]; then
    python3 "$device/tools/kernel_collection.py" "$work" "$page" --diagnose
  fi
  exit 1
fi
python3 "$device/tools/kernel_collection.py" "$work" "$page"
for variant in kernel amfi apfs; do
  python3 drivers/DarwinBoot/Test/test-kernel-parser.py "$work/kernel/$variant.macho"
done
python3 -m pip install --only-binary=:all: unicorn==2.1.4
for variant in kernel amfi apfs; do
  python3 "$device/tools/kernel_entry.py" "$tree/kits/XnuPrelink" "$work/kernel/$variant.macho" "$page"
done
