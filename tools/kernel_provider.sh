#!/usr/bin/env bash
# Compile the catalog driver against this kernel's IOKit recipe in isolation.
set -euo pipefail
cd "$1"
work="$PWD/out/madrid/ios-26.5-23F77/${2%_defconfig}"
tree="$work/tree"
export UNIXNU_XNU_ARCH=arm64e UNIXNU_IOS_VERSION=26.0

git submodule update --init -- drivers/SoftwareAES
git -C drivers/SoftwareAES log -1 --format='SoftwareAES %H'
probe=$(mktemp -d "$work/provider.XXXXXX")
mkdir -p "$probe/drivers/SoftwareAES" "$probe/build"
git archive HEAD scripts/build-arm-driver.py scripts/kernel_target.py components.toml | tar -x -C "$probe"
git -C drivers/SoftwareAES archive HEAD | tar -x -C "$probe/drivers/SoftwareAES"
ln -s "$tree/.cache" "$probe/.cache"
ln -s "$tree/build/xnu" "$probe/build/xnu"
python3 "$probe/scripts/build-arm-driver.py" SoftwareAES
obj="$probe/build/software-aes/NativeAES.o"
xcrun nm -jU "$obj" > "$probe/defined"
xcrun nm -ju "$obj" > "$probe/imports"
grep -Fx '__ZN9NativeAES5startEP9IOService' "$probe/defined"
grep -Fx '__ZTV9NativeAES' "$probe/defined"
grep -F '16IOAESAccelerator' "$probe/imports"
echo 'NativeAES object compiled. No provider linked or registered by this check.'
