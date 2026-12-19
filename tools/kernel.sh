#!/usr/bin/env bash
set -euo pipefail
device=$(cd "$(dirname "$0")/.." && pwd)
soc=$(cd "$2" && pwd)
cd "$1"
git log -1 --format="UniXNU %H"
xcodebuild -version
xcrun --sdk iphoneos --show-sdk-version
profile=ios-27.0.1-24A446
test ! -e "profiles/os/$profile"
cp -R "$device/profiles/os/$profile" profiles/os/
args=(-D "$device" --local-module "soc:sm8975=$soc")
./unixnu defconfig "$3" "${args[@]}"
./unixnu build kernel --skip-prelink "${args[@]}" -j "$(sysctl -n hw.ncpu)"
find out -name kernel.json -print -exec cat {} \;
