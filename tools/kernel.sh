#!/usr/bin/env bash
set -euo pipefail
device=$(cd "$(dirname "$0")/.." && pwd)
soc=$(cd "$2" && pwd)
cd "$1"
git log -1 --format="UniXNU %H"
xcodebuild -version
xcrun --sdk iphoneos --show-sdk-version
case "$3" in
  madrid_ios27_defconfig|madrid_ios27_4k_defconfig) profile=ios-27.0.1-24A446 ;;
  madrid_ios26_defconfig|madrid_ios26_4k_defconfig) profile=ios-26.5-23F77 ;;
  *) exit 2 ;;
esac
args=(-D "$device")
# For the board's default OS, --os would reselect package.defconfig
# on every subsequent command, losing the explicit 4 KiB defconfig.
if [[ "$profile" == ios-26* ]]; then
  args+=(--os "$profile")
  test ! -e "profiles/os/$profile"
  cp -R "$device/profiles/os/$profile" profiles/os/
  args+=(--local-module "soc:sm8975=$soc")
fi
./unixnu defconfig "$3" "${args[@]}"
./unixnu fetch "${args[@]}"
./unixnu status --json "${args[@]}" > out/status.json
./unixnu tree "${args[@]}"
./unixnu build kernel --skip-prelink "${args[@]}" -j "$(sysctl -n hw.ncpu)"
work="out/madrid/$profile/${3%_defconfig}"
# Supply just the external type aliases. Both structures come from the build inputs.
shim=$(mktemp -d)
mkdir -p "$shim/pexpert/arm"
touch "$shim/pexpert/arm/consistent_debug.h" "$shim/pexpert/arm/protos.h"
cat > "$shim/Base.h" <<'EOF'
typedef uint16_t UINT16;
typedef uint32_t UINT32;
typedef uint64_t UINT64;
typedef char CHAR8;
#define STATIC_ASSERT _Static_assert
#define OFFSET_OF offsetof
EOF
xcrun clang -arch arm64 -std=c11 -fsyntax-only -I"$shim" \
  -I"$work/tree/.cache/xnu-work/pexpert" -Idrivers/DarwinBoot/DarwinBootPkg/Driver \
  "$device/tools/kernel_abi.c"
echo "boot_args layout verified"
python3 "$device/tools/kernel_verify.py" "$work" "$3"
xcrun otool -hv "$work/kernel/kernel.macho"
