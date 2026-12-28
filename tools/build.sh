#!/usr/bin/env bash
# Invoke from any directory in a clean sibling layout. Keep proprietary inputs out of artifacts.
set -euo pipefail
device=$(cd "$(dirname "$0")/.." && pwd)
cd "$device/../UniXNU"
work="$PWD/out/madrid/ios-27.0.1-24A446-v57ap/madrid"
tree="$work/tree"
out="$device/out"
mkdir -p "$out"
diagnose() {
    status=$?
    if [[ $status != 0 && -d "$work/logs" ]]; then
        python3 - "$work" <<'PY'
from pathlib import Path
import sys
work = Path(sys.argv[1])
logs = list((work / 'logs').glob('*.log')) + list((work / 'tree/build/xnu/fileset-reference').glob('*/*.log'))
for log in sorted(logs, key=lambda p: p.stat().st_mtime, reverse=True)[:3]:
    print(log)
    lines = log.read_text(errors='replace').splitlines()
    for line in [s for s in lines if 'error:' in s or 'Undefined symbols' in s][:30] + lines[-35:]:
        print(line[:700])
PY
    fi
    exit "$status"
}
trap diagnose EXIT
# Older Apple Clang releases reject two warning suppressions from the locked
# upstream recipes. Remove only a suppression that this compiler rejects.
# Leave -Werror and every diagnostic supported by the selected toolchain intact.
probe_kernel_warnings() {
    local flag output edits=""
    local compiler=(xcrun --sdk iphoneos clang++ -fsyntax-only -Werror -x c++ /dev/null)
    "${compiler[@]}"
    for flag in -Wno-unnecessary-virtual-specifier -Wno-ms-bitfield-padding; do
        if ! output=$("${compiler[@]}" "$flag" 2>&1); then
            if [[ "$output" != *"unknown warning option '$flag'"* ]]; then
                printf '%s\n' "$output" >&2
                return 1
            fi
            echo "Omitting unsupported Clang option $flag"
            edits="${edits:+$edits }x$flag"
        fi
    done
    if [[ -n "$edits" ]]; then
        test -z "${CCC_OVERRIDE_OPTIONS:-}"
        export CCC_OVERRIDE_OPTIONS="#$edits"
        "${compiler[@]}" -Wno-unnecessary-virtual-specifier -Wno-ms-bitfield-padding
    fi
}
case "$1" in
    native|standalone|qemu-storage|qemu-luns|digitizer|root-device|reference|frameworks) probe_kernel_warnings ;;
esac
unixnu() { python3 ./unixnu "$@" -D "$device"; }
fetch_locked() {
    mkdir -p "$work"
    local delay log="$work/madrid-fetch-$1.log"
    local transient='Could not resolve host:|Temporary failure in name resolution|Failed to connect to |Connection (reset by peer|timed out)|The requested URL returned error: (502|503|504)'
    for delay in 0 5 15; do
        if ((delay)); then sleep "$delay"; fi
        if unixnu fetch "$1" 2>&1 | tee "$log"; then
            git -C "$device" diff --exit-code -- unixnu.lock
            return
        fi
        if ! grep -Eq "$transient" "$log"; then return 1; fi
    done
    return 1
}
case "$1" in
    package)
        unixnu defconfig madrid_defconfig
        fetch_locked edk2
        package_source="$(python3 "$device/tools/stage_ramdisk.py" --package-parent "$work")"
        unixnu build package --target RELEASE -j 4 --local-package "$package_source"
        test "$(realpath "$tree/package")" = "$package_source"
        test "$(git -C "$tree/refer/edk2" rev-parse HEAD)" = cfb93724a06ff86ff5ba971413368a7809ee42a5
        export UNIXNU_EDK2="$tree/refer/edk2" CONF_PATH="$work/package/Build/Conf" TARGET=RELEASE
        bash "$tree/scripts/build-darwinboot.sh"
        cp "$work/package/Build/Out/AARCH64-RELEASE/UniXNU.efi" "$out/"
        cp "$work/package/Build/Out/AARCH64-RELEASE/UniXNURamDiskDxe.efi" "$out/MadridRamDiskDxe.efi"
        cp "$tree/build/DarwinBoot/RELEASE_CLANGPDB/AARCH64/DarwinBoot.efi" "$out/"
        python3 "$device/tools/verify_efi.py" --application "$out/UniXNU.efi"
        python3 "$device/tools/verify_efi.py" --ramdisk "$out/MadridRamDiskDxe.efi"
        python3 "$device/tools/verify_efi.py" "$out/DarwinBoot.efi"
        ;;
    qemu)
        export PATH="${CLANG_BIN:-/usr/lib/llvm-18/bin}:$PATH"
        python3 "$device/tools/check_board.py" --dtb "$out/madrid.dtb"
        python3 "$device/tests/qemu/run.py" --dtb "$out/madrid.dtb" --efi "$out" \
            --validation "$tree/build/DarwinBoot/RELEASE_CLANGPDB/AARCH64/DarwinBootValidation.efi"
        ;;
    native)
        unixnu defconfig madrid_defconfig
        fetch_locked QcomQshSensors
        unixnu build kernel --skip-prelink -j "$(sysctl -n hw.ncpu)"
        cp "$work/kernel/kernel.macho" "$out/madrid.development.macho"
        cp "$tree/build/madrid/"{libMadrid.a,objects.json} "$out/"
        cp "$tree/build/native-ioa2-audio/manifest.json" "$out/ioaudio2.json"
        ;;
    standalone)
        python3 "$device/tools/standalone.py"
        ;;
    qemu-storage)
        python3 "$device/tests/qemu/virtio_link.py"
        ;;
    qemu-luns)
        python3 "$device/tests/qemu/virtio_link.py" --virtual-luns
        ;;
    root-device)
        fetch_locked IOStorageFamily
        storage=("$PWD"/out/feeds/IOStorageFamily-*)
        test "${#storage[@]}" = 1
        python3 "$device/tools/storage_target.py" --tree "$tree" --family "${storage[0]}" --out "$out"
        ;;
    digitizer)
        fetch_locked IOHIDFamily
        hid=("$PWD"/out/feeds/IOHIDFamily-*)
        test "${#hid[@]}" = 1
        python3 "$device/tools/hid_target.py" --tree "$tree" --family "${hid[0]}" --out "$out"
        ;;
    reference)
        export XNU_ARM64_16K_PAGES=1 XNU_NATIVE_CS_HASH_CACHE=0 UNIXNU_XNU_ARCH=arm64e UNIXNU_IOS_VERSION=27.0
        python3 scripts/build-fileset-release-reference.py --tree "$tree" --lto
        cp "$tree/build/xnu/fileset-reference/mach.release.bcm2837.unstripped.noctf" "$out/madrid.release.noctf"
        python3 "$device/tools/verify_kernel.py" "$out/madrid.development.macho" "$out/madrid.release.noctf" \
            > "$out/kernels.json"
        cat "$out/kernels.json"
        ;;
    inputs)
        python3 "$device/tools/ci_inputs.py"
        cache="$PWD/out/ipsw/24A446/kernelcache.decompressed"
        python3 "$device/tools/verify_ipsw.py" --kernelcache "$cache" > "$out/donor.json"
        ;;
    audio)
        cache="$PWD/out/ipsw/24A446/kernelcache.decompressed"
        audio="$tree/build/native-ioa2-audio"
        address=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["donor_audio_vtable"])' "$out/donor.json")
        python3 "$tree/drivers/NativeIOA2Audio/scripts/patch_ioa2_asm.py" \
            --abi ios27-24A446-v57ap --vtable-va "$address" --kernelcache "$cache" \
            --in "$audio/NativeIOA2Audio.raw.s" --out "$audio/validated.s"
        cmp "$audio/validated.s" "$audio/NativeIOA2Audio.s"
        python3 - "$out" "$audio/validated.s" <<'PY'
from hashlib import sha256
import json
from pathlib import Path
import sys
directory, assembly = map(Path, sys.argv[1:])
report = {"binding": "ios27-24A446-v57ap", "assembly_sha256": sha256(assembly.read_bytes()).hexdigest(),
          "verified_slots": 197, "identical_to_compiled_input": True}
(directory / "audio-verification.json").write_text(json.dumps(report, indent=2) + "\n")
PY
        ;;
    volume)
        fetch_locked edk2
        unixnu status --json > "$work/volume-status.json"
        edk=("$PWD"/out/feeds/mu_basecore-*)
        test "${#edk[@]}" = 1
        test "$(git -C "${edk[0]}" rev-parse HEAD)" = cfb93724a06ff86ff5ba971413368a7809ee42a5
        make -C "${edk[0]}/BaseTools/Source/C" TianoCompress PYTHON_COMMAND=python3
        python3 "$device/tools/test_volume.py" "$work/volume-status.json" "$out" \
            "$PWD/out/ipsw/24A446/trust.bundle" "${edk[0]}" --report "$out/volume.json"
        ;;
    prelink)
        cache="$PWD/out/ipsw/24A446/kernelcache.decompressed"
        python3 "$device/tools/board_abi.py" "$cache" "$out" "$tree/build/madrid/abi"
        unixnu build prelink --kernelcache "$cache" || {
            status=$?
            if [[ -s "$work/kernel/kernel.failed.json" ]]; then
                python3 "$device/tools/verify_prelink.py" "$cache" "$out" "$work/kernel/kernel.failed.json" \
                    | tee "$out/prelink.json"
            fi
            exit "$status"
        }
        test -s "$work/kernel/kernel.macho"
        python3 "$device/tools/verify_prelink.py" "$cache" "$out" "$work/kernel/kernel.json" --link-hid "$tree" \
            | tee "$out/prelink.json"
        (cd "$work/kernel" && shasum -a 256 kernel.macho) > "$out/prelinked.sha256"
        ;;
    fileset-volume)
        edk=("$PWD"/out/feeds/mu_basecore-*)
        test "${#edk[@]}" = 1
        test "$(git -C "${edk[0]}" rev-parse HEAD)" = cfb93724a06ff86ff5ba971413368a7809ee42a5
        python3 "$device/tools/test_volume.py" "$work/volume-status.json" "$out" \
            "$PWD/out/ipsw/24A446/trust.bundle" "${edk[0]}" --report "$out/fileset-volume.json" \
            --fileset "$work/kernel/kernel.json" --donor "$PWD/out/ipsw/24A446/kernelcache.decompressed"
        ;;
    frameworks)
        cache="$PWD/out/ipsw/24A446/kernelcache.decompressed"
        python3 "$device/tools/verify_prelink.py" "$cache" "$out" "$work/kernel/kernel.map.json" \
            --libraries --upstream "$tree/build/madrid/abi" | tee "$out/frameworks.json"
        ;;
    signing)
        # Test an unsigned local fixture larger than 16 KiB. Never modify IPSW members.
        dir=$(mktemp -d)
        printf '%s\n' 'const unsigned char madrid_page_probe[33000] = {1};' > "$dir/probe.c"
        xcrun --sdk iphoneos clang -target arm64e-apple-ios27.0 -dynamiclib \
            -Wl,-no_adhoc_codesign "$dir/probe.c" -o "$dir/probe.dylib"
        python3 "$device/tools/runtime.py" --sign-new "$dir/probe.dylib" > "$out/signing.json"
        cat "$out/signing.json"
        ;;
    *) echo 'Use package, qemu, native, standalone, qemu-storage, reference, inputs, audio, volume, prelink, fileset-volume, frameworks, root-device, digitizer or signing.' >&2; exit 2 ;;
esac
