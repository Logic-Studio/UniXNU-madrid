#!/usr/bin/env bash
# Run from the root of a clean UniXNU checkout. Use its standalone package.
set -euo pipefail
tools=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export JOBS=${JOBS:-8}
ROOT=$PWD/package
OUT=$ROOT/Build/Out/AARCH64-DEBUG
SMOKE=$ROOT/Build/Smoke
ESP=$SMOKE/esp
KEXT_TIMEOUT=${KEXT_TIMEOUT:-60}
mkdir -p build
command -v mcopy >/dev/null
python3 scripts/qemu-entry/make-dt.py --armvirt --armcpu --smp 2 \
  --owned-memory-size 0x20000000 --output build/qemu-test.adt
sha256sum build/qemu-test.adt > build/adt.txt

# Keep smoke.sh and its result intact. On 0c125dc Tools is a fourth action,
# but scenario 3 still demands three. Only resume on that exact single failure.
if bash package/Scripts/smoke.sh | tee build/smoke.txt; then
  echo "Upstream smoke passed" > build/result.txt
else
  test "$(grep '^FAIL ' build/smoke.txt)" = "FAIL  expect  UNIXNU: menu: shown 3 entries, default 0 'exit'"
  test "$(tail -n1 build/smoke.txt)" = 'SMOKE FAIL (1)'
  test "$(grep -c '^SMOKE PASS$' build/smoke.txt)" = 2
  log=$SMOKE/degraded.clean.log
  grep -Fq "UNIXNU: menu: shown 4 entries, default 0 'exit'" "$log"
  for item in '1. Return to firmware' '2. Restart' '3. Power off' '4. Tools'; do
    grep -Fq "$item" "$log"
  done
  echo "::warning::Upstream smoke failed scenario 3 (3 vs 4). Verified all four actions separately."
  # Execute the remaining unmodified scenarios with the same standalone paths.
  sed -n '/^echo "== scenario 4:/,$p' package/Scripts/smoke.sh > build/remaining.sh
  grep -q '^echo "== scenario 6:' build/remaining.sh
  source build/remaining.sh > build/remaining.txt
  test "$(grep -c '^SMOKE PASS$' build/remaining.txt)" = 17
  cat build/remaining.txt
  echo "Upstream smoke FAILED scenario 3. Separate four-action check and scenarios 4-6 passed." > build/result.txt
fi
test -s "$SMOKE/menu.png"
test -s "$SMOKE/portrait.png"
grep -Fq 'UNIXNU-HELLO: RESULT PASS 1 passed 0 failed' "$SMOKE/slice.clean.log"
if grep -F 'skipped:' build/smoke.txt; then exit 1; fi
cat build/result.txt

# The standalone checkout has a CLI file named unixnu. The upstream fixture
# expects unixnu/Scripts in its assembled tree. Give it that layout separately.
bash scripts/build-darwinboot.sh > build/darwinboot-build.log
fixture=$(mktemp -d "$PWD/build/fixture.XXXXXXXX")
mkdir "$fixture/scripts"
cp scripts/test-darwinboot.py "$fixture/scripts/"
ln -s "$PWD/scripts/unixnu" "$fixture/scripts/unixnu"
ln -s "$ROOT" "$fixture/unixnu"
ln -s "$ROOT" "$fixture/package"
mkdir -p "$fixture/drivers/DarwinBoot"
cp -r drivers/DarwinBoot/Test "$fixture/drivers/DarwinBoot/"
mkdir "$fixture/build"
ln -s "$PWD/build/DarwinBoot" "$fixture/build/DarwinBoot"
if python3 "$fixture/scripts/test-darwinboot.py" --gop; then
  echo "Upstream GOP fixture passed" >> build/result.txt
else
  # 28bf7ae raised the window limit to 16 GiB and rounds RAM disks to 16 KiB.
  # Keep the failing serial log and change only the standalone test inputs.
  cp "$fixture/build/darwinboot-test-gop/qemu.clean.log" build/original-gop.txt
  test "$(git -C drivers/DarwinBoot rev-parse HEAD)" = 28bf7aead2e1aa5db8433c58db5d3c9bad8bc71d
  grep -Fq 'DARWINBOOT-VALIDATION: FAIL' build/original-gop.txt
  grep -Fq 'DARWINBOOT-FIXTURE: FAIL' build/original-gop.txt
  echo "::warning::Original DarwinBoot fixture failed. Rechecking with separate 16 KiB and 16 GiB test inputs."
  patch -p1 -d "$fixture/drivers/DarwinBoot/Test" < "$tools/qemu-fixture.patch"
  python3 "$fixture/scripts/test-darwinboot.py" --gop
  echo "Upstream GOP fixture FAILED. Separate aligned test inputs passed." >> build/result.txt
fi
cp -r "$fixture/build/darwinboot-test-gop/." build/handoff/
