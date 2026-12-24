#!/usr/bin/env bash
# Run from the root of a clean UniXNU checkout. Use its standalone package.
set -euo pipefail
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
bash scripts/build-darwinboot.sh
fixture=$(mktemp -d "$PWD/build/fixture.XXXXXXXX")
mkdir "$fixture/scripts"
cp scripts/test-darwinboot.py "$fixture/scripts/"
ln -s "$PWD/scripts/unixnu" "$fixture/scripts/unixnu"
ln -s "$ROOT" "$fixture/unixnu"
ln -s "$ROOT" "$fixture/package"
ln -s "$PWD/drivers" "$fixture/drivers"
mkdir "$fixture/build"
ln -s "$PWD/build/DarwinBoot" "$fixture/build/DarwinBoot"
python3 "$fixture/scripts/test-darwinboot.py" --gop
cp -r "$fixture/build/darwinboot-test-gop/." build/handoff/
