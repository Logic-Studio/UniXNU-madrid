# Device agent guide

This repository owns the Xiaomi 18 Pro Max (`madrid`, SM8975) board DTS, peripheral wiring,
component selections, firmware manifests, partition layout, kernel driver wiring,
and packaging for `ios-27.0.1-24A446-v57ap`.

## Read first

| Task | Required reading |
| --- | --- |
| Every port | [Porting](https://unixnu.com/porting/), [device repository](https://unixnu.com/porting/device-repository), [component catalog](https://unixnu.com/reference/components), UniXNU `components.toml` |
| Hardware | [Device tree](https://unixnu.com/porting/device-tree), [matching](https://unixnu.com/drivers/device-tree-matching), `UniXNU-sm8975-common` `soc.toml` and DTSI |
| Kernel | [Source and patches](https://unixnu.com/xnu/source-and-patches), [patch reference](https://unixnu.com/xnu/patch-reference), [iPhone 17 (standard model, `iPhone18,3`, `V57AP`)](https://github.com/UniXNU/UniXNU-fuxi/blob/d08cae9ddeb20d9f0df73639fa47c41fe0998d79/os-profiles/ios-27.0.1-24A446-v57ap/profile.toml) |
| Images | [Prelink](https://unixnu.com/concepts/prelink), [payload](https://unixnu.com/concepts/payload), [UEFI](https://unixnu.com/porting/uefi-firmware) |
| Verification | [Building](https://unixnu.com/building), [bring-up](https://unixnu.com/porting/bring-up), [records](https://unixnu.com/porting/records) |

## Architecture invariants (`madrid`)

1. **Submodules & feeds**. Use `UniXNU` for upstream components and `Logic-Studio/UniXNU-sm8975-common` for the SoC feed (`feeds.toml`, `unixnu.lock`, `.github/workflows/porting-record.yml`).
2. **16 KiB CPU + 4 KiB GPU hybrid**. For the default 16 KiB build, set `[arch].page_size = 16384` in `board.toml`, `CONFIG_XNU_ARM64_16K_PAGES=y` and `CONFIG_XNU_NATIVE_CS_HASH_CACHE=n`. Use `--pagesize 16384` for all runtime and trustcache signing.
3. **Pure-kernel drivers**. Target Audio + Haptics (`NativeIOA2Audio` + 3 × `tfa98xx` + Awinic `haptic_hv`), Touch (Goodix GT9926 + GT9615), Camera + Flash (`qcom,cam-i2c-sensor` + `qcom,camera-flash`), Sensors + Proximity (`QcomQshSensors` as the preferred reference), Display (DSI-1 1208×2624 + DSI-2 596×976, both 24/30/60/90/120 Hz), Video (`qcom,art-vidc-v2`), and Baseband (`qcom,art-modem-pas`). Target `NativeMetal` (`gpu_backend = "native"`) on Adreno 850 v2 (`0x44051401`).
4. **16 GB + 1 TB reference device, LUN 0 `userdata` & setup**. Use the `sda36` reference layout (`first_lba = 4870151`, `last_lba = 257824761` inclusive, `lba_bytes = 4096`) only for this variant. Verify the target device's GPT before setting `[userdata]` for each capacity. Omit `data_gib` and `skip_setup` by default.
5. **Boot image, cmdline, and fileset budgets**
   - For the 16 GB + 1 TB model, budget 96 MiB (`boot`), 8 MiB (`init_boot`) and 128 MiB (`vendor_boot`) per slot on LUN 4. Set `[bootimg].max_image_bytes` so `boot.img` (including headers and padding) plus any additional in-partition packaging fits within 100663296 bytes. Check encoded `kernel_args` length against the bootloader limit.
   - Use `-Oz` for board kernel archives if needed to fit the V57AP `__TEXT_EXEC` gap. Avoid large static arrays in `__DATA`.
   - Guard hot-path board XNU diagnostics with `#if DEVELOPMENT || DEBUG` so the `RELEASE` LTO reference kernel keeps leaf instruction counts within XnuPrelink tolerance.
6. **Pre-push gate**. Run `python3 tools/test_hardware.py -v` and `python3 ../UniXNU/scripts/porting-record.py check --device . --base origin/main`. Keep `porting.toml` updated for every changed subsystem area.

## iOS 27 inputs

```sh
./unixnu ipsw fetch KernelCache DeviceTree StaticTrustCache \
  'Cryptex1,SystemTrustCache' 'Cryptex1,AppTrustCache' OS 'Cryptex1,SystemOS'
```

The upstream extractor uses range requests and writes only the selected inputs
under ignored `build/unixnu/ipsw/24A446/`. The profile pins the decompressed
kernelcache and the raw OS and SystemOS disks. All three matched their profile
SHA-256 pins. The OS and SystemOS containers were decrypted on Linux with
`ipsw fw aea`, then read as raw disks with UniXNU's UDIF reader. The original
IMG4 kernelcache, DeviceTree and three trust caches matched the SHA-384
digests in the Customer Erase Install BuildManifest. The local verification
record also lists the extracted container SHA-256 values.
[ipsw v3.1.758](https://github.com/blacktop/ipsw/releases/tag/v3.1.758)
