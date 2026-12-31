"""Inspect actual DEVELOPMENT and RELEASE arm64e kernels with the selected XnuPrelink reader."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

from check_board import UPSTREAM
from wiring import require
import platform_rpc

DRIVERS = ("madrid_panel", "madrid_touch", "madrid_spi_probe", "madrid_gop_accept", "madrid_dsi_timing",
           "madrid_dsi_mode", "madrid_dsi_transfer",
           "madrid_goodix_check", "madrid_touch_identity", "ccsha256_di", "ccdigest",
           "madrid_goodix_bind", "madrid_goodix_contacts", "madrid_goodix_probe_fifo", "madrid_goodix_sample_fifo",
           "madrid_hid_open", "madrid_hid_descriptor", "madrid_hid_feature", "madrid_hid_poll",
           "madrid_hid_send", "madrid_hid_close",
           "madrid_hid_irq_open", "madrid_hid_irq", "madrid_hid_retry",
           "madrid_irq_arm", "madrid_irq_capture", "madrid_irq_drain", "madrid_irq_stop",
           "geni_spi_transfer",
           "madrid_board_matches", "madrid_board_properties", "madrid_console_geometry", "PE_current_console",
           "madrid_verify_storage", "madrid_userdata_page", "madrid_userdata_read",
           "madrid_scsi_open", "madrid_scsi_read", "madrid_scsi_close", "madrid_ufs_receive",
           "madrid_root_open", "madrid_root_blocks", "madrid_root_read", "madrid_data_owned",
           "madrid_camera", "madrid_camera_match", "madrid_flash_claim", "madrid_flash_release", "madrid_video_buffer",
           "madrid_camera_rails", "madrid_camera_probe", "madrid_camera_light",
           "madrid_video_format", "madrid_video_request", "madrid_video_tables",
           "madrid_smp2p_event", "madrid_smp2p_observe", "madrid_qsh_event", "madrid_gpu_tables", "madrid_metal_scanout",
           "madrid_gen8_topology", "madrid_gen8_level", "madrid_gen8_firmware_identity",
           "madrid_gen8_check", "madrid_gmu_index",
           "madrid_metal_open", "madrid_metal_queue", "madrid_metal_complete", "madrid_metal_acquire",
           "madrid_metal_retire", "madrid_metal_close",
           "madrid_scanout_tables", "madrid_sde_validate", "madrid_sde_tables", "madrid_fb_blit", "madrid_fb_present",
           "madrid_audio_publish", "madrid_audio_check", "madrid_tfa_route", "madrid_tfa_ready", "madrid_aw_waveform",
           "madrid_pcm_open", "madrid_pcm_prepare", "madrid_pcm_ready", "madrid_pcm_sent",
           "madrid_pcm_complete", "madrid_pcm_progress", "madrid_pcm_close",
           "madrid_haptic_open", "madrid_haptic_pump", "madrid_haptic_close",
           "native_ioa2_client_output_pos", "native_ioa2_volume_q15", "native_ioa2_on_output_dma",
           "native_ioa2_audio_publish_into", "geni_spi_read_info", "ArmSmmu4KBuild",
           "ssc_parse_proximity_event", "ssc_parse_sensor_event", "sns_core_init", "sns_core_receive",
           "madrid_ipcrtr", "madrid_qsh_datagram", "madrid_qsh_request",
           "madrid_glink_pool", "madrid_glink_arm", "madrid_glink_receive", "madrid_glink_take",
           "madrid_glink_tx_open", "madrid_glink_tx_control", "madrid_glink_tx_pump",
           "madrid_glink_tx_pcm", "madrid_glink_tx_qsh",
           "madrid_modem_service", "madrid_pcm_glink", "madrid_qsh_glink",
           "madrid_sensor_hid_bind", "madrid_sensor_hid_descriptor", "madrid_sensor_hid_demand",
           "madrid_sensor_hid_event", "sns_hid_event", "sns_hid_descriptor",
           "madrid_sensor_interval", "madrid_sensor_feature", "madrid_sensor_offer", "madrid_sensor_drain",
           "madrid_sensors_init", "madrid_sensors_server", "madrid_sensors_demand", "madrid_sensors_receive")
COMMON = ("kernel_stack_mask", "kernel_stack_size", "unixnu_kernel_stack_shift",
          "arm64_platform_idle_enter_hook", "madrid_gpu_inflight")


def audit(path, release=False):
    from kc_image import Image
    data = path.read_bytes()
    # Same pre-MMU BCM routing sequence checked by the pinned UniXNU
    # scripts/check-native-arch-timer-checkpoints.py. Neither target uses BCM.
    bcm = bytes.fromhex("af0038d5ef1d4092000088d200bc70d30000019100080f8b011e8052010000b9df3f03d5")
    require(bcm not in data, "legacy BCM timer routing in arm64e kernel")
    require(b"darwinboot-memory-excluded\0" in data and b"pages_excluded\0" in data,
            "missing DarwinBoot exclusion table reader or VM accounting")
    magic, cpu, subtype, filetype = struct.unpack_from("<4I", data)
    require((magic, cpu, subtype & 0xffffff, filetype) == (0xfeedfacf, 0x100000c, 2, 2),
            "expected arm64e MH_EXECUTE")
    image = Image(data)
    symbols = {s: address for address, names in image.symbols().items() for s in names}
    required = list(COMMON) if release else [*COMMON, *DRIVERS]
    missing = sorted(name for name in required if "_" + name not in symbols)
    require(not missing, "unlinked kernel inputs " + str(missing))
    rpc, _, _ = platform_rpc.named(image)
    starts = set(image.function_starts())
    for api in (platform_rpc.STORAGE, *platform_rpc.V2_REQUIRED):
        require(symbols.get(api) in starts, "missing native Image4 interface " + api)
    if not release:
        for name in ("__ZN11MadridBoard5probeE", "__ZN11MadridBoard5startE", "__ZTV11MadridBoard"):
            require(any(s.startswith(name) for s in symbols), "MadridBoard IOKit symbol " + name)
        require(b"'IOClass'         = MadridBoard;" in data and b"'IOProviderClass' = ArmDTPlatform;" in data,
                "missing Madrid IOKit personality")
    require(("_madrid_gpu_idle_queries" in symbols) == (not release), "development counter scope")
    require(image.base == 0xfffffff007004000, "V57AP audio link base")
    segments = {}
    for name in ("__TEXT", "__TEXT_EXEC", "__DATA_CONST", "__DATA"):
        seg, = [s for s in image.segments if s["name"] == name]
        require(seg["va"] % 16384 == 0 and seg["size"] and seg["size"] % 16384 == 0
                and seg["fileoff"] + seg["filesize"] <= len(data), name + " alignment and bounds")
        if name == "__DATA_CONST":
            require(seg["va"] <= symbols["_unixnu_kernel_stack_shift"] < seg["va"] + seg["size"],
                    "stack alignment must reside in read-only-late storage")
        segments[name] = seg["size"]
    return {"file": path.name, "sha256": sha256(data).hexdigest(), "bytes": len(data),
            "segments": segments, "required_symbols": required, "debug_counter": not release,
            "image4": {"monitor_available": False, "error_only_exports": list(platform_rpc.V2_REQUIRED),
                       "storage": platform_rpc.STORAGE},
            "platform_function": {"symbol": platform_rpc.SYMBOL, "selector": hex(platform_rpc.METHOD),
                                  "bytes": len(rpc)}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("development", type=Path)
    parser.add_argument("release", type=Path)
    parser.add_argument("--upstream", type=Path, default=UPSTREAM)
    args = parser.parse_args()
    sys.path.insert(0, str(args.upstream / "kits/XnuPrelink"))
    print(json.dumps({"development": audit(args.development), "release": audit(args.release, True)}, indent=2))
