#pragma once
#include <stdint.h>
#include <stdbool.h>
#include "ArmSmmu4K.h"
#include "NativeIOA2Audio.h"

#ifdef __cplusplus
extern "C" {
#endif
#include "GeniSpi.h"
#include "SensorsSsc.h"

enum MadridPanelId { MADRID_DSI1 = 1, MADRID_DSI2 = 2 };
enum MadridRotation { MADRID_NATIVE = 0, MADRID_CW = 90, MADRID_CCW = 270 };
enum MadridTouchFile { MADRID_FW, MADRID_CONFIG, MADRID_THP };

struct MadridPanel {
    uint32_t spi, maximum_hz;
    uint16_t chip, width, height, x_count, y_count, irq, reset;
    uint16_t physical_width, physical_height; /* Raw MDSS values. Unit requires provider confirmation. */
};
struct MadridAudioNode {
    uint32_t i2c;
    uint16_t address, reset, irq, speaker_switch;
};
enum MadridAudioFile { MADRID_TFA_PM3, MADRID_AW_RAM, MADRID_AW_RAM_0832_205 };
enum MadridTfaDiagnostic { MADRID_TFA_LEFT, MADRID_TFA_RIGHT, MADRID_TFA_BOTTOM };
struct MadridTfaRoute {
    uint8_t address, slot, diagnostic, diagnostic_index;
};
struct MadridTfaStatus {
    uint32_t i2c;
    uint8_t address, slot, profile;
    bool ready;
};
struct MadridWaveform {
    uint16_t ram_address, file_offset, length;
};
struct MadridDsiTiming {
    uint32_t id_hi, id_lo, lanes, te, clock_hz, transfer_us;
    uint16_t slice_w, slice_h, slices, component_bits, compressed_bpp, source_bpp;
    uint16_t hfp, hbp, hsync, vfp, vbp, vsync;
    uint16_t row_alignment;
    uint8_t phy, dsc_version, rc_override_v1, skip_pps_update;
};
struct MadridDsiMode {
    uint8_t connector, hz, cell;
};
struct MadridDsiTransfer {
    uint32_t payload_bytes; /* DSC chunks only, excludes DSI framing and commands. */
    uint16_t first_row, rows, chunk_bytes, line_bytes;
    uint8_t hz, mode_index, phy_timing[14];
};
enum MadridVideoBuffer { MADRID_VIDEO_CONTROL, MADRID_VIDEO_STREAM, MADRID_VIDEO_PIXEL };
enum MadridVideoMode {
    MADRID_AVC_DECODE, MADRID_HEVC_DECODE, MADRID_AV1_DECODE, MADRID_VP9_DECODE, MADRID_APV_DECODE,
    MADRID_AVC_ENCODE, MADRID_HEVC_ENCODE, MADRID_APV_ENCODE, MADRID_VIDEO_MODE_COUNT
};
struct MadridVideoFormat {
    uint32_t mode, width, height, fps_numerator, fps_denominator, bitrate;
};
struct MadridVideoMapping {
    uint32_t sid;
    uint64_t iova, mapped, offset, bytes;
};
struct MadridVideoContext {
    uint16_t first_sid, alternate_sid;
    uint32_t begin, end; /* exclusive upper bound of the permitted non-secure window */
};
enum MadridRemote { MADRID_MODEM = 1, MADRID_ADSP = 2 };
enum MadridRemoteEvent {
    MADRID_REMOTE_UNKNOWN, MADRID_REMOTE_FATAL, MADRID_REMOTE_READY,
    MADRID_REMOTE_HANDOVER, MADRID_REMOTE_STOP_ACK, MADRID_REMOTE_SHUTDOWN_ACK
};
struct MadridCamera {
    uint32_t i2c;
    uint16_t address, csiphy, flash, roll;
};
// Variant is the lowercase suffix of the module label independently verified
// by the provider from calibration. Sensor IDs alone cannot choose the module.
struct MadridCameraIdentity {
    uint32_t i2c;
    uint16_t address, csiphy, id_register, sensor_id;
    char variant;
};
struct MadridCameraModule {
    uint16_t slot, variant, id_register, sensor_id, lane_assign, flash;
};
struct MadridPoint { uint16_t x, y; };
struct MadridSample {
    uint64_t ticks;
    uint32_t values[3]; /* Proximity flag or IEEE-754 bits, no kernel FP. */
};
struct NGPMode;
struct NmResourceDescriptor;

const struct MadridPanel *madrid_panel(unsigned connector);
const struct MadridDsiMode *madrid_dsi_mode(unsigned connector, unsigned hz);
const struct MadridDsiTiming *madrid_dsi_timing(unsigned connector, uint64_t panel_id, unsigned hz);
/* Expand a nonempty damaged rectangle to one panel-supported region. No I/O. */
bool madrid_dsi_transfer(unsigned connector, uint64_t panel_id, unsigned hz,
                         unsigned x, unsigned y, unsigned width, unsigned height,
                         struct MadridDsiTransfer *out);
bool madrid_gop_accept(unsigned connector, const struct NGPMode *mode, unsigned hz);
bool madrid_metal_scanout(unsigned connector, uint64_t panel_id, unsigned hz, uint32_t chip,
                          uint64_t address_generation, const struct NmResourceDescriptor *frame,
                          struct NGPMode *mode);
bool madrid_touch(unsigned connector, unsigned chip, unsigned rotation,
                  unsigned x, unsigned y, struct MadridPoint *point);
bool madrid_touch_identity(unsigned connector, unsigned chip, unsigned type, size_t bytes,
                           const uint8_t digest[32]);
bool madrid_goodix_check(unsigned connector, unsigned chip, unsigned type, const void *data, size_t bytes);
int madrid_spi_probe(unsigned connector, uint32_t controller, bool clocks_running, struct geni_spi *spi);
const struct MadridCamera *madrid_camera(unsigned index);
const struct MadridCameraModule *madrid_camera_match(const struct MadridCameraIdentity *identity);
bool madrid_flash_matches(unsigned index, unsigned flash);
uint64_t madrid_flash_claim(const struct MadridCameraIdentity *identity, unsigned flash,
                            unsigned microamp, unsigned timeout_us);
bool madrid_flash_release(uint64_t token);
bool madrid_video_buffer(unsigned type, unsigned sid, uint64_t iova, uint64_t length);
bool madrid_video_format(const struct MadridVideoFormat *format);
bool madrid_video_request(const struct MadridVideoFormat *format,
                          const struct MadridVideoMapping *maps, size_t count);
enum MadridRemoteEvent madrid_smp2p_event(unsigned processor, unsigned client, unsigned signal, unsigned bit);
const struct MadridAudioNode *madrid_audio_node(unsigned index);
const struct MadridTfaRoute *madrid_tfa_route(uint32_t i2c, unsigned address);
bool madrid_tfa_ready(const struct MadridTfaStatus *amps, size_t count);
bool madrid_audio_identity(unsigned type, size_t bytes, const uint8_t digest[32]);
bool madrid_audio_check(unsigned type, const void *data, size_t bytes);
bool madrid_aw_waveform(const void *data, size_t bytes, unsigned wave, struct MadridWaveform *out);
bool madrid_audio_config(struct NativeIOA2Config *cfg, const struct MadridTfaStatus *amps, size_t count,
                         const struct NativeIOA2ActuatorOps *motor);
int madrid_audio_publish(struct NativeIOA2SharedState *state, const struct MadridTfaStatus *amps, size_t count,
                         const struct NativeIOA2ActuatorOps *motor,
                         void (*route)(void *, uint32_t, bool), void *context);
bool madrid_qsh_event(const SscSuid *expected, const SscSuid *sender, const SscEvent *event,
                      bool proximity, struct MadridSample *last);
ArmSmmu4KStatus madrid_gpu_tables(uint32_t chip, const ArmSmmu4KConfig *cfg,
                                  const ArmSmmu4KRange *ranges, size_t count,
                                  uint64_t *tables, size_t capacity, ArmSmmu4KResult *result);
#ifdef __cplusplus
}
#endif
