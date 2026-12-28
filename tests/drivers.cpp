// Host-side exercise of the same codecs, table builder and board code linked in XNU.
// No real register mappings, IOService publications, DMA, or firmware transfers.
#include "Madrid.h"
#include "MadridFirmware.h"
#include "MadridPlatform.h"
#include "MadridWiring.inc"
#include "NativeGOPWire.h"
#include "native_metal/resource_contract.h"

#define CHECK(expr) do { if (!(expr)) return __LINE__; } while (0)
#if defined(_WIN32) || defined(MADRID_QEMU)
extern "C" void *memset(void *p, int c, size_t n) {
    for (size_t i = 0; i < n; ++i) ((volatile unsigned char *)p)[i] = (unsigned char)c;
    return p;
}
extern "C" void *memcpy(void *p, const void *q, size_t n) {
    for (size_t i = 0; i < n; ++i) ((volatile unsigned char *)p)[i] = ((const unsigned char *)q)[i];
    return p;
}
#endif

static unsigned reads;
static uint32_t read_serial(void *, uint32_t reg) {
    ++reads;
    if (reg == GENI_FW_REVISION_RO) return GENI_PROTO_SPI << GENI_FW_PROTO_SHIFT;
    if (reg == SE_HW_PARAM_0) return (32u << 24) | (16u << 16);
    return 0;
}
static int start(void *) { return 0; }
static void enqueue(void *, uint8_t) {}
static void cancel(void *) {}
static void route(void *ctx, uint32_t mask, bool enabled) {
    if (enabled) *(uint32_t *)ctx = mask;
}
extern "C" int native_ioa2_audio_publish_into(const NativeIOA2Config *cfg, NativeIOA2SharedState *state) {
    if (!state || !cfg || !cfg->on_endpoint_active || !cfg->on_endpoint_active_ctx) return -2;
    cfg->on_endpoint_active(cfg->on_endpoint_active_ctx, cfg->endpoint_mask, true);
    return 0;
}

struct Properties {
    size_t used, limit;
};
static bool receive(void *context, const char *key, uint32_t value) {
    const char *const names[] = {"CPUPageBytes", "GPUPageBytes", "GPUChipID", "GPUTBUAddressBits",
        "GPUTBUPorts", "GPUPageTableLevels", "GPUUserStreamID", "GPULPACStreamID", "GMUStreamID",
        "DSI1Width", "DSI1Height",
        "DSI1TouchChip", "DSI1TouchSPI", "DSI2Width", "DSI2Height", "DSI2TouchChip", "DSI2TouchSPI",
        "AmplifierBus", "ActuatorBus"};
    const uint32_t values[] = {16384,4096,0x44051401,49,2,3,0,1,5,1208,2624,9926,27787264,596,976,9615,27803648,
                               11059200,8978432};
    Properties *p = static_cast<Properties *>(context);
    const size_t slot = p->used++;
    if (!key || slot >= p->limit || slot >= sizeof(values)/sizeof(*values) || values[slot] != value) return false;
    for (size_t i = 0;; ++i) {
        if (key[i] != names[slot][i]) return false;
        if (!key[i]) return true;
    }
}

int madrid_sensors_test();
int madrid_touch_test();
int madrid_scanout_test();
int madrid_remote_test();
int madrid_glink_test();
int madrid_storage_test();
int madrid_pcm_test();
int madrid_adreno_test();
int madrid_camera_test();
int madrid_video_test();
int madrid_haptic_test();
extern "C" int madrid_no_monitor_test(void);
#if !defined(MADRID_QEMU)
extern "C" int madrid_pei_test(void);
#endif
extern "C" int madrid_test() {
#if !defined(MADRID_QEMU)
    const int pei_failure = madrid_pei_test();
    if (pei_failure) return 20000 + pei_failure;
#endif
    CHECK(madrid_no_monitor_test());
    const int adreno_failure = madrid_adreno_test();
    if (adreno_failure) return 9000 + adreno_failure;
    const int camera_failure = madrid_camera_test();
    if (camera_failure) return 10000 + camera_failure;
    const int video_failure = madrid_video_test();
    if (video_failure) return 11000 + video_failure;
    const int pcm_failure = madrid_pcm_test();
    if (pcm_failure) return 7000 + pcm_failure;
    const int haptic_failure = madrid_haptic_test();
    if (haptic_failure) return 8000 + haptic_failure;
    const int storage_failure = madrid_storage_test();
    if (storage_failure) return storage_failure + 50000;
    const int touch_failure = madrid_touch_test();
    if (touch_failure) return 2000 + touch_failure;
    const int scanout_failure = madrid_scanout_test();
    if (scanout_failure) return 3000 + scanout_failure;
    const int remote_failure = madrid_remote_test();
    if (remote_failure) return 4000 + remote_failure;
    const int glink_failure = madrid_glink_test();
    if (glink_failure) return 12000 + glink_failure;
    const int sensor_failure = madrid_sensors_test();
    if (sensor_failure) return 1000 + sensor_failure;
    constexpr char identity[] = "V57AP\0iPhone18,3\0AppleARM\0xiaomi,madrid\0qcom,art\0qcom,sm8975";
    CHECK(madrid_board_matches(identity, sizeof(identity)));
    CHECK(!madrid_board_matches(nullptr, sizeof(identity)));
    CHECK(!madrid_board_matches(identity, 513));
    for (size_t i = 0; i < sizeof(identity); ++i) CHECK(!madrid_board_matches(identity, i));
    constexpr char prefix[] = "V57AP\0iPhone18,3\0AppleARM\0xiaomi,madridx\0qcom,art\0qcom,sm8975";
    constexpr char other[] = "V57AP\0iPhone18,3\0AppleARM\0xiaomi,jinghu\0qcom,art\0qcom,sm8975";
    constexpr char duplicate[] = "V57AP\0iPhone18,3\0AppleARM\0xiaomi,madrid\0qcom,art\0qcom,sm8975\0V57AP";
    constexpr char first[] = "AppleARM\0iPhone18,3\0V57AP\0xiaomi,madrid\0qcom,art\0qcom,sm8975";
    CHECK(!madrid_board_matches(prefix, sizeof(prefix)) && !madrid_board_matches(other, sizeof(other)));
    CHECK(!madrid_board_matches(duplicate, sizeof(duplicate)) && !madrid_board_matches(first, sizeof(first)));
    CHECK(!madrid_board_properties(nullptr, nullptr));
    MadridBootVideo console{0x81000000, 1, 4864, 1208, 2624, 32, 0, 0, 0};
    CHECK(!madrid_console_geometry(nullptr) && madrid_console_geometry(&console) == 1);
    console = {0x82000000, 1, 2560, 596, 976, 32, 0, 0, 2560*976};
    CHECK(madrid_console_geometry(&console) == 2);
    for (unsigned i=0; i<13; ++i) {
        auto bad = console;
        switch (i) {
            case 0: bad.base=0; break;
            case 1: bad.base++; break;
            case 2: bad.display=0; break;
            case 3: bad.stride=2380; break;
            case 4: bad.stride++; break;
            case 5: bad.width=976; bad.height=596; break;
            case 6: bad.depth=16; break;
            case 7: bad.rotation=1; break;
            case 8: bad.base=UINT64_MAX-4095; break;
            case 9: bad.stride=UINT64_C(1)<<32; break;
            case 10: bad.offset=4; break;
            case 11: bad.length--; break;
            case 12: bad.length=UINT64_MAX; break;
        }
        CHECK(!madrid_console_geometry(&bad));
    }
    for (size_t i = 0; i <= 19; ++i) {
        Properties p{0, i};
        CHECK(madrid_board_properties(receive, &p) == (i == 19));
        CHECK(p.used == (i == 19 ? 19 : i+1));
    }
    struct File { uint32_t size; uint8_t sha[32]; };
    File files[] = MADRID_GOODIX_FILES;
    for (unsigned i = 0; i < 6; ++i) {
        auto &file = files[i];
        unsigned id = 1+i/3, chip = id == 1 ? 9926 : 9615, kind = i%3;
        CHECK(madrid_touch_identity(id, chip, kind, file.size, file.sha));
        CHECK(!madrid_touch_identity(3-id, chip, kind, file.size, file.sha));
        CHECK(!madrid_touch_identity(id, chip, kind, file.size-1, file.sha));
        CHECK(!madrid_touch_identity(id, chip, 3, file.size, file.sha));
        CHECK(!madrid_touch_identity(id, chip, kind, file.size, nullptr));
        for (auto &byte : file.sha) {
            byte ^= 1;
            CHECK(!madrid_touch_identity(id, chip, kind, file.size, file.sha));
            byte ^= 1;
        }
    }
    CHECK(!madrid_panel(0) && !madrid_panel(3));
    const unsigned rates[] = {24, 30, 60, 90, 120};
    for (unsigned id = 1; id <= 2; ++id) {
        const auto *p = madrid_panel(id);
        uint64_t w = id == 1 ? 1208 : 596, h = id == 1 ? 2624 : 976;
        NGPMode mode{NGP_VERSION, NGP_BGRX8888, w, h, w*4, w*h*4};
        uint64_t panel = id == 1 ? 0x51325042020aULL : 0x51325342060aULL;
        unsigned cell = 5;
        MadridDsiTransfer transfer{};
        for (unsigned rate : rates) {
            CHECK(madrid_gop_accept(id, &mode, rate));
            const auto *timing = madrid_dsi_timing(id, panel, rate);
            CHECK(timing && timing->te == 85+id && timing->lanes == (id == 1 ? 4u : 2u));
            CHECK(timing->slice_w * timing->slices == w && timing->transfer_us == 7300);
            CHECK(timing->phy == id-1 && timing->dsc_version == 0x10+id);
            CHECK(timing->rc_override_v1 == (id == 1) && timing->skip_pps_update == (id == 2));
            CHECK(madrid_dsi_transfer(id, panel, rate, 0, 0, p->width, p->height, &transfer));
            CHECK(transfer.mode_index == --cell && !transfer.first_row && transfer.rows == h);
            CHECK(transfer.chunk_bytes == (id == 1 ? 604 : 596) && transfer.line_bytes == w);
            CHECK(transfer.payload_bytes == w*h && transfer.phy_timing[13] == (id == 1 ? 15 : 11));
            CHECK(!madrid_dsi_timing(3-id, panel, rate));
        }
        CHECK(madrid_dsi_transfer(id, panel, 120, 0, 15, 1, 2, &transfer));
        CHECK(!transfer.first_row && transfer.rows == (id == 1 ? 32 : h));
        CHECK(madrid_dsi_transfer(id, panel, 60, p->width-1, p->height-1, 1, 1, &transfer));
        CHECK(transfer.first_row == (id == 1 ? 2608 : 0) && transfer.rows == (id == 1 ? 16 : h));
        CHECK(!madrid_dsi_transfer(id, panel, 60, 1, 0, p->width, 1, &transfer));
        CHECK(!transfer.payload_bytes && !transfer.rows);
        CHECK(!madrid_dsi_transfer(id, panel, 60, 0, 1, 1, UINT32_MAX, &transfer));
        CHECK(!madrid_dsi_transfer(id, panel, 60, 0, 0, 0, 1, &transfer));
        CHECK(!madrid_dsi_transfer(id, panel, 120, 0, 0, 1, 1, nullptr));
        CHECK(!madrid_dsi_transfer(id, panel, 376, 0, 0, 1, 1, &transfer));
        CHECK(!madrid_dsi_transfer(id, panel+1, 120, 0, 0, 1, 1, &transfer));
        CHECK(!madrid_dsi_transfer(id+256, panel, 120, 0, 0, 1, 1, &transfer));
        CHECK(!madrid_dsi_timing(id, panel, 144));
        NmResourceDescriptor frame{};
        frame.token.id = 1;
        frame.token.generation = 1;
        frame.token.kind = NM_RES_TEXTURE_2D;
        frame.gpu_addr.va = 0x400000;
        frame.gpu_addr.align_bytes = 4096;
        frame.gpu_addr.size_bytes = (w*h*4 + 16383) & ~UINT64_C(16383);
        frame.gpu_addr.address_space_generation = 7;
        frame.visibility.coherency_mode = NM_COHERENCY_OWNED_COHERENT;
        frame.visibility.capability_flags = NM_VIS_SCANOUT_COMPATIBLE;
        frame.width = (uint32_t)w;
        frame.height = (uint32_t)h;
        frame.stride_bytes = (uint32_t)w * 4;
        frame.layout = NM_LAYOUT_SCANOUT_LINEAR;
        frame.pixel_format = NM_FMT_BGRA8_UNORM;
        NGPMode scanout{};
        CHECK(madrid_metal_scanout(id, panel, 120, 0x44051401, 7, &frame, &scanout));
        CHECK(scanout.width == w && scanout.height == h && scanout.stride == w * 4);
        CHECK(!madrid_metal_scanout(id, panel, 120, 0x44051401, 8, &frame, &scanout));
        CHECK(!madrid_metal_scanout(id, panel, 120, 0x43050a01, 7, &frame, &scanout));
        frame.visibility.capability_flags |= NM_VIS_UBWC_APPROVED_BY_BACKEND;
        CHECK(!madrid_metal_scanout(id, panel, 120, 0x44051401, 7, &frame, &scanout));
        frame.visibility.capability_flags = NM_VIS_SCANOUT_COMPATIBLE;
        frame.gpu_addr.va = (UINT64_C(1) << 39) - 4096;
        CHECK(!madrid_metal_scanout(id, panel, 120, 0x44051401, 7, &frame, &scanout));
        CHECK(!madrid_gop_accept(id, &mode, 144) && !madrid_gop_accept(3-id, &mode, 60));
        mode.bytes -= 1;
        CHECK(!madrid_gop_accept(id, &mode, 60));
        mode.stride = ~(uint64_t)3;
        CHECK(!madrid_gop_accept(id, &mode, 60));
        geni_spi spi{};
        spi.se.rd = spi.wrapper.rd = read_serial;
        reads = 0;
        CHECK(madrid_spi_probe(id, p->spi, false, &spi) == GENI_ERR_NODEV);
        CHECK(madrid_spi_probe(id, madrid_panel(3-id)->spi, true, &spi) == GENI_ERR_NODEV);
        CHECK(reads == 0 && madrid_spi_probe(id, p->spi, true, &spi) == 0);
        CHECK(reads == 5 && spi.info.tx_fifo_depth == 16);
    }
    MadridPoint pt{};
    CHECK(madrid_touch(1, 9926, 0, 1207, 2623, &pt) && pt.x == 1207 && pt.y == 2623);
    CHECK(!madrid_touch(1, 9615, 0, 0, 0, &pt) && !madrid_touch(1, 9926, 0, 1208, 1, &pt));
    CHECK(!madrid_touch(2, 9615, 0, 1, 1, &pt) && !madrid_touch(2, 9615, 90, 976, 0, &pt));
    for (unsigned x = 0; x < 976; ++x) for (unsigned y = 0; y < 596; ++y) {
        CHECK(madrid_touch(2, 9615, 90, x, y, &pt) && pt.x == 595-y && pt.y == x);
        CHECK(madrid_touch(2, 9615, 270, x, y, &pt) && pt.x == y && pt.y == 975-x);
    }
    CHECK(!madrid_camera(4) && madrid_camera(0)->i2c != madrid_camera(1)->i2c);
    const unsigned lamps[] = {1,0,3,2};
    for (unsigned cam = 0; cam < 4; ++cam) for (unsigned lamp = 0; lamp < 5; ++lamp)
        CHECK(madrid_flash_matches(cam, lamp) == (lamp && lamp == lamps[cam]));
    const MadridCameraIdentity samples[] = {
        {0x1984000, 0x10, 3, 0x3107, 0xbf89, 'a'}, {0x1984000, 0x10, 3, 0x3107, 0xbf89, 'b'},
        {0x1984000, 0x10, 3, 0x3107, 0xbfa1, 'c'}, {0x1984000, 0x10, 3, 0x3107, 0xbfa1, 'd'},
        {0x0884000, 0x10, 4, 0x300b, 0x5144, 'a'}, {0x0884000, 0x10, 4, 0x300b, 0x5144, 'b'},
        {0x0880000, 0x36, 2, 0x300b, 0x5144, 'a'}, {0x1988000, 0x2d, 1, 0, 0x1b75, 'a'},
        {0x1988000, 0x2d, 1, 0, 0x1b75, 'b'}
    };
    const unsigned slots[] = {0,0,0,0,1,1,2,3,3};
    CHECK(!madrid_camera_match(nullptr) && !madrid_flash_claim(nullptr,1,1000,100));
    for (unsigned i=0; i<9; ++i) {
        const auto *m = madrid_camera_match(samples+i);
        const unsigned slot = slots[i], light = (i==8 ? 0 : lamps[slot]);
        CHECK(m && m->slot == slot && m->flash == light);
        CHECK(m->lane_assign == (slot==0 || slot==3 ? 0x210 : 0x3210));
        for (unsigned flash=0; flash<=3; ++flash) {
            uint64_t granted = madrid_flash_claim(samples+i,flash,1000,100);
            CHECK((granted != 0) == (flash != 0 && flash == light));
            if (granted) CHECK(madrid_flash_release(granted));
        }
        auto bad = samples[i];
        bad.variant = 0;
        CHECK(!madrid_camera_match(&bad) && !madrid_flash_claim(&bad,lamps[slot],1000,100));
        bad = samples[i]; bad.id_register ^= 1;
        CHECK(!madrid_camera_match(&bad));
        bad = samples[i]; bad.sensor_id ^= 1;
        CHECK(!madrid_camera_match(&bad));
        bad = samples[i]; bad.i2c = madrid_camera((slot+1)%4)->i2c;
        CHECK(!madrid_camera_match(&bad));
        bad = samples[i]; bad.address <<= 1;
        CHECK(!madrid_camera_match(&bad));
        bad = samples[i]; bad.csiphy = 0;
        CHECK(!madrid_camera_match(&bad));
    }
    auto swapped = samples[0]; swapped.variant = 'd';
    CHECK(!madrid_camera_match(&swapped));
    CHECK(!madrid_flash_claim(samples,1,500001,100) && !madrid_flash_claim(samples,1,1000,300001));
    CHECK(!madrid_flash_claim(samples,1,0,100) && !madrid_flash_release(0));
    uint64_t lease = madrid_flash_claim(samples,1,500000,300000);
    CHECK(lease && !madrid_flash_claim(samples+7,2,1000,100));
    CHECK(!madrid_flash_release(lease+1) && madrid_flash_release(lease));
    uint64_t next = madrid_flash_claim(samples,1,1000,100);
    CHECK(next && !madrid_flash_release(lease) && madrid_flash_release(next));
    CHECK(madrid_video_buffer(MADRID_VIDEO_CONTROL, 5440, 0x32000000, 0x4000));
    CHECK(madrid_video_buffer(MADRID_VIDEO_CONTROL, 5664, 0xffbff000, 0x1000));
    CHECK(!madrid_video_buffer(MADRID_VIDEO_CONTROL, 5440, 0x31fff000, 0x4000));
    CHECK(!madrid_video_buffer(MADRID_VIDEO_PIXEL, 5443, 0xffbff000, 0x2000));
    CHECK(!madrid_video_buffer(MADRID_VIDEO_PIXEL, 5444, 0x100000, 0x4000));
    CHECK(madrid_video_buffer(MADRID_VIDEO_STREAM, 5444, 0x100000, 0x4000));
    CHECK(!madrid_video_buffer(MADRID_VIDEO_STREAM, 5444, 0x100000, ~UINT64_C(4095)));
    MadridVideoMapping buffers[] = {{5440,0x32000000,16384,0,1024}, {5444,0x100000,65536,48,4096},
                                     {5443,0x100000,0x1000000,0,0xc00000}};
    MadridVideoFormat frame{MADRID_AVC_DECODE,3840,2160,60000,1001,50000000};
    for (unsigned mode=0; mode < MADRID_VIDEO_MODE_COUNT; ++mode) {
        frame.mode = mode;
        CHECK(madrid_video_request(&frame,buffers,3));
        frame.width=2160; frame.height=3840;
        CHECK(madrid_video_format(&frame));
        frame.width=3840; frame.height=2160;
        frame.fps_numerator=120000;
        CHECK(madrid_video_format(&frame) == (mode != MADRID_VP9_DECODE));
        frame.fps_numerator=60000;
    }
    frame = {MADRID_APV_ENCODE,3840,2160,120,1,2000000000};
    CHECK(madrid_video_format(&frame));
    ++frame.bitrate;
    CHECK(!madrid_video_format(&frame));
    --frame.bitrate; frame.fps_numerator=120001; frame.fps_denominator=1000;
    CHECK(!madrid_video_format(&frame));
    frame = {MADRID_AVC_DECODE,8192,8192,1,1,1};
    CHECK(!madrid_video_format(&frame));
    frame = {MADRID_AVC_ENCODE,96,128,30,1,1000};
    CHECK(!madrid_video_format(&frame)); // Only 48 blocks, below the 64-block minimum.
    frame.width=128;
    CHECK(madrid_video_format(&frame));
    frame = {MADRID_AV1_DECODE,1207,2623,120,1,120000000};
    CHECK(madrid_video_format(&frame));
    frame.mode=MADRID_HEVC_DECODE; frame.bitrate=100000000;
    CHECK(!madrid_video_format(&frame));
    frame.width=1208; frame.height=2624;
    CHECK(madrid_video_request(&frame,buffers,3));
    frame.fps_denominator=0;
    CHECK(!madrid_video_format(&frame));
    frame.fps_numerator=frame.fps_denominator=UINT32_MAX;
    CHECK(madrid_video_format(&frame));
    frame.width=UINT32_MAX;
    CHECK(!madrid_video_format(&frame));
    frame = {MADRID_VIDEO_MODE_COUNT,596,976,120,1,10000000};
    CHECK(!madrid_video_request(&frame,buffers,3));
    frame.mode=MADRID_HEVC_ENCODE;
    CHECK(madrid_video_request(&frame,buffers,3) && !madrid_video_request(&frame,buffers,2));
    buffers[1].sid=5443;
    CHECK(!madrid_video_request(&frame,buffers,3));
    buffers[1].sid=5444; buffers[1].offset=UINT64_MAX;
    CHECK(!madrid_video_request(&frame,buffers,3));
    buffers[1].offset=1; buffers[1].bytes=65536;
    CHECK(!madrid_video_request(&frame,buffers,3));
    buffers[1].bytes=65535;
    CHECK(madrid_video_request(&frame,buffers,3));
    CHECK(madrid_smp2p_event(MADRID_MODEM, 2, 2, 1) == MADRID_REMOTE_READY);
    CHECK(madrid_smp2p_event(MADRID_MODEM, 3, 2, 1) == MADRID_REMOTE_UNKNOWN);
    CHECK(madrid_smp2p_event(MADRID_ADSP, 3, 2, 0) == MADRID_REMOTE_FATAL);
    CHECK(madrid_smp2p_event(MADRID_ADSP, 3, 2, 7) == MADRID_REMOTE_SHUTDOWN_ACK);
    CHECK(madrid_smp2p_event(MADRID_ADSP, 3, 2, 4) == MADRID_REMOTE_UNKNOWN);
    CHECK(madrid_audio_node(0)->address == 0x34 && madrid_audio_node(2)->address == 0x36);
    CHECK(madrid_audio_node(0)->speaker_switch == 151 && madrid_audio_node(1)->speaker_switch == 184);
    CHECK(!madrid_audio_node(2)->speaker_switch);
    CHECK(madrid_audio_node(3)->address == 0x5a && !madrid_audio_node(4));
    const MadridTfaRoute *bottom = madrid_tfa_route(0xa8c000, 0x35);
    CHECK(bottom && bottom->slot == 2 && bottom->diagnostic == MADRID_TFA_BOTTOM && bottom->diagnostic_index == 5);
    CHECK(madrid_tfa_route(0xa8c000, 0x34)->diagnostic == MADRID_TFA_LEFT);
    CHECK(madrid_tfa_route(0xa8c000, 0x36)->diagnostic == MADRID_TFA_RIGHT);
    CHECK(!madrid_tfa_route(0x890000, 0x35) && !madrid_tfa_route(0xa8c000, 0x5a));
    MadridTfaStatus amps[3] = {
        {0xa8c000, 0x36, 1, 0, true}, {0xa8c000, 0x34, 0, 0, true}, {0xa8c000, 0x35, 2, 0, true}
    };
    CHECK(madrid_tfa_ready(amps, 3) && !madrid_tfa_ready(nullptr, 3) && !madrid_tfa_ready(amps, 2));
    for (unsigned i = 0; i < 3; ++i) {
        const MadridTfaStatus saved = amps[i];
        amps[i].ready = false;
        CHECK(!madrid_tfa_ready(amps, 3));
        amps[i] = amps[(i+1)%3];
        CHECK(!madrid_tfa_ready(amps, 3));
        amps[i] = saved;
        amps[i].slot = (saved.slot+1)%3;
        CHECK(!madrid_tfa_ready(amps, 3));
        amps[i] = saved;
    }
    amps[0].profile = 8;
    CHECK(!madrid_tfa_ready(amps, 3));
    amps[1].profile = amps[2].profile = 8;
    CHECK(madrid_tfa_ready(amps, 3));
    amps[0].profile = amps[1].profile = amps[2].profile = 4;
    CHECK(!madrid_tfa_ready(amps, 3));
    amps[0].profile = amps[1].profile = amps[2].profile = 0;
    const MadridFile audioFiles[] = MADRID_AUDIO_FILES;
    for (unsigned i = 0; i < 3; ++i) {
        auto file = audioFiles[i];
        CHECK(madrid_audio_identity(i, file.bytes, file.digest));
        CHECK(!madrid_audio_identity((i+1)%3, file.bytes, file.digest));
        CHECK(!madrid_audio_identity(i, file.bytes-1, file.digest));
        file.digest[3] ^= 1;
        CHECK(!madrid_audio_identity(i, file.bytes, file.digest));
    }
    uint8_t ram[] = {0, 0, 8, 0, 1, 8, 9, 8, 9, 8, 10, 8, 12, 1, 2, 3, 4};
    auto checksum = [&ram]() {
        unsigned sum = 0;
        for (unsigned j = 2; j < sizeof(ram); ++j) sum += ram[j];
        ram[0] = (uint8_t)(sum >> 8);
        ram[1] = (uint8_t)sum;
    };
    checksum();
    MadridWaveform wave{};
    CHECK(madrid_aw_waveform(ram, sizeof(ram), 1, &wave) && wave.length == 1 && wave.file_offset == 13);
    CHECK(madrid_aw_waveform(ram, sizeof(ram), 2, &wave) && wave.ram_address == 0x80a && wave.length == 3);
    CHECK(!madrid_aw_waveform(ram, sizeof(ram), 0, &wave));
    CHECK(!madrid_aw_waveform(ram, sizeof(ram), 3, &wave));
    for (unsigned i = 0; i < sizeof(ram); ++i) CHECK(!madrid_aw_waveform(ram, i, 1, &wave));
    ram[0] ^= 1;
    CHECK(!madrid_aw_waveform(ram, sizeof(ram), 1, &wave));
    ram[10] = 9;
    checksum();
    CHECK(!madrid_aw_waveform(ram, sizeof(ram), 1, &wave) && wave.file_offset == 14);
    ram[6] = 253;
    checksum();
    CHECK(!madrid_aw_waveform(ram, sizeof(ram), 1, &wave));
    NativeIOA2Config cfg{};
    NativeIOA2ActuatorOps motor{};
    CHECK(!madrid_audio_config(&cfg, amps, 2, nullptr));
    CHECK(madrid_audio_config(&cfg, amps, 3, nullptr) && !cfg.enable_actuator && !cfg.publish_ahs_ready);
    CHECK(!madrid_audio_config(&cfg, amps, 3, &motor));
    motor.start = start;
    motor.enqueue_sample = enqueue;
    motor.cancel = cancel;
    CHECK(madrid_audio_config(&cfg, amps, 3, &motor) && cfg.enable_actuator && !cfg.publish_ahs_ready);
    NativeIOA2SharedState shared{};
    uint32_t selected = 0;
    CHECK(madrid_audio_publish(&shared, amps, 3, &motor, route, &selected) == 0 && selected == NATIVE_IOA2_EP_SPEAKER);
    SscSuid a{1,2}, b{1,3};
    MadridSample sample{};
    uint8_t near_event[] = {8,1,24,3};
    SscEvent event{SSC_MSG_PROXIMITY_EVENT, 1, near_event, sizeof(near_event)};
    CHECK(!madrid_qsh_event(&a, &b, &event, true, &sample));
    CHECK(madrid_qsh_event(&a, &a, &event, true, &sample) && sample.values[0] == 1);
    CHECK(!madrid_qsh_event(&a, &a, &event, true, &sample));
    uint8_t vector[] = {10,12,0,0,128,63,0,0,0,64,0,0,64,64,16,3};
    event = {SSC_MSG_SENSOR_EVENT, 2, vector, sizeof(vector)};
    CHECK(madrid_qsh_event(&b, &b, &event, false, &sample) && sample.values[2] == 0x40400000);
    event.timestamp++;
    vector[5] = 127; // infinity
    CHECK(!madrid_qsh_event(&b, &b, &event, false, &sample) && sample.ticks == 2);
    vector[5] = 63;
    event.length--;
    CHECK(!madrid_qsh_event(&b, &b, &event, false, &sample));
    static uint64_t pool[8 * 512];
    ArmSmmu4KConfig smmu{39,40,0x100000,8};
    ArmSmmu4KRange range{0x201000,0x400000,16384,ArmSmmu4KRead,1,3};
    ArmSmmu4KResult result{};
    constexpr uint32_t gpu = 0x44051401;
    CHECK(madrid_gpu_tables(gpu-1,&smmu,&range,1,pool,8,&result) == ArmSmmu4KUnsupported);
    CHECK(madrid_gpu_tables(gpu,&smmu,&range,1,pool,8,&result) == ArmSmmu4KSuccess);
    CHECK(result.leaf_pages == 4 && result.table_pages == 3 && result.start_level == 1);
    CHECK(result.root_physical == smmu.table_physical);
    for (unsigned i = 0; i < 4; ++i)
        CHECK((pool[2*512 + 1 + i] & 0xfffffffff003ULL) == 0x400003 + i*4096);
    smmu.input_bits = 40;
    CHECK(madrid_gpu_tables(gpu,&smmu,&range,1,pool,8,&result) == ArmSmmu4KUnsupported);
    smmu.input_bits = 39;
    pool[0] = 42;
    range.bytes = 4096;
    CHECK(madrid_gpu_tables(gpu,&smmu,&range,1,pool,8,&result) == ArmSmmu4KBadRange);
    range.bytes = 16384;
    range.permissions |= ArmSmmu4KExecute;
    CHECK(madrid_gpu_tables(gpu,&smmu,&range,1,pool,8,&result) == ArmSmmu4KBadRange);
    range.permissions = ArmSmmu4KRead;
    range.physical = smmu.table_physical;
    CHECK(madrid_gpu_tables(gpu,&smmu,&range,1,pool,8,&result) != ArmSmmu4KSuccess);
    CHECK(pool[0] == 42 && !result.leaf_pages);
    return 0;
}
#if !defined(_WIN32) && !defined(MADRID_QEMU)
#include <stdio.h>
extern "C" size_t madrid_test_hid_trace(const uint8_t **);
extern "C" size_t madrid_hid_fixture(unsigned, uint8_t *, size_t);
extern "C" size_t madrid_sensor_fixture(unsigned, uint8_t *, size_t);
int main(int argc, char **) {
    const int result = madrid_test();
    if (result) fprintf(stderr, "Madrid driver test failed at %d\n", result);
    if (!result && argc == 2) {
        const uint8_t *trace = nullptr;
        size_t bytes = madrid_test_hid_trace(&trace);
        if (!bytes || !trace || fwrite(trace, 1, bytes, stdout) != bytes) return 1;
        for (unsigned id = 1; id <= 2; ++id) {
            uint8_t data[1024];
            size_t n = madrid_hid_fixture(id, data, sizeof(data));
            if (!n || fwrite(data, 1, n, stdout) != n) return 1;
        }
        for (unsigned kind = 0; kind < 5; ++kind) {
            uint8_t data[1024];
            size_t n = madrid_sensor_fixture(kind, data, sizeof(data));
            if (!n || fwrite(data, 1, n, stdout) != n) return 1;
        }
    }
    return result ? 1 : 0;
}
#endif
