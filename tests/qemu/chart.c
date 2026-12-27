// Registration card for the two QEMU ramfb modes. Freestanding C, no assets,
// no GOP or drawing service calls. The reference digest covers every RGB byte.
#include "chart.h"

static const uint8_t glyphs[91][7] = {
    ['0'] = {14,17,19,21,25,17,14}, ['1'] = {4,12,4,4,4,4,14},
    ['2'] = {14,17,1,2,4,8,31},     ['3'] = {30,1,1,14,1,1,30},
    ['4'] = {2,6,10,18,31,2,2},     ['5'] = {31,16,16,30,1,1,30},
    ['6'] = {14,16,16,30,17,17,14}, ['7'] = {31,1,2,4,8,8,8},
    ['8'] = {14,17,17,14,17,17,14}, ['9'] = {14,17,17,15,1,1,14},
    ['A'] = {14,17,17,31,17,17,17}, ['B'] = {30,17,17,30,17,17,30},
    ['D'] = {30,17,17,17,17,17,30}, ['E'] = {31,16,16,30,16,16,31},
    ['G'] = {15,16,16,23,17,17,15}, ['I'] = {14,4,4,4,4,4,14},
    ['L'] = {16,16,16,16,16,16,31}, ['M'] = {17,27,21,21,17,17,17},
    ['N'] = {17,25,25,21,19,19,17}, ['O'] = {14,17,17,17,17,17,14},
    ['P'] = {30,17,17,30,16,16,16}, ['Q'] = {14,17,17,17,21,18,13},
    ['C'] = {15,16,16,16,16,16,15}, ['H'] = {17,17,17,31,17,17,17},
    ['R'] = {30,17,17,30,20,18,17}, ['S'] = {15,16,16,14,1,1,30},
    ['T'] = {31,4,4,4,4,4,4},       ['U'] = {17,17,17,17,17,17,14},
    ['X'] = {17,17,10,4,10,17,17},  ['-'] = {0,0,0,31,0,0,0},
    ['/'] = {1,1,2,4,8,16,16},
};

static void label(uint32_t *line, int y, int x, int top, int scale, const char *str, uint32_t color)
{
    if (y < top || y >= top + 7*scale) return;
    while (*str) {
        unsigned bits = glyphs[(uint8_t)*str++][(y-top)/scale];
        for (int n = 0; n < 5; ++n) {
            if (bits & (16u >> n))
                for (int k = 0; k < scale; ++k) line[x+k] = color;
            x += scale;
        }
        x += scale;
    }
}

static int absolute(int v) { return v < 0 ? -v : v; }

int madrid_chart_row(uint32_t *line, unsigned width, unsigned height, unsigned y)
{
    int front = width == 1208 && height == 2624;
    if (!line || y >= height || (!front && (width != 596 || height != 976))) return 0;
    const int w = (int)width, h = (int)height, s = front ? 4 : 2;
    const uint32_t ink = 0x0a1522, white = 0xeaf4fc, accent = front ? 0x45ecd5 : 0xffbb54;
    const uint32_t soft = 0x94adc1, grid = 0x1e364a;
    const int cx = w/2, cy = (front ? 267 : 207)*s, dy = absolute((int)y-cy);
    const int left = cx-128*s, right = cx+128*s, t = (int)y, bottom = h-1-t;
    const int bars = h-(front ? 220 : 149)*s, band = (front ? 42 : 25)*s;
    static const uint32_t colors[8] = {
        0xffffff, 0xffff00, 0x00ffff, 0x00ff00, 0xff00ff, 0xff0000, 0x0000ff, 0
    };

    for (int x = 0; x < w; ++x) {
        const int dx = absolute(x-cx), edge = x < cx ? x : w-1-x;
        const int r2 = dx*dx + dy*dy;
        uint32_t c = ink;
        if (x >= left && x < right) {
            if (t == 52*s || t == h-39*s) c = grid;
            if (t >= 20*s && t < 41*s && x >= right-75*s) c = accent;
            // Grid, square diagonals and true circles expose stretching.
            if (dy <= 120*s) {
                if (dx % (16*s) == 0 || dy % (16*s) == 0) c = grid;
                if (dx == dy && dx < 81*s) c = soft;
                if (dx == 0 || dy == 0) c = accent;
                if (dx <= 3*s && dy % (8*s) == 0) c = white;
                if (dy <= 3*s && dx % (8*s) == 0) c = white;
                if (r2 <= (105*s)*(105*s) && r2 >= (104*s)*(104*s)) c = white;
                if (r2 <= (95*s)*(95*s) && r2 >= (91*s)*(91*s))
                    c = x >= cx && t <= cy ? accent : grid;
                if (r2 <= (71*s)*(71*s) && r2 >= (71*s-1)*(71*s-1)) c = soft;
                if (r2 <= (46*s)*(46*s)) c = ink;
                if (r2 <= (46*s)*(46*s) && r2 >= (45*s)*(45*s)) c = accent;
                if ((dx <= 8*s && dy == 120*s) || (dy <= 8*s && dx == 127*s)) c = white;
            }
            const int k = (x-left)/s, b = t-bars;
            if (b >= 0 && b < band) c = colors[k/32];
            else if (b >= band+4*s && b < 2*band+4*s) c = (unsigned)k*0x010101;
            else if (b >= 2*band+8*s && b < 3*band+8*s) {
                // True single-pixel vertical, horizontal and checker patches.
                int on = k < 64 ? x & 1 : k < 128 ? t & 1 : k < 192 ? (x^t)&1 : ((x+t)/2)&1;
                c = on ? 0xffffff : 0;
            }
        }
        if (edge == 0 || t == 0 || bottom == 0) c = white;
        if ((edge < 12*s && (t == 6*s || bottom == 6*s)) ||
            (edge == 6*s && (t < 12*s || bottom < 12*s))) c = accent;
        line[x] = c;
    }
    label(line, t, left, 20*s, 3*s, "MADRID", white);
    label(line, t, right-66*s, 23*s, 2*s, front ? "DSI-1" : "DSI-2", ink);
    label(line, t, left, (front ? 72 : 63)*s, 2*s, "QEMU / GOP", soft);
    label(line, t, right-94*s, (front ? 72 : 63)*s, 2*s, "BGRX8888", soft);
    label(line, t, cx-33*s, cy-21*s, 6*s, front ? "01" : "02", white);
    label(line, t, left, h-27*s, 2*s, front ? "1208 X 2624" : "596 X 976", white);
    label(line, t, right-118*s, h-27*s, 2*s, front ? "PITCH 4832" : "PITCH 2384", accent);
    return 1;
}
