// Host unit tests for src/surenet_key.c.
//
//   gcc -std=gnu11 -Wall -Wextra -Werror -I src src/surenet_key.c test/test_surenet_key.c -o test_surenet_key && ./test_surenet_key
//
// The reference vectors below were produced independently, by compiling a known-good third-party
// implementation of the same SureNet stream cipher and dumping its output; our reimplementation
// must match them byte for byte.
#include "surenet_key.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { printf("FAIL %s:%d: %s\n", __func__, __LINE__, #c); exit(1); } } while (0)

// "Euler" and a few more bytes: the fixed default key some flaps ship with. Only the first 8
// bytes feed the cipher.
static const uint8_t EULER[16] = {
    0x45, 0x75, 0x6c, 0x65, 0x72, 0x60, 0x73, 0x20, 0x49, 0x64, 0x65, 0x6e, 0x74, 0x69, 0x74, 0x79
};

static int hexeq(const uint8_t *b, size_t n, const char *hex)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(hex + 2 * i, "%2x", &v) != 1 || (uint8_t)v != b[i]) return 0;
    }
    return 1;
}

static void test_xtea16_block(void)
{
    CHECK(sn_xtea16(0x12345678u, EULER) == 0xf01c9d54u);
}

static void test_keystream(void)
{
    uint8_t ks[32];
    sn_keystream(ks, sizeof ks, EULER);
    CHECK(hexeq(ks, 32, "3e589e6c5a71ba9633f8c7fc4eafce9ee203c3a89ee498822ba00d9bc7bde054"));
}

static void test_stream_encrypts_and_is_its_own_inverse(void)
{
    uint8_t key[16];
    for (int i = 0; i < 16; i++) key[i] = (uint8_t)(i * 17 + 3);
    uint8_t buf[20];
    for (int i = 0; i < 20; i++) buf[i] = (uint8_t)i;
    sn_legacy_stream(buf, sizeof buf, key);
    CHECK(hexeq(buf, 20, "de037718e77ab933c2fcb4eb469433ee2c1df361"));
    sn_legacy_stream(buf, sizeof buf, key);         // again -> back to the plaintext
    for (int i = 0; i < 20; i++) CHECK(buf[i] == (uint8_t)i);
}

// The keystream is exactly what the stream XORs into a zeroed buffer.
static void test_keystream_matches_stream(void)
{
    uint8_t key[16];
    for (int i = 0; i < 16; i++) key[i] = (uint8_t)(0xa0 ^ i);
    uint8_t zeros[40] = { 0 };
    sn_legacy_stream(zeros, sizeof zeros, key);
    uint8_t ks[40];
    sn_keystream(ks, sizeof ks, key);
    CHECK(!memcmp(zeros, ks, sizeof ks));
}

static void test_mask_is_reversible(void)
{
    uint8_t masked[16];
    sn_mask_key(masked, EULER);
    // masking twice returns the key
    uint8_t back[16];
    for (int i = 0; i < 16; i++) back[i] = masked[i] ^ SN_KEY_MASK[i];
    CHECK(!memcmp(back, EULER, 16));
    // and the mask itself is the 16 printable bytes
    CHECK(!memcmp(SN_KEY_MASK, "IrViNeCeNtReDrYd", 16));
}

static void test_build_key_frame(void)
{
    uint8_t key[16];
    for (int i = 0; i < 16; i++) key[i] = (uint8_t)(i + 1);
    uint8_t frame[SN_KEY_FRAME_LEN];
    CHECK(sn_build_key_frame(key, frame) == SN_KEY_FRAME_LEN);
    CHECK(frame[0] == 0x0e);
    CHECK(frame[1] == 0);
    for (int i = 0; i < 16; i++) CHECK(frame[2 + i] == (uint8_t)((i + 1) ^ SN_KEY_MASK[i]));
}

int main(void)
{
    test_xtea16_block();
    test_keystream();
    test_stream_encrypts_and_is_its_own_inverse();
    test_keystream_matches_stream();
    test_mask_is_reversible();
    test_build_key_frame();
    printf("all surenet_key tests passed\n");
    return 0;
}
