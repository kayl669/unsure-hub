#include "surenet_key.h"

const uint8_t SN_KEY_MASK[SN_KEY_LEN] = {
    'I', 'r', 'V', 'i', 'N', 'e', 'C', 'e', 'N', 't', 'R', 'e', 'D', 'r', 'Y', 'd'
};

uint32_t sn_xtea16(uint32_t block, const uint8_t key8[8])
{
    uint16_t k[4];
    for (int i = 0; i < 4; i++) k[i] = (uint16_t)(key8[2 * i] | key8[2 * i + 1] << 8);
    uint16_t v0 = (uint16_t)block, v1 = (uint16_t)(block >> 16), sum = 0;
    for (int i = 0; i < 32; i++) {
        v0 = (uint16_t)(v0 + ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (uint16_t)(sum + k[sum & 3])));
        sum = (uint16_t)(sum + 0x9e37);
        v1 = (uint16_t)(v1 + ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (uint16_t)(sum + k[(sum >> 11) & 3])));
    }
    return (uint32_t)v1 << 16 | v0;
}

void sn_legacy_stream(uint8_t *data, size_t len, const uint8_t key[SN_KEY_LEN])
{
    uint32_t block = 0;
    for (size_t chunk = 0; chunk < (len >> 2) + 1; chunk++) {
        block = sn_xtea16((block & 0x00ffffff) | (uint32_t)(chunk & 0xff) << 24, key);
        for (size_t j = 0; j < 4 && chunk * 4 + j < len; j++) {
            data[chunk * 4 + j] ^= (uint8_t)(block >> (8 * j));
        }
    }
}

void sn_keystream(uint8_t *ks, size_t n, const uint8_t key[SN_KEY_LEN])
{
    for (size_t i = 0; i < n; i++) ks[i] = 0;
    sn_legacy_stream(ks, n, key);
}

void sn_mask_key(uint8_t out[SN_KEY_LEN], const uint8_t key[SN_KEY_LEN])
{
    for (int i = 0; i < SN_KEY_LEN; i++) out[i] = key[i] ^ SN_KEY_MASK[i];
}

size_t sn_build_key_frame(const uint8_t key[SN_KEY_LEN], uint8_t out[SN_KEY_FRAME_LEN])
{
    out[0] = 0x0e;
    out[1] = 0;
    sn_mask_key(out + 2, key);
    return SN_KEY_FRAME_LEN;
}
