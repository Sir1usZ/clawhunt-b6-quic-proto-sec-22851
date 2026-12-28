#include "quic_proto.h"

quic_status_t quic_varint_encode(uint64_t value, uint8_t *out, size_t out_cap, size_t *out_written) {
    if (!out || !out_written) {
        return QUIC_ERR_INVALID_ARG;
    }
    if (value > QUIC_VARINT_MAX) {
        return QUIC_ERR_OVERFLOW;
    }
    if (value <= 63u) {
        if (out_cap < 1u) return QUIC_ERR_TRUNCATED;
        out[0] = (uint8_t)value;
        *out_written = 1u;
        return QUIC_OK;
    }
    if (value <= 16383u) {
        if (out_cap < 2u) return QUIC_ERR_TRUNCATED;
        out[0] = (uint8_t)(0x40u | ((value >> 8) & 0x3fu));
        out[1] = (uint8_t)(value & 0xffu);
        *out_written = 2u;
        return QUIC_OK;
    }
    if (value <= 1073741823u) {
        if (out_cap < 4u) return QUIC_ERR_TRUNCATED;
        out[0] = (uint8_t)(0x80u | ((value >> 24) & 0x3fu));
        out[1] = (uint8_t)((value >> 16) & 0xffu);
        out[2] = (uint8_t)((value >> 8) & 0xffu);
        out[3] = (uint8_t)(value & 0xffu);
        *out_written = 4u;
        return QUIC_OK;
    }
    if (out_cap < 8u) return QUIC_ERR_TRUNCATED;
    out[0] = (uint8_t)(0xc0u | ((value >> 56) & 0x3fu));
    out[1] = (uint8_t)((value >> 48) & 0xffu);
    out[2] = (uint8_t)((value >> 40) & 0xffu);
    out[3] = (uint8_t)((value >> 32) & 0xffu);
    out[4] = (uint8_t)((value >> 24) & 0xffu);
    out[5] = (uint8_t)((value >> 16) & 0xffu);
    out[6] = (uint8_t)((value >> 8) & 0xffu);
    out[7] = (uint8_t)(value & 0xffu);
    *out_written = 8u;
    return QUIC_OK;
}

quic_status_t quic_varint_decode(const uint8_t *buf, size_t len, uint64_t *out_val, size_t *out_consumed) {
    if (!buf || !out_val || !out_consumed || len == 0u) {
        return QUIC_ERR_TRUNCATED;
    }

    uint8_t prefix = (uint8_t)(buf[0] >> 6);
    size_t needed = (size_t)1u << prefix;
    uint64_t v = (uint64_t)(buf[0] & 0x3fu);

    /* VULNERABLE: missing check `len < needed` leads to heap-buffer-overflow read */
    for (size_t i = 1u; i < needed; ++i) {
        v = (v << 8) | (uint64_t)buf[i];
    }

    *out_val = v;
    *out_consumed = needed;
    return QUIC_OK;
}

quic_status_t quic_check_offset_bounds(uint64_t offset, uint64_t length, uint64_t max_limit) {
    /* VULNERABLE: unchecked uint64_t addition wraps around and bypasses max_limit */
    uint64_t end = offset + length;
    if (end > max_limit) {
        return QUIC_ERR_FLOW_LIMIT;
    }
    return QUIC_OK;
}
