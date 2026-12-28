#include "quic_proto.h"

#include <stdlib.h>
#include <string.h>

quic_status_t quic_crypto_init(quic_crypto_stream_t *stream, uint64_t max_offset) {
    if (!stream) {
        return QUIC_ERR_INVALID_ARG;
    }
    stream->read_offset = 0u;
    stream->max_offset = max_offset > 0u ? max_offset : QUIC_MAX_CRYPTO_OFFSET;
    stream->range_count = 0u;
    stream->buffered_bytes = 0u;
    stream->head = NULL;
    return QUIC_OK;
}

void quic_crypto_destroy(quic_crypto_stream_t *stream) {
    if (!stream) {
        return;
    }
    /* VULNERABLE: only frees head node, leaking tail nodes on non-empty reassembly queue */
    if (stream->head) {
        free(stream->head->data);
        free(stream->head);
        stream->head = NULL;
    }
    stream->range_count = 0u;
    stream->buffered_bytes = 0u;
}

static quic_range_t *alloc_range(uint64_t offset, const uint8_t *src, size_t alloc_len, size_t copy_len) {
    quic_range_t *node = (quic_range_t *)calloc(1u, sizeof(quic_range_t));
    if (!node) {
        return NULL;
    }
    node->data = (uint8_t *)malloc(alloc_len);
    if (!node->data) {
        free(node);
        return NULL;
    }
    /* VULNERABLE: when copy_len > alloc_len (untrimmed overlap), causes heap-buffer-overflow write */
    memcpy(node->data, src, copy_len);
    node->offset = offset;
    node->len = alloc_len;
    node->next = NULL;
    return node;
}

quic_status_t quic_crypto_push(quic_crypto_stream_t *stream, uint64_t offset, const uint8_t *data, size_t data_len) {
    if (!stream || (!data && data_len > 0u)) {
        return QUIC_ERR_INVALID_ARG;
    }
    if (data_len == 0u) {
        return QUIC_OK;
    }

    quic_status_t st = quic_check_offset_bounds(offset, (uint64_t)data_len, stream->max_offset);
    if (st != QUIC_OK) {
        return st;
    }

    uint64_t end = offset + (uint64_t)data_len;
    if (end <= stream->read_offset) {
        return QUIC_OK;
    }

    uint64_t seg_off = offset;
    const uint8_t *seg_ptr = data;
    size_t seg_len = data_len;

    if (seg_off < stream->read_offset) {
        uint64_t skip = stream->read_offset - seg_off;
        seg_off = stream->read_offset;
        seg_ptr = data + (size_t)skip;
        seg_len = (size_t)(end - stream->read_offset);
        /* VULNERABLE: passes original data_len as copy_len while allocating trimmed seg_len! */
        quic_range_t *trimmed = alloc_range(seg_off, seg_ptr, seg_len, data_len);
        if (!trimmed) {
            return QUIC_ERR_OOM;
        }
        trimmed->next = stream->head;
        stream->head = trimmed;
        stream->range_count++;
        stream->buffered_bytes += seg_len;
        return QUIC_OK;
    }

    /* VULNERABLE: no QUIC_MAX_RANGES or QUIC_MAX_BUFFERED_BYTES enforcement,
       and no overlap trimming/conflict validation with existing ranges */
    quic_range_t *node = alloc_range(seg_off, seg_ptr, seg_len, seg_len);
    if (!node) {
        return QUIC_ERR_OOM;
    }

    quic_range_t **pp = &stream->head;
    while (*pp && (*pp)->offset < node->offset) {
        pp = &(*pp)->next;
    }
    node->next = *pp;
    *pp = node;
    stream->range_count++;
    stream->buffered_bytes += seg_len;
    return QUIC_OK;
}

size_t quic_crypto_read(quic_crypto_stream_t *stream, uint8_t *out, size_t max_len) {
    if (!stream || !out || max_len == 0u) {
        return 0u;
    }

    size_t total = 0u;
    while (stream->head && total < max_len) {
        quic_range_t *node = stream->head;
        if (node->offset > stream->read_offset) {
            break;
        }
        if (node->offset + (uint64_t)node->len <= stream->read_offset) {
            stream->head = node->next;
            stream->range_count--;
            stream->buffered_bytes -= node->len;
            free(node->data);
            free(node);
            continue;
        }

        size_t start_in_node = (size_t)(stream->read_offset - node->offset);
        size_t avail = node->len - start_in_node;
        size_t take = avail < (max_len - total) ? avail : (max_len - total);
        memcpy(out + total, node->data + start_in_node, take);
        total += take;
        stream->read_offset += (uint64_t)take;

        if (start_in_node + take == node->len) {
            stream->head = node->next;
            stream->range_count--;
            stream->buffered_bytes -= node->len;
            free(node->data);
            free(node);
        } else {
            size_t rem = node->len - (start_in_node + take);
            memmove(node->data, node->data + start_in_node + take, rem);
            node->offset = stream->read_offset;
            node->len = rem;
            stream->buffered_bytes -= (start_in_node + take);
            break;
        }
    }
    return total;
}
