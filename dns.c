#include "dns.h"

#include <string.h>

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)((p[0] << 8) | p[1]);
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

int dns_parse_header(const uint8_t *buf, size_t len, dns_header *h)
{
    uint16_t flags;

    if (len < DNS_HEADER_LEN)
        return -1;

    flags = rd16(buf + 2);
    h->id = rd16(buf);
    h->qr = (flags >> 15) & 1;
    h->opcode = (flags >> 11) & 0xF;
    h->rd = (flags >> 8) & 1;
    h->rcode = flags & 0xF;
    h->qdcount = rd16(buf + 4);
    h->ancount = rd16(buf + 6);
    h->nscount = rd16(buf + 8);
    h->arcount = rd16(buf + 10);
    return 0;
}

static int read_name(const uint8_t *buf, size_t len, size_t off, char *name, size_t *end)
{
    size_t pos = off;
    size_t n = 0;
    int jumped = 0;
    int hops = 0;

    for (;;) {
        unsigned label;

        if (pos >= len)
            return -1;
        label = buf[pos];

        if ((label & 0xC0) == 0xC0) {
            if (pos + 1 >= len || ++hops > 64)
                return -1;
            if (!jumped) {
                *end = pos + 2;
                jumped = 1;
            }
            pos = ((label & 0x3F) << 8) | buf[pos + 1];
        } else if (label == 0) {
            if (!jumped)
                *end = pos + 1;
            break;
        } else if ((label & 0xC0) == 0) {
            if (pos + 1 + label > len || n + label + 1 > DNS_MAX_NAME)
                return -1;
            if (n)
                name[n++] = '.';
            memcpy(name + n, buf + pos + 1, label);
            n += label;
            pos += 1 + label;
        } else {
            return -1;
        }
    }

    name[n] = '\0';
    return 0;
}

int dns_parse_question(const uint8_t *buf, size_t len, dns_question *q)
{
    size_t end;

    if (read_name(buf, len, DNS_HEADER_LEN, q->name, &end) < 0)
        return -1;
    if (end + 4 > len)
        return -1;

    q->type = rd16(buf + end);
    q->class_ = rd16(buf + end + 2);
    return 0;
}

int dns_name_valid(const char *name)
{
    size_t len = strlen(name);
    size_t label = 0;
    size_t i;

    if (len == 0 || len > DNS_MAX_NAME)
        return 0;

    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];

        if (c == '.') {
            if (label == 0)
                return 0;
            label = 0;
        } else {
            if (c <= ' ' || c >= 127 || label == 63)
                return 0;
            label++;
        }
    }
    return label != 0;
}

static int write_name(uint8_t *out, size_t out_size, size_t *pos, const char *name)
{
    const char *p = name;
    size_t total = 0;

    while (*p) {
        const char *dot = strchr(p, '.');
        size_t label = dot ? (size_t)(dot - p) : strlen(p);

        if (label == 0 || label > 63)
            return -1;
        total += 1 + label;
        if (total > DNS_MAX_NAME - 1 || *pos + 1 + label + 1 > out_size)
            return -1;

        out[(*pos)++] = (uint8_t)label;
        memcpy(out + *pos, p, label);
        *pos += label;
        p += label;
        if (*p == '.')
            p++;
    }

    if (*pos + 1 > out_size)
        return -1;
    out[(*pos)++] = 0;
    return 0;
}

int dns_build_response(uint8_t *out, size_t out_size, uint16_t id, unsigned opcode,
                       unsigned rd, unsigned rcode, const dns_question *q,
                       const uint8_t *ip, uint32_t ttl)
{
    size_t pos = DNS_HEADER_LEN;
    uint16_t flags;

    if (out_size < DNS_HEADER_LEN)
        return -1;

    /* QR=1, AA=1, RA=1 */
    flags = (uint16_t)(0x8000 | 0x0400 | 0x0080 | ((opcode & 0xF) << 11) |
                       ((rd & 1) << 8) | (rcode & 0xF));

    wr16(out, id);
    wr16(out + 2, flags);
    wr16(out + 4, 1);
    wr16(out + 6, ip ? 1 : 0);
    wr16(out + 8, 0);
    wr16(out + 10, 0);

    if (write_name(out, out_size, &pos, q->name) < 0 || pos + 4 > out_size)
        return -1;
    wr16(out + pos, q->type);
    wr16(out + pos + 2, q->class_);
    pos += 4;

    if (ip) {
        if (pos + 16 > out_size)
            return -1;
        out[pos] = 0xC0; /* pointer to the question name at offset 12 */
        out[pos + 1] = 0x0C;
        wr16(out + pos + 2, DNS_TYPE_A);
        wr16(out + pos + 4, DNS_CLASS_IN);
        wr32(out + pos + 6, ttl);
        wr16(out + pos + 10, 4);
        memcpy(out + pos + 12, ip, 4);
        pos += 16;
    }

    return (int)pos;
}
