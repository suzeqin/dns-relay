#ifndef DNS_H
#define DNS_H

#include <stddef.h>
#include <stdint.h>

#define DNS_MAX_NAME 255
#define DNS_BUF_SIZE 4096

#define DNS_TYPE_A 1
#define DNS_TYPE_ANY 255
#define DNS_CLASS_IN 1

#define DNS_RCODE_NOERROR 0
#define DNS_RCODE_SERVFAIL 2
#define DNS_RCODE_NXDOMAIN 3

#define DNS_HEADER_LEN 12

typedef struct {
    uint16_t id;
    unsigned qr;
    unsigned opcode;
    unsigned rd;
    unsigned rcode;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
} dns_header;

typedef struct {
    char name[DNS_MAX_NAME + 1]; /* dotted, no trailing dot, original case */
    uint16_t type;
    uint16_t class_;
} dns_question;

int dns_parse_header(const uint8_t *buf, size_t len, dns_header *h);

/* Parses the first question, which must start right after the header. */
int dns_parse_question(const uint8_t *buf, size_t len, dns_question *q);

/* Builds a reply for `q`; `ip` (4 bytes, network order) adds an A record. */
int dns_build_response(uint8_t *out, size_t out_size, uint16_t id, unsigned opcode,
                       unsigned rd, unsigned rcode, const dns_question *q,
                       const uint8_t *ip, uint32_t ttl);

int dns_name_valid(const char *name);

#endif
