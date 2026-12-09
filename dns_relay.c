#ifdef _WIN32
#define _WIN32_WINNT 0x0600
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "dns.h"

#ifdef _WIN32
typedef SOCKET sock_t;
typedef int addr_len_t;
#define SOCK_INVALID INVALID_SOCKET
#define close_sock closesocket
#else
typedef int sock_t;
typedef socklen_t addr_len_t;
#define SOCK_INVALID (-1)
#define close_sock close
#endif

#define MAX_PENDING 256
#define UPSTREAM_TIMEOUT_MS 5000
#define LOCAL_TTL 300

static int debug_level;
static const char *hosts_path = "dnsrelay.txt";
static const char *upstream_ip = "8.8.8.8";
static uint16_t listen_port = 53;
static uint16_t upstream_port = 53;

typedef struct {
    char name[DNS_MAX_NAME + 1];
    struct in_addr addr;
} host_entry;

static host_entry *hosts;
static size_t hosts_len;
static size_t hosts_cap;

typedef struct {
    int in_use;
    uint16_t client_id;
    uint16_t upstream_id;
    unsigned rd;
    int has_question;
    struct sockaddr_in client;
    dns_question question;
    uint64_t expire_ms;
} pending_query;

static pending_query pending[MAX_PENDING];

/* The C runtime on Windows does not honour line buffering, so flush explicitly. */
#define LOG(...)                                 \
    do {                                         \
        if (debug_level) {                       \
            printf(__VA_ARGS__);                 \
            fflush(stdout);                      \
        }                                        \
    } while (0)

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s [-d | -dd] [-f hosts_file] [-p port] [-P upstream_port]"
            " [upstream_ip] [hosts_file]\n"
            "  -d / -dd          debug level 1 / 2 (default 0: silent)\n"
            "  -f hosts_file     local name table (default dnsrelay.txt)\n"
            "  -p port           listen port (default 53)\n"
            "  -P upstream_port  upstream DNS port (default 53)\n"
            "  upstream_ip       upstream DNS server (default 8.8.8.8)\n",
            prog);
}

static int parse_port(const char *s, uint16_t *out)
{
    long v = strtol(s, NULL, 10);

    if (v < 1 || v > 65535)
        return -1;
    *out = (uint16_t)v;
    return 0;
}

static int parse_args(int argc, char **argv)
{
    int upstream_set = 0;
    int hosts_set = 0;
    int i;

    for (i = 1; i < argc; i++) {
        const char *a = argv[i];

        if (strcmp(a, "-d") == 0) {
            debug_level = 1;
        } else if (strcmp(a, "-dd") == 0) {
            debug_level = 2;
        } else if (strcmp(a, "-h") == 0) {
            usage(argv[0]);
            exit(0);
        } else if (strcmp(a, "-f") == 0) {
            if (++i >= argc) {
                fprintf(stderr, "-f: missing argument\n");
                return -1;
            }
            hosts_path = argv[i];
            hosts_set = 1;
        } else if (strcmp(a, "-p") == 0 || strcmp(a, "-P") == 0) {
            if (++i >= argc || parse_port(argv[i], a[1] == 'p' ? &listen_port : &upstream_port) < 0) {
                fprintf(stderr, "%s: expected a port number\n", a);
                return -1;
            }
        } else if (a[0] == '-') {
            fprintf(stderr, "unknown option %s\n", a);
            return -1;
        } else if (!upstream_set) {
            upstream_ip = a;
            upstream_set = 1;
        } else if (!hosts_set) {
            hosts_path = a;
            hosts_set = 1;
        } else {
            fprintf(stderr, "unexpected argument %s\n", a);
            return -1;
        }
    }
    return 0;
}

static void sock_perror(const char *msg)
{
#ifdef _WIN32
    fprintf(stderr, "%s: winsock error %d\n", msg, WSAGetLastError());
#else
    perror(msg);
#endif
}

static uint64_t now_ms(void)
{
#ifdef _WIN32
    return (uint64_t)GetTickCount64();
#else
    struct timeval tv;

    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000 + (uint64_t)(tv.tv_usec / 1000);
#endif
}

static const char *addr_port_str(const struct sockaddr_in *a, char *out, size_t size)
{
    char ip[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &a->sin_addr, ip, sizeof ip);
    snprintf(out, size, "%s:%u", ip, (unsigned)ntohs(a->sin_port));
    return out;
}

/* Names come from the network, so keep unprintable bytes out of the log. */
static const char *safe_name(const char *name)
{
    static char out[DNS_MAX_NAME + 1];
    size_t i;

    for (i = 0; name[i] && i < DNS_MAX_NAME; i++) {
        unsigned char c = (unsigned char)name[i];

        out[i] = (c > 0x20 && c < 0x7F) ? (char)c : '?';
    }
    out[i] = '\0';
    return out;
}

static void log_packet(const char *tag, const uint8_t *buf, size_t len)
{
    size_t i, j;

    if (debug_level < 2)
        return;

    printf("%s (%u bytes)\n", tag, (unsigned)len);
    for (i = 0; i < len; i += 16) {
        printf("  %04x ", (unsigned)i);
        for (j = 0; j < 16 && i + j < len; j++)
            printf("%02x ", buf[i + j]);
        printf("\n");
    }
    fflush(stdout);
}

static int hosts_add(const char *name, struct in_addr addr)
{
    if (hosts_len == hosts_cap) {
        size_t cap = hosts_cap ? hosts_cap * 2 : 64;
        host_entry *p = realloc(hosts, cap * sizeof *p);

        if (!p)
            return -1;
        hosts = p;
        hosts_cap = cap;
    }

    strcpy(hosts[hosts_len].name, name);
    hosts[hosts_len].addr = addr;
    hosts_len++;
    return 0;
}

static int hosts_load(const char *path)
{
    FILE *fp = fopen(path, "r");
    char line[1024];
    int lineno = 0;

    if (!fp) {
        fprintf(stderr, "cannot open %s\n", path);
        return -1;
    }

    while (fgets(line, sizeof line, fp)) {
        struct in_addr addr;
        char *hash;
        char *tok;

        lineno++;
        hash = strchr(line, '#');
        if (hash)
            *hash = '\0';

        tok = strtok(line, " \t\r\n");
        if (!tok)
            continue;
        if (inet_pton(AF_INET, tok, &addr) != 1) {
            fprintf(stderr, "%s:%d: invalid address '%s'\n", path, lineno, tok);
            continue;
        }

        while ((tok = strtok(NULL, " \t\r\n")) != NULL) {
            size_t n = strlen(tok);
            size_t i;

            while (n > 0 && tok[n - 1] == '.')
                tok[--n] = '\0';
            for (i = 0; i < n; i++)
                tok[i] = (char)tolower((unsigned char)tok[i]);

            if (!dns_name_valid(tok)) {
                fprintf(stderr, "%s:%d: invalid name '%s'\n", path, lineno, tok);
                continue;
            }
            if (hosts_add(tok, addr) < 0) {
                fprintf(stderr, "out of memory\n");
                fclose(fp);
                return -1;
            }
        }
    }

    fclose(fp);
    return 0;
}

static int name_equal(const char *a, const char *b)
{
    for (; *a && *b; a++, b++)
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
            return 0;
    return *a == *b;
}

static const host_entry *hosts_find(const char *name)
{
    size_t i;

    for (i = 0; i < hosts_len; i++)
        if (name_equal(hosts[i].name, name))
            return &hosts[i];
    return NULL;
}

static int pending_id_used(uint16_t id)
{
    int i;

    for (i = 0; i < MAX_PENDING; i++)
        if (pending[i].in_use && pending[i].upstream_id == id)
            return 1;
    return 0;
}

static void send_response(sock_t sock, const struct sockaddr_in *to, uint16_t id,
                          unsigned rd, unsigned rcode, const dns_question *q,
                          const uint8_t *ip)
{
    uint8_t out[DNS_BUF_SIZE];
    int n = dns_build_response(out, sizeof out, id, 0, rd, rcode, q, ip, LOCAL_TTL);

    if (n < 0)
        return;
    sendto(sock, (const char *)out, n, 0, (const struct sockaddr *)to, sizeof *to);
    log_packet("sent", out, (size_t)n);
}

static void handle_query(sock_t csock, sock_t usock, const struct sockaddr_in *upstream,
                         const struct sockaddr_in *from, uint8_t *buf, size_t len)
{
    dns_header h;
    dns_question q;
    pending_query *p;
    uint16_t id;
    char peer[64];
    int parsed;
    int slot = -1;
    int i;

    if (debug_level)
        addr_port_str(from, peer, sizeof peer);

    if (dns_parse_header(buf, len, &h) < 0 || h.qr) {
        LOG("[drop] unparsable packet from %s\n", peer);
        return;
    }

    parsed = h.qdcount == 1 && h.opcode == 0 && dns_parse_question(buf, len, &q) == 0;
    if (parsed)
        LOG("[query] %s id=0x%04x %s type=%u class=%u\n", peer, h.id, safe_name(q.name),
            (unsigned)q.type, (unsigned)q.class_);
    else
        LOG("[query] %s id=0x%04x (no usable question)\n", peer, h.id);
    log_packet("received", buf, len);

    if (parsed && q.class_ == DNS_CLASS_IN) {
        const host_entry *e = hosts_find(q.name);

        if (e && e->addr.s_addr == 0) {
            LOG("[local] %s -> NXDOMAIN\n", safe_name(q.name));
            send_response(csock, from, h.id, h.rd, DNS_RCODE_NXDOMAIN, &q, NULL);
            return;
        }
        if (e) {
            if (q.type == DNS_TYPE_A || q.type == DNS_TYPE_ANY) {
                char ip[INET_ADDRSTRLEN];

                inet_ntop(AF_INET, &e->addr, ip, sizeof ip);
                LOG("[local] %s -> %s\n", safe_name(q.name), ip);
                send_response(csock, from, h.id, h.rd, DNS_RCODE_NOERROR, &q,
                              (const uint8_t *)&e->addr);
            } else {
                LOG("[local] %s -> no A record\n", safe_name(q.name));
                send_response(csock, from, h.id, h.rd, DNS_RCODE_NOERROR, &q, NULL);
            }
            return;
        }
    }

    for (i = 0; i < MAX_PENDING; i++) {
        if (!pending[i].in_use) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        LOG("[drop] too many pending queries\n");
        if (parsed)
            send_response(csock, from, h.id, h.rd, DNS_RCODE_SERVFAIL, &q, NULL);
        return;
    }

    do {
        id = (uint16_t)rand();
    } while (pending_id_used(id));

    p = &pending[slot];
    memset(p, 0, sizeof *p);
    p->in_use = 1;
    p->client_id = h.id;
    p->upstream_id = id;
    p->rd = h.rd;
    p->has_question = parsed;
    p->client = *from;
    if (parsed)
        p->question = q;
    p->expire_ms = now_ms() + UPSTREAM_TIMEOUT_MS;

    buf[0] = (uint8_t)(id >> 8);
    buf[1] = (uint8_t)(id & 0xFF);
    sendto(usock, (const char *)buf, (int)len, 0, (const struct sockaddr *)upstream,
           sizeof *upstream);

    LOG("[relay] %s id=0x%04x->0x%04x to %s\n", parsed ? safe_name(q.name) : "(unparsed)",
        p->client_id, p->upstream_id, addr_port_str(upstream, peer, sizeof peer));
    log_packet("forwarded", buf, len);
}

static void handle_response(sock_t csock, const struct sockaddr_in *upstream,
                            const struct sockaddr_in *from, uint8_t *buf, size_t len)
{
    dns_header h;
    char src[64];
    char dst[64];
    int i;

    if (dns_parse_header(buf, len, &h) < 0 || !h.qr)
        return;
    if (from->sin_addr.s_addr != upstream->sin_addr.s_addr ||
        from->sin_port != upstream->sin_port)
        return;

    if (debug_level)
        addr_port_str(from, src, sizeof src);

    for (i = 0; i < MAX_PENDING; i++) {
        pending_query *p = &pending[i];

        if (!p->in_use || p->upstream_id != h.id)
            continue;

        LOG("[reply] %s id=0x%04x->0x%04x rcode=%u answers=%u to %s\n", src, p->upstream_id,
            p->client_id, h.rcode, (unsigned)h.ancount, addr_port_str(&p->client, dst, sizeof dst));

        buf[0] = (uint8_t)(p->client_id >> 8);
        buf[1] = (uint8_t)(p->client_id & 0xFF);
        sendto(csock, (const char *)buf, (int)len, 0, (const struct sockaddr *)&p->client,
               sizeof p->client);
        log_packet("relayed", buf, len);
        p->in_use = 0;
        return;
    }

    LOG("[drop] unmatched response id=0x%04x from %s\n", h.id, src);
}

static void expire_pending(sock_t csock)
{
    uint64_t now = now_ms();
    char peer[64];
    int i;

    for (i = 0; i < MAX_PENDING; i++) {
        pending_query *p = &pending[i];

        if (!p->in_use || p->expire_ms > now)
            continue;
        LOG("[timeout] %s id=0x%04x to %s\n", safe_name(p->question.name), p->client_id,
            addr_port_str(&p->client, peer, sizeof peer));
        if (p->has_question)
            send_response(csock, &p->client, p->client_id, p->rd, DNS_RCODE_SERVFAIL,
                          &p->question, NULL);
        p->in_use = 0;
    }
}

static long next_timeout_ms(void)
{
    uint64_t now = now_ms();
    long wait = 1000;
    int i;

    for (i = 0; i < MAX_PENDING; i++) {
        uint64_t left;

        if (!pending[i].in_use)
            continue;
        if (pending[i].expire_ms <= now)
            return 0;
        left = pending[i].expire_ms - now;
        if ((long)left < wait)
            wait = (long)left;
    }
    return wait;
}

static sock_t udp_socket(void)
{
    sock_t s = socket(AF_INET, SOCK_DGRAM, 0);

    if (s == SOCK_INVALID)
        sock_perror("socket");
    return s;
}

int main(int argc, char **argv)
{
    struct sockaddr_in bind_addr, upstream_addr, from;
    sock_t csock, usock;
    uint8_t buf[DNS_BUF_SIZE];

    if (parse_args(argc, argv) < 0) {
        usage(argv[0]);
        return 1;
    }

#ifdef _WIN32
    {
        WSADATA wsa;

        if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
            fprintf(stderr, "WSAStartup failed\n");
            return 1;
        }
    }
#endif

    if (hosts_load(hosts_path) < 0)
        return 1;

    memset(&upstream_addr, 0, sizeof upstream_addr);
    upstream_addr.sin_family = AF_INET;
    upstream_addr.sin_port = htons(upstream_port);
    if (inet_pton(AF_INET, upstream_ip, &upstream_addr.sin_addr) != 1) {
        fprintf(stderr, "invalid upstream address '%s'\n", upstream_ip);
        return 1;
    }

    csock = udp_socket();
    usock = udp_socket();
    if (csock == SOCK_INVALID || usock == SOCK_INVALID)
        return 1;

    memset(&bind_addr, 0, sizeof bind_addr);
    bind_addr.sin_family = AF_INET;
    bind_addr.sin_addr.s_addr = htonl(INADDR_ANY);
    bind_addr.sin_port = htons(listen_port);

#ifndef _WIN32
    {
        int on = 1;

        setsockopt(csock, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    }
#endif

    if (bind(csock, (struct sockaddr *)&bind_addr, sizeof bind_addr) < 0) {
        sock_perror("bind");
        return 1;
    }

    bind_addr.sin_port = 0; /* the upstream socket takes an ephemeral port */
    if (bind(usock, (struct sockaddr *)&bind_addr, sizeof bind_addr) < 0) {
        sock_perror("bind");
        return 1;
    }

    srand((unsigned)time(NULL));

    LOG("dns_relay: listening on 0.0.0.0:%u, upstream %s:%u, %u local names\n",
        (unsigned)listen_port, upstream_ip, (unsigned)upstream_port, (unsigned)hosts_len);

    for (;;) {
        fd_set rfds;
        struct timeval tv;
        long wait = next_timeout_ms();
        int n;

        FD_ZERO(&rfds);
        FD_SET(csock, &rfds);
        FD_SET(usock, &rfds);
        tv.tv_sec = wait / 1000;
        tv.tv_usec = (wait % 1000) * 1000;

#ifdef _WIN32
        n = select(0, &rfds, NULL, NULL, &tv);
#else
        n = select((int)(csock > usock ? csock : usock) + 1, &rfds, NULL, NULL, &tv);
#endif
        if (n < 0) {
#ifdef _WIN32
            if (WSAGetLastError() == WSAEINTR)
                continue;
#else
            if (errno == EINTR)
                continue;
#endif
            sock_perror("select");
            break;
        }

        if (FD_ISSET(csock, &rfds)) {
            addr_len_t from_len = sizeof from;
            int r = recvfrom(csock, (char *)buf, sizeof buf, 0, (struct sockaddr *)&from,
                             &from_len);

            if (r > 0 && (size_t)r < sizeof buf)
                handle_query(csock, usock, &upstream_addr, &from, buf, (size_t)r);
        }
        if (FD_ISSET(usock, &rfds)) {
            addr_len_t from_len = sizeof from;
            int r = recvfrom(usock, (char *)buf, sizeof buf, 0, (struct sockaddr *)&from,
                             &from_len);

            if (r > 0 && (size_t)r < sizeof buf)
                handle_response(csock, &upstream_addr, &from, buf, (size_t)r);
        }

        expire_pending(csock);
    }

    close_sock(csock);
    close_sock(usock);
#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
