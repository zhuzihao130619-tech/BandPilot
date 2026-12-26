/*
 * BandPilot QMI helper (clean-room implementation).
 *
 * Sends one QMI request over QRTR (AF_QIPCRTR) to a modem service and
 * prints the response TLV payload as hex on stdout.
 *
 * Protocol facts (message/TLV IDs, QRTR lookup) are from public
 * documentation: libqmi-glib reference (freedesktop.org), the Linux
 * kernel QRTR interface, and the qcom-band-menu README's protocol
 * description. No third-party source code was copied.
 *
 * Usage:
 *   qmi_helper <service> <sim|-1> <msgid_hex> <tlv_hex>
 *     service : QMI service id (3 = NAS, 2 = DMS, 1 = WDS)
 *     sim     : 0/1 to bind NAS subscription first, -1 = no bind
 *     msgid   : QMI message id, hex (e.g. 0034)
 *     tlv_hex : request TLV payload hex, "-" for empty
 *   qmi_helper seq <service> <sim|-1> <msgid:tlvhex,msgid:tlvhex,...>
 *     Runs several requests on the SAME socket/client (WDS bind-mux /
 *     set-ip-family state is per-client, so init + read must share one
 *     client). Output one "STEP <i> OK <hex>" / "STEP <i> ERR <reason>"
 *     line per request, in order.
 * Output: "OK <response_tlv_hex>" or "ERR <reason>", exit 0/1.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef AF_QIPCRTR
#define AF_QIPCRTR 42
#endif
#define QRTR_PORT_CTRL 0xfffffffeu
#define QRTR_TYPE_NEW_SERVER 4
#define QRTR_TYPE_NEW_LOOKUP 10
#define QRTR_TYPE_DEL_LOOKUP 11

struct sockaddr_qrtr {
    sa_family_t sq_family;
    uint32_t sq_node;
    uint32_t sq_port;
};

struct qrtr_ctrl_pkt {
    uint32_t cmd;
    union {
        struct {
            uint32_t service;
            uint32_t instance;
            uint32_t node;
            uint32_t port;
        } server;
        struct {
            uint32_t node;
            uint32_t port;
        } client;
    };
} __attribute__((packed));

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_hex(const char *s, uint8_t *out, int cap) {
    if (strcmp(s, "-") == 0) return 0;
    size_t n = strlen(s);
    if (n % 2 != 0 || (int)(n / 2) > cap) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        int hi = hexval(s[2 * i]), lo = hexval(s[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return (int)(n / 2);
}

static int send_to(int fd, uint32_t node, uint32_t port, const void *buf, size_t len) {
    struct sockaddr_qrtr sq;
    memset(&sq, 0, sizeof(sq));
    sq.sq_family = AF_QIPCRTR;
    sq.sq_node = node;
    sq.sq_port = port;
    return sendto(fd, buf, len, 0, (struct sockaddr *)&sq, sizeof(sq)) == (ssize_t)len ? 0 : -1;
}

/* Discover service (version 1, instance 0); returns 0 and fills node/port. */
static int discover(int fd, uint32_t service, uint32_t *node, uint32_t *port) {
    struct sockaddr_qrtr local;
    socklen_t sl = sizeof(local);
    memset(&local, 0, sizeof(local));
    if (getsockname(fd, (struct sockaddr *)&local, &sl) != 0) return -1;

    struct qrtr_ctrl_pkt pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.cmd = QRTR_TYPE_NEW_LOOKUP;
    pkt.server.service = service;
    pkt.server.instance = 1; /* version 1, instance 0 */
    if (send_to(fd, local.sq_node, QRTR_PORT_CTRL, &pkt, sizeof(pkt)) != 0) return -1;

    int found = -1;
    for (int i = 0; i < 64; i++) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        if (poll(&pfd, 1, 3000) <= 0) break;
        struct qrtr_ctrl_pkt in;
        struct sockaddr_qrtr from;
        socklen_t fl = sizeof(from);
        ssize_t r = recvfrom(fd, &in, sizeof(in), 0, (struct sockaddr *)&from, &fl);
        if (r < (ssize_t)sizeof(in) || from.sq_port != QRTR_PORT_CTRL) continue;
        if (in.cmd == QRTR_TYPE_NEW_SERVER && in.server.service == service) {
            if (in.server.node == 0 && in.server.port == 0) break; /* end marker */
            *node = in.server.node;
            *port = in.server.port;
            found = 0;
            break;
        }
    }
    memset(&pkt, 0, sizeof(pkt));
    pkt.cmd = QRTR_TYPE_DEL_LOOKUP;
    pkt.server.service = service;
    pkt.server.instance = 1;
    pkt.server.node = local.sq_node;
    pkt.server.port = local.sq_port;
    send_to(fd, local.sq_node, QRTR_PORT_CTRL, &pkt, sizeof(pkt));
    return found;
}

static uint16_t txn_counter = 1;

/* Send one QMI request, wait for matching response; returns TLV len or -1. */
static int qmi_request(int fd, uint32_t node, uint32_t port, uint16_t msgid,
                       const uint8_t *tlv, int tlv_len, uint8_t *resp, int resp_cap) {
    uint8_t buf[7 + 1024];
    if (tlv_len > 1024) return -1;
    uint16_t txn = txn_counter++;
    buf[0] = 0x00; /* request */
    buf[1] = txn & 0xff;
    buf[2] = (txn >> 8) & 0xff;
    buf[3] = msgid & 0xff;
    buf[4] = (msgid >> 8) & 0xff;
    buf[5] = tlv_len & 0xff;
    buf[6] = (tlv_len >> 8) & 0xff;
    if (tlv_len > 0) memcpy(buf + 7, tlv, tlv_len);
    if (send_to(fd, node, port, buf, 7 + tlv_len) != 0) return -1;

    for (int i = 0; i < 32; i++) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        if (poll(&pfd, 1, 5000) <= 0) return -1;
        uint8_t in[4096];
        struct sockaddr_qrtr from;
        socklen_t fl = sizeof(from);
        ssize_t r = recvfrom(fd, in, sizeof(in), 0, (struct sockaddr *)&from, &fl);
        if (r < 7) continue;
        if (from.sq_port == QRTR_PORT_CTRL) continue; /* control noise */
        if (in[0] != 0x02) continue;                  /* not a response */
        uint16_t rtxn = in[1] | (in[2] << 8);
        uint16_t rmsg = in[3] | (in[4] << 8);
        if (rtxn != txn || rmsg != msgid) continue;
        int plen = in[5] | (in[6] << 8);
        if (plen > r - 7) plen = (int)(r - 7);
        if (plen > resp_cap) plen = resp_cap;
        memcpy(resp, in + 7, plen);
        return plen;
    }
    return -1;
}

int main(int argc, char **argv) {
    int seq = argc == 5 && strcmp(argv[1], "seq") == 0;
    if (argc != 5) {
        printf("ERR usage\n");
        return 1;
    }
    uint32_t service = (uint32_t)strtoul(argv[seq ? 2 : 1], NULL, 0);
    int sim = atoi(argv[seq ? 3 : 2]);

    int fd = socket(AF_QIPCRTR, SOCK_DGRAM, 0);
    if (fd < 0) {
        printf("ERR socket %s\n", strerror(errno));
        return 1;
    }
    uint32_t node = 0, port = 0;
    if (discover(fd, service, &node, &port) != 0) {
        printf("ERR service-not-found\n");
        close(fd);
        return 1;
    }
    uint8_t resp[2048];
    if (sim >= 0) {
        /* NAS bind subscription (0x0045), TLV 0x01 = subscription index. */
        uint8_t bind_tlv[7] = { 0x01, 0x04, 0x00, (uint8_t)sim, 0, 0, 0 };
        int bl = qmi_request(fd, node, port, 0x0045, bind_tlv, sizeof(bind_tlv), resp, sizeof(resp));
        if (bl < 0) {
            printf("ERR bind-timeout\n");
            close(fd);
            return 1;
        }
    }

    if (!seq) {
        uint16_t msgid = (uint16_t)strtoul(argv[3], NULL, 16);
        uint8_t tlv[1024];
        int tlv_len = parse_hex(argv[4], tlv, sizeof(tlv));
        if (tlv_len < 0) {
            printf("ERR bad-tlv\n");
            close(fd);
            return 1;
        }
        int rl = qmi_request(fd, node, port, msgid, tlv, tlv_len, resp, sizeof(resp));
        close(fd);
        if (rl < 0) {
            printf("ERR timeout\n");
            return 1;
        }
        printf("OK ");
        for (int i = 0; i < rl; i++) printf("%02x", resp[i]);
        printf("\n");
        return 0;
    }

    /* seq mode: comma-separated msgid:tlvhex steps on this one client. */
    char *spec = argv[4];
    int step = 0;
    char *save = NULL;
    for (char *tok = strtok_r(spec, ",", &save); tok; tok = strtok_r(NULL, ",", &save), step++) {
        char *colon = strchr(tok, ':');
        if (!colon) {
            printf("STEP %d ERR bad-spec\n", step);
            continue;
        }
        *colon = '\0';
        uint16_t msgid = (uint16_t)strtoul(tok, NULL, 16);
        uint8_t tlv[1024];
        int tlv_len = parse_hex(colon + 1, tlv, sizeof(tlv));
        if (tlv_len < 0) {
            printf("STEP %d ERR bad-tlv\n", step);
            continue;
        }
        int rl = qmi_request(fd, node, port, msgid, tlv, tlv_len, resp, sizeof(resp));
        if (rl < 0) {
            printf("STEP %d ERR timeout\n", step);
            continue;
        }
        printf("STEP %d OK ", step);
        for (int i = 0; i < rl; i++) printf("%02x", resp[i]);
        printf("\n");
        fflush(stdout);
    }
    close(fd);
    return 0;
}
