#include "derp.h"

#include <string.h>

#include <bearssl.h>
#include "crypto.h"
#include "wireguard-platform.h"
#include "nacl_box.h"

#include "derp_roots.h"

#define FRAME_HEADER_SIZE 5
#define KEY_SIZE          32
#define NONCE_SIZE        24
#define BOX_TAG_SIZE      16
#define PACKET_SIZE       (TAILSCALE_MTU + 32)
#define BODY_SIZE         (KEY_SIZE + PACKET_SIZE)
#define MAX_FRAME_SIZE    (64 * 1024 + KEY_SIZE)
#define NETWORK_IDLE_MS   8000

enum
{
    FRAME_SERVER_KEY = 1,
    FRAME_CLIENT_INFO = 2,
    FRAME_SERVER_INFO = 3,
    FRAME_SEND_PACKET = 4,
    FRAME_RECV_PACKET = 5,
    FRAME_PING = 0x12,
    FRAME_PONG = 0x13,
    FRAME_RESTARTING = 0x15,
};

typedef enum
{
    DERP_CLOSED,
    DERP_CONNECTING,
    DERP_HTTP,
    DERP_GREETING,
    DERP_AUTHENTICATING,
    DERP_ACTIVE,
} DerpState;

static struct
{
    br_ssl_client_context tls;
    br_x509_minimal_context x509;
    const TailscalePeer *config;
    uint8_t tls_in[BR_SSL_BUFSIZE_INPUT];
    uint8_t tls_out[2048];
    uint8_t node_public[KEY_SIZE];
    uint8_t shared[KEY_SIZE];
    uint8_t header[FRAME_HEADER_SIZE];
    uint8_t body[BODY_SIZE];
    uint8_t output[FRAME_HEADER_SIZE + BODY_SIZE];
    uint8_t ping[8];
    unsigned int header_used, body_used, body_size;
    unsigned int output_used, output_size;
    unsigned int packet_size;
    unsigned int relay_index;
    bool pong_pending;
    int socket;
    uint32_t deadline;
    DerpState state;
} derp;

static void reset_network_deadline(void)
{
    derp.deadline = wireguard_sys_now() + NETWORK_IDLE_MS;
}

static bool start_next_relay(void)
{
    while (derp.relay_index < TAILSCALE_RELAY_COUNT) {
        const TailscaleRelay *relay = &derp.config->relays[derp.relay_index++];
        if (relay->port != 0 && relay->ipv4[0] != 0 && derp_tcp_start(relay)) {
            derp.state = DERP_CONNECTING;
            reset_network_deadline();
            return true;
        }
    }
    return false;
}

bool derp_start(const TailscalePeer *config, const uint8_t node_public[32])
{
    derp_stop();
    derp.config = config;
    memcpy(derp.node_public, node_public, KEY_SIZE);
    return start_next_relay();
}

void derp_stop(void)
{
    if (derp.state == DERP_CONNECTING)
        derp_tcp_cancel();
    else if (derp.state != DERP_CLOSED)
        derp_tcp_close(derp.socket);
    crypto_zero(&derp, sizeof(derp));
}

static bool start_tls(void)
{
    static const uint16_t suites[] = {
        BR_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        BR_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    };
    const TailscaleRelay *relay = &derp.config->relays[derp.relay_index - 1];
    br_ssl_engine_context *engine = &derp.tls.eng;
    br_ssl_client_zero(&derp.tls);
    br_ssl_engine_set_versions(engine, BR_TLS12, BR_TLS12);
    br_ssl_engine_set_suites(engine, suites, sizeof(suites) / sizeof(suites[0]));
    br_ssl_engine_set_default_ecdsa(engine);
    br_ssl_engine_set_default_rsavrfy(engine);
    br_ssl_engine_set_hash(engine, br_sha256_ID, &br_sha256_vtable);
    br_ssl_engine_set_hash(engine, br_sha384_ID, &br_sha384_vtable);
    br_ssl_engine_set_prf_sha256(engine, &br_tls12_sha256_prf);
    br_ssl_engine_set_default_chapol(engine);

    br_x509_minimal_init(&derp.x509, &br_sha256_vtable, derp_roots, sizeof(derp_roots) / sizeof(derp_roots[0]));
    br_x509_minimal_set_hash(&derp.x509, br_sha256_ID, &br_sha256_vtable);
    br_x509_minimal_set_hash(&derp.x509, br_sha384_ID, &br_sha384_vtable);
    br_x509_minimal_set_hash(&derp.x509, br_sha512_ID, &br_sha512_vtable);
    br_x509_minimal_set_rsa(&derp.x509, br_ssl_engine_get_rsavrfy(engine));
    br_x509_minimal_set_ecdsa(&derp.x509, br_ssl_engine_get_ec(engine), br_ssl_engine_get_ecdsa(engine));
    // BearSSL counts days from year zero. The PS2 supplies UTC as Unix seconds.
    uint32_t now = derp.config->unix_time;
    br_x509_minimal_set_time(&derp.x509, 719528u + now / 86400u, now % 86400u);
    br_ssl_engine_set_x509(engine, &derp.x509.vtable);

    br_ssl_engine_set_buffers_bidi(engine, derp.tls_in, sizeof(derp.tls_in), derp.tls_out, sizeof(derp.tls_out));
    uint8_t entropy[32];
    wireguard_random_bytes(entropy, sizeof(entropy));
    br_ssl_engine_inject_entropy(engine, entropy, sizeof(entropy));
    crypto_zero(entropy, sizeof(entropy));
    if (!br_ssl_client_reset(&derp.tls, relay->certificate, 0))
        return false;

    static const char prefix[] = "GET /derp HTTP/1.1\r\nHost: ";
    static const char suffix[] = "\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n";
    size_t host_length = strlen(relay->host);
    memcpy(derp.output, prefix, sizeof(prefix) - 1);
    memcpy(derp.output + sizeof(prefix) - 1, relay->host, host_length);
    memcpy(derp.output + sizeof(prefix) - 1 + host_length, suffix, sizeof(suffix) - 1);
    derp.output_size = sizeof(prefix) + host_length + sizeof(suffix) - 2;
    derp.state = DERP_HTTP;
    reset_network_deadline();
    return true;
}

static uint8_t *begin_frame(uint8_t type, unsigned int length)
{
    derp.output[0] = type;
    derp.output[1] = length >> 24;
    derp.output[2] = length >> 16;
    derp.output[3] = length >> 8;
    derp.output[4] = length;
    derp.output_size = FRAME_HEADER_SIZE + length;
    return derp.output + FRAME_HEADER_SIZE;
}

static bool frame_received(uint8_t type, unsigned int length)
{
    if (derp.state == DERP_GREETING) {
        static const uint8_t magic[8] = {'D', 'E', 'R', 'P', 0xf0, 0x9f, 0x94, 0x91};
        if (type != FRAME_SERVER_KEY || length < 40 || length > 1024 ||
            memcmp(derp.body, magic, sizeof(magic)) != 0 || derp.output_size != 0)
            return false;
        uint8_t relay_key[KEY_SIZE] __attribute__((aligned(4)));
        memcpy(relay_key, derp.body + sizeof(magic), sizeof(relay_key));
        nacl_box_beforenm(derp.shared, relay_key, derp.config->node_private);
        static const uint8_t info[] = "{\"version\":2,\"CanAckPings\":true}";
        uint8_t *body = begin_frame(FRAME_CLIENT_INFO, KEY_SIZE + NONCE_SIZE + BOX_TAG_SIZE + sizeof(info) - 1);
        memcpy(body, derp.node_public, KEY_SIZE);
        uint8_t *nonce = body + KEY_SIZE;
        wireguard_random_bytes(nonce, NONCE_SIZE);
        nacl_box_afternm(nonce + NONCE_SIZE, info, sizeof(info) - 1, nonce, derp.shared);
        derp.state = DERP_AUTHENTICATING;
        return true;
    }
    if (derp.state == DERP_AUTHENTICATING) {
        if (type != FRAME_SERVER_INFO || length <= NONCE_SIZE + BOX_TAG_SIZE || length > sizeof(derp.body) ||
            nacl_box_open_afternm(derp.body + NONCE_SIZE + BOX_TAG_SIZE, derp.body + NONCE_SIZE,
                                length - NONCE_SIZE, derp.body, derp.shared) != 0)
            return false;
        crypto_zero(derp.shared, sizeof(derp.shared));
        derp.state = DERP_ACTIVE;
        return true;
    }
    if (type == FRAME_RESTARTING)
        return false;
    if (type == FRAME_PING && length == sizeof(derp.ping)) {
        memcpy(derp.ping, derp.body, length);
        derp.pong_pending = true;
    }
    if (type == FRAME_RECV_PACKET && length > KEY_SIZE && length <= sizeof(derp.body) &&
        memcmp(derp.body, derp.config->peer_public, KEY_SIZE) == 0)
        derp.packet_size = length - KEY_SIZE;
    return true;
}

// Record boundaries have no relationship to the HTTP header or DERP frames.
static bool receive_application(const uint8_t *input, size_t length, size_t *used)
{
    while (*used < length && derp.packet_size == 0 && !derp.pong_pending) {
        if (derp.state == DERP_HTTP) {
            if (derp.body_used == sizeof(derp.body))
                return false;
            derp.body[derp.body_used++] = input[(*used)++];
            if (derp.body_used < 4 || memcmp(derp.body + derp.body_used - 4, "\r\n\r\n", 4) != 0)
                continue;
            if (memcmp(derp.body, "HTTP/1.1 101 ", 13) != 0)
                return false;
            derp.body_used = 0;
            derp.state = DERP_GREETING;
            continue;
        }

        if (derp.header_used < FRAME_HEADER_SIZE) {
            derp.header[derp.header_used++] = input[(*used)++];
            if (derp.header_used < FRAME_HEADER_SIZE)
                continue;
            derp.body_size = ((uint32_t)derp.header[1] << 24) | ((uint32_t)derp.header[2] << 16) |
                             ((uint32_t)derp.header[3] << 8) | derp.header[4];
            if (derp.body_size > MAX_FRAME_SIZE)
                return false;
        }
        size_t count = derp.body_size - derp.body_used;
        if (count > length - *used)
            count = length - *used;
        if (derp.body_size <= sizeof(derp.body))
            memcpy(derp.body + derp.body_used, input + *used, count);
        *used += count;
        derp.body_used += count;
        if (derp.body_used == derp.body_size) {
            if (!frame_received(derp.header[0], derp.body_size))
                return false;
            derp.header_used = derp.body_used = 0;
        }
    }
    return true;
}

static bool poll_tls(void)
{
    br_ssl_engine_context *engine = &derp.tls.eng;
    for (unsigned int i = 0; i < 8; i++) {
        unsigned int state = br_ssl_engine_current_state(engine);
        size_t length;
        unsigned char *buffer;
        if (state == BR_SSL_CLOSED)
            return false;
        if (state & BR_SSL_SENDREC) {
            buffer = br_ssl_engine_sendrec_buf(engine, &length);
            int sent = derp_tcp_write(derp.socket, buffer, length);
            if (sent == -2)
                return true;
            if (sent <= 0)
                return false;
            br_ssl_engine_sendrec_ack(engine, sent);
            reset_network_deadline();
        } else if ((state & BR_SSL_SENDAPP) && derp.output_size != 0) {
            buffer = br_ssl_engine_sendapp_buf(engine, &length);
            size_t pending = derp.output_size - derp.output_used;
            if (length > pending)
                length = pending;
            memcpy(buffer, derp.output + derp.output_used, length);
            br_ssl_engine_sendapp_ack(engine, length);
            derp.output_used += length;
            if (derp.output_used == derp.output_size) {
                br_ssl_engine_flush(engine, 0);
                derp.output_size = derp.output_used = 0;
            }
        } else if ((state & BR_SSL_RECVAPP) && derp.packet_size == 0 && !derp.pong_pending) {
            size_t used = 0;
            buffer = br_ssl_engine_recvapp_buf(engine, &length);
            if (!receive_application(buffer, length, &used))
                return false;
            if (used != 0)
                br_ssl_engine_recvapp_ack(engine, used);
        } else if (state & BR_SSL_RECVREC) {
            buffer = br_ssl_engine_recvrec_buf(engine, &length);
            int received = derp_tcp_read(derp.socket, buffer, length);
            if (received == -2)
                return true;
            if (received <= 0)
                return false;
            br_ssl_engine_recvrec_ack(engine, received);
            // Certificate verification runs here and can exceed the network
            // idle timeout on the IOP. Start counting after BearSSL returns.
            reset_network_deadline();
        } else {
            break;
        }
    }
    return true;
}

bool derp_poll(void)
{
    if (derp.state == DERP_CLOSED)
        return false;

    if (derp.state == DERP_CONNECTING) {
        int socket = derp_tcp_connect();
        if (socket >= 0) {
            derp.socket = socket;
            // The socket is ours even if TLS initialization fails.
            derp.state = DERP_HTTP;
            if (start_tls())
                return true;
        } else if (socket == -2 && (int32_t)(wireguard_sys_now() - derp.deadline) < 0) {
            return true;
        }
    } else if ((derp.state == DERP_ACTIVE || (int32_t)(wireguard_sys_now() - derp.deadline) < 0) && poll_tls()) {
        if (derp.pong_pending && derp.output_size == 0) {
            memcpy(begin_frame(FRAME_PONG, sizeof(derp.ping)), derp.ping, sizeof(derp.ping));
            derp.pong_pending = false;
        }
        return true;
    }

    const TailscalePeer *config = derp.config;
    uint8_t node_public[KEY_SIZE];
    memcpy(node_public, derp.node_public, sizeof(node_public));
    unsigned int next = derp.relay_index;
    derp_stop();
    derp.config = config;
    memcpy(derp.node_public, node_public, sizeof(derp.node_public));
    derp.relay_index = next;
    return start_next_relay();
}

bool derp_ready(void)
{
    return derp.state == DERP_ACTIVE;
}

int derp_read(void *packet, size_t capacity)
{
    unsigned int size = derp.packet_size;
    derp.packet_size = 0;
    if (size == 0 || size > capacity)
        return 0;
    memcpy(packet, derp.body + KEY_SIZE, size);
    return size;
}

bool derp_can_write(void)
{
    return derp_ready() && derp.output_size == 0;
}

int derp_write(const void *packet, size_t length)
{
    if (!derp_can_write() || length > PACKET_SIZE)
        return -1;
    uint8_t *body = begin_frame(FRAME_SEND_PACKET, KEY_SIZE + length);
    memcpy(body, derp.config->peer_public, KEY_SIZE);
    memcpy(body + KEY_SIZE, packet, length);
    return length;
}
