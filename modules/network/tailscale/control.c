#include "control.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <cJSON.h>

#include "crypto.h"

#define CONTROL_VERSION     131
#define HTTP_HEADERS_LIMIT  4096
#define H2_HEADER_SIZE      9
#define H2_FRAME_LIMIT      16384
#define H2_END_STREAM       1
#define H2_ACK              1
#define H2_END_HEADERS      4
#define H2_PADDED           8
#define H2_PRIORITY         32
#define H2_DATA             0
#define H2_HEADERS          1
#define H2_RST_STREAM       3
#define H2_SETTINGS         4
#define H2_PING             6
#define H2_GOAWAY           7
#define H2_CANCEL           8
#define MAP_LENGTH_SIZE     4
#define EARLY_NOISE_LIMIT   4096
#define REGISTER_BODY_LIMIT 16384
#define MAP_BODY_LIMIT      (256 * 1024)

typedef enum {
    H2_STATUS_UNKNOWN,
    H2_STATUS_OK,
    H2_STATUS_ERROR,
    H2_STATUS_TEMPORARY_ERROR,
} H2ResponseStatus;

static bool transfer_all(TailscaleStream *stream, void *buffer, size_t length, bool writing)
{
    uint8_t *bytes = buffer;
    while (length != 0) {
        int result = writing ? stream->write(stream->context, bytes, length) : stream->read(stream->context, bytes, length);
        if (result <= 0 || (size_t)result > length)
            return false;
        bytes += result;
        length -= result;
    }
    return true;
}

static void base64_initiation(const uint8_t *input, char *output)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t remaining = TAILSCALE_NOISE_INITIATION_SIZE;
    while (remaining >= 3) {
        output[0] = alphabet[input[0] >> 2];
        output[1] = alphabet[((input[0] & 3) << 4) | (input[1] >> 4)];
        output[2] = alphabet[((input[1] & 15) << 2) | (input[2] >> 6)];
        output[3] = alphabet[input[2] & 63];
        input += 3;
        output += 4;
        remaining -= 3;
    }
    // An initiation is 101 bytes, with two bytes in the final group.
    output[0] = alphabet[input[0] >> 2];
    output[1] = alphabet[((input[0] & 3) << 4) | (input[1] >> 4)];
    output[2] = alphabet[(input[1] & 15) << 2];
    output[3] = '=';
    output[4] = '\0';
}

static bool upgrade(TailscaleControl *control)
{
    uint8_t initiation[TAILSCALE_NOISE_INITIATION_SIZE];
    char token[4 * ((sizeof(initiation) + 2) / 3) + 1];
    uint8_t response[TAILSCALE_NOISE_RESPONSE_SIZE];
    char request[384];
    unsigned int matched = 0;
    unsigned int count;

    if (!tailscale_noise_write_initiation(&control->noise, initiation, sizeof(initiation)))
        return false;
    base64_initiation(initiation, token);
    int request_length = snprintf(request, sizeof(request),
                                  "POST /ts2021 HTTP/1.1\r\n"
                                  "Host: " TAILSCALE_CONTROL_HOST "\r\n"
                                  "Connection: Upgrade\r\nUpgrade: tailscale-control-protocol\r\n"
                                  "X-Tailscale-Handshake: %s\r\nContent-Length: 0\r\n\r\n",
                                  token);
    if (request_length < 0 || (size_t)request_length >= sizeof(request) ||
        !transfer_all(&control->stream, request, request_length, true))
        return false;

    char status[sizeof("HTTP/1.1 101 ") - 1];
    if (!transfer_all(&control->stream, status, sizeof(status), false) ||
        memcmp(status, "HTTP/1.1 101 ", sizeof(status)) != 0)
        return false;

    static const char end[] = "\r\n\r\n";
    for (count = sizeof(status); count < HTTP_HEADERS_LIMIT; count++) {
        char byte;
        if (!transfer_all(&control->stream, &byte, 1, false))
            return false;
        if (byte == end[matched])
            matched++;
        else
            matched = byte == end[0];
        if (matched == sizeof(end) - 1)
            break;
    }
    return count < HTTP_HEADERS_LIMIT &&
           transfer_all(&control->stream, response, sizeof(response), false) &&
           tailscale_noise_read_response(&control->noise, response, sizeof(response));
}

static bool read_record(TailscaleControl *control)
{
    if (!transfer_all(&control->stream, control->record, 3, false))
        return false;
    size_t length = (control->record[1] << 8) | control->record[2];
    if (length > sizeof(control->record) - 3 ||
        !transfer_all(&control->stream, control->record + 3, length, false))
        return false;

    int result = tailscale_noise_open(&control->noise, control->record, length + 3,
                                      control->plaintext, sizeof(control->plaintext));
    if (result < 0)
        return false;
    control->read_offset = 0;
    control->read_end = result;
    return true;
}

static bool read_data(TailscaleControl *control, uint8_t *output, size_t length)
{
    while (length) {
        if (control->read_offset == control->read_end && !read_record(control))
            return false;
        size_t count = control->read_end - control->read_offset;
        if (count > length)
            count = length;
        if (output != NULL) {
            memcpy(output, control->plaintext + control->read_offset, count);
            output += count;
        }
        control->read_offset += count;
        length -= count;
    }
    return true;
}

static bool write_data(TailscaleControl *control, const void *input, size_t length)
{
    int result = tailscale_noise_seal(&control->noise, input, length, control->record,
                                      sizeof(control->record));
    return result > 0 && transfer_all(&control->stream, control->record, result, true);
}

static uint32_t uint32_be(const uint8_t data[4])
{
    return ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
           ((uint32_t)data[2] << 8) | data[3];
}

static uint32_t uint32_le(const uint8_t data[4])
{
    return data[0] | ((uint32_t)data[1] << 8) |
           ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
}

static bool read_h2_header(TailscaleControl *control, uint8_t frame[H2_HEADER_SIZE])
{
    static const uint8_t magic[] = {0xff, 0xff, 0xff, 'T', 'S'};
    if (!read_data(control, frame, H2_HEADER_SIZE))
        return false;
    if (control->received_h2)
        return true;

    if (memcmp(frame, magic, sizeof(magic)) == 0) {
        uint32_t length = uint32_be(frame + sizeof(magic));
        if (length > EARLY_NOISE_LIMIT || !read_data(control, NULL, length) ||
            !read_data(control, frame, H2_HEADER_SIZE))
            return false;
    }
    control->received_h2 = frame[3] == H2_SETTINGS && frame[4] == 0 && uint32_be(frame + 5) == 0;
    return control->received_h2;
}

static void write_h2_header(uint8_t *frame, size_t length, uint8_t type, uint8_t flags, uint32_t stream)
{
    frame[0] = length >> 16;
    frame[1] = length >> 8;
    frame[2] = length;
    frame[3] = type;
    frame[4] = flags;
    frame[5] = stream >> 24;
    frame[6] = stream >> 16;
    frame[7] = stream >> 8;
    frame[8] = stream;
}

static void encode_key(char *text, const char *prefix, const uint8_t public_key[32]);

static bool write_request(TailscaleControl *control, const char *path, const char *json, const uint8_t *node_public)
{
    static const char authority[] = TAILSCALE_CONTROL_HOST;
    static const char content_type[] = "application/json";
    static const char lb_header[] = "ts-lb";
    char node[sizeof("nodekey:") + 64];
    uint8_t headers[H2_HEADER_SIZE + 32 + sizeof(authority) + sizeof(content_type) + 8 + sizeof(lb_header) + sizeof(node) + 3];
    size_t offset = H2_HEADER_SIZE;
    size_t length = strlen(json);
    size_t path_length = strlen(path);
    if (path_length > 31)
        return false;

    headers[offset++] = 0x83; // :method = POST
    headers[offset++] = 0x87; // :scheme = https inside the authenticated Noise connection
    headers[offset++] = 0x44; // :path
    headers[offset++] = path_length;
    memcpy(headers + offset, path, path_length);
    offset += path_length;
    headers[offset++] = 0x41; // :authority
    headers[offset++] = sizeof(authority) - 1;
    memcpy(headers + offset, authority, sizeof(authority) - 1);
    offset += sizeof(authority) - 1;
    headers[offset++] = 0x5f; // content-type
    headers[offset++] = sizeof(content_type) - 1;
    memcpy(headers + offset, content_type, sizeof(content_type) - 1);
    offset += sizeof(content_type) - 1;
    encode_key(node, "nodekey:", node_public);
    headers[offset++] = 0x00; // Literal header name without indexing.
    headers[offset++] = sizeof(lb_header) - 1;
    memcpy(headers + offset, lb_header, sizeof(lb_header) - 1);
    offset += sizeof(lb_header) - 1;
    headers[offset++] = sizeof(node) - 1;
    memcpy(headers + offset, node, sizeof(node) - 1);
    offset += sizeof(node) - 1;
    write_h2_header(headers, offset - H2_HEADER_SIZE, H2_HEADERS, H2_END_HEADERS, control->stream_id);
    if (!write_data(control, headers, offset))
        return false;

    uint8_t header[H2_HEADER_SIZE];
    write_h2_header(header, length, H2_DATA, H2_END_STREAM, control->stream_id);
    return write_data(control, header, sizeof(header)) && write_data(control, json, length);
}

static bool handle_h2_control(TailscaleControl *control, uint8_t type, uint8_t flags, size_t length)
{
    uint8_t frame[H2_HEADER_SIZE + 8];
    if (type == H2_SETTINGS) {
        if (length % 6 != 0 || ((flags & H2_ACK) && length != 0) ||
            !read_data(control, NULL, length))
            return false;
        if (flags & H2_ACK)
            return true;
        write_h2_header(frame, 0, H2_SETTINGS, H2_ACK, 0);
        return write_data(control, frame, H2_HEADER_SIZE);
    }
    if (type == H2_PING) {
        if (length != 8 || !read_data(control, frame + H2_HEADER_SIZE, length))
            return false;
        if (flags & H2_ACK)
            return true;
        write_h2_header(frame, length, H2_PING, H2_ACK, 0);
        return write_data(control, frame, H2_HEADER_SIZE + length);
    }
    return read_data(control, NULL, length);
}

static H2ResponseStatus response_status(const uint8_t *headers, size_t length, uint8_t flags)
{
    size_t offset = 0;
    if (flags & H2_PADDED) {
        if (length == 0)
            return H2_STATUS_UNKNOWN;
        offset++;
    }
    if (flags & H2_PRIORITY)
        offset += 5;

    // The response's :status is its first header field, after HPACK table-size updates.
    while (offset < length && (headers[offset] & 0xe0) == 0x20) {
        if ((headers[offset++] & 0x1f) == 0x1f) {
            while (offset < length && (headers[offset++] & 0x80))
                ;
        }
    }
    if (offset >= length)
        return H2_STATUS_UNKNOWN;

    const uint8_t first_status_index = 8; // RFC 7541 static table starts :status at 200.
    const uint8_t server_error_index = 14; // The last indexed status is 500.
    uint8_t field = headers[offset++];
    if (field & 0x80) {
        unsigned int index = field & 0x7f;
        if (index == server_error_index)
            return H2_STATUS_TEMPORARY_ERROR;
        if (index >= first_status_index && index < server_error_index)
            return index == first_status_index ? H2_STATUS_OK : H2_STATUS_ERROR;
        return H2_STATUS_UNKNOWN;
    }

    unsigned int name = field & ((field & 0x40) ? 0x3f : 0x0f);
    if (name < first_status_index || name > server_error_index || offset >= length)
        return H2_STATUS_UNKNOWN;
    static const uint8_t literal_200[] = {3, '2', '0', '0'};
    static const uint8_t huffman_200[] = {0x82, 0x10, 0x01};
    if ((length - offset >= sizeof(literal_200) && !memcmp(headers + offset, literal_200, sizeof(literal_200))) ||
        (length - offset >= sizeof(huffman_200) && !memcmp(headers + offset, huffman_200, sizeof(huffman_200))))
        return H2_STATUS_OK;
    static const uint8_t literal_429[] = {3, '4', '2', '9'};
    static const uint8_t huffman_429[] = {0x83, 0x68, 0x4f, 0xff};
    if ((length - offset >= sizeof(literal_429) && !memcmp(headers + offset, literal_429, sizeof(literal_429))) ||
        (length - offset >= sizeof(huffman_429) && !memcmp(headers + offset, huffman_429, sizeof(huffman_429))))
        return H2_STATUS_TEMPORARY_ERROR;
    uint8_t string = headers[offset++];
    size_t size = string & 0x7f;
    if (size == 0 || size > length - offset)
        return H2_STATUS_UNKNOWN;
    if (string & 0x80) {
        // RFC 7541 Appendix B encodes the digit '5' as 011011.
        const uint8_t huffman_digit_5 = 0x1b;
        if ((size == 2 || size == 3) && (headers[offset] >> 2) == huffman_digit_5)
            return H2_STATUS_TEMPORARY_ERROR;
    } else if (size == 3 && headers[offset] == '5') {
        return H2_STATUS_TEMPORARY_ERROR;
    }
    return H2_STATUS_ERROR;
}

static bool read_response(TailscaleControl *control, char *body, size_t capacity, size_t *written, bool first_map,
                          H2ResponseStatus *status)
{
    size_t bytes = 0;
    bool headers_seen = false;
    for (;;) {
        uint8_t frame[H2_HEADER_SIZE];
        if (!read_h2_header(control, frame))
            return false;
        size_t length = ((size_t)frame[0] << 16) | ((size_t)frame[1] << 8) | frame[2];
        uint8_t type = frame[3];
        uint8_t flags = frame[4];
        uint32_t stream = uint32_be(frame + 5) & 0x7fffffff;
        if (length > H2_FRAME_LIMIT || type == H2_GOAWAY ||
            (stream == control->stream_id && type == H2_RST_STREAM))
            return false;

        if (stream == 0) {
            if (!handle_h2_control(control, type, flags, length))
                return false;
            continue;
        }
        if (stream != control->stream_id || (type != H2_DATA && type != H2_HEADERS)) {
            if (!read_data(control, NULL, length))
                return false;
            continue;
        }
        if (type == H2_HEADERS) {
            if (!headers_seen && status) {
                uint8_t prefix[32];
                size_t header_bytes = length < sizeof(prefix) ? length : sizeof(prefix);
                if (!read_data(control, prefix, header_bytes))
                    return false;
                *status = response_status(prefix, header_bytes, flags);
                length -= header_bytes;
            }
            headers_seen = true;
            if (!read_data(control, NULL, length))
                return false;
        } else {
            uint8_t padding = 0;
            if (!headers_seen)
                return false;
            if (flags & H2_PADDED) {
                if (length == 0 || !read_data(control, &padding, 1) || padding > --length)
                    return false;
            }
            length -= padding;
            if (length >= capacity - bytes || !read_data(control, (uint8_t *)body + bytes, length) ||
                !read_data(control, NULL, padding))
                return false;
            bytes += length;
        }
        if (first_map && bytes >= MAP_LENGTH_SIZE) {
            uint32_t map_length = uint32_le((const uint8_t *)body);
            if (map_length == 0 || map_length > capacity - MAP_LENGTH_SIZE)
                return false;
            if (bytes - MAP_LENGTH_SIZE >= map_length) {
                *written = MAP_LENGTH_SIZE + map_length;
                if (!(flags & H2_END_STREAM)) {
                    // One complete map is enough for a lookup. Close the HTTP/2 stream.
                    uint8_t reset[H2_HEADER_SIZE + 4] = {0};
                    write_h2_header(reset, 4, H2_RST_STREAM, 0, control->stream_id);
                    reset[H2_HEADER_SIZE + 3] = H2_CANCEL;
                    return write_data(control, reset, sizeof(reset));
                }
                return true;
            }
        }
        if (flags & H2_END_STREAM) {
            body[bytes] = '\0';
            *written = bytes;
            return !first_map && bytes != 0;
        }
    }
}

bool tailscale_login_url_valid(const char *url)
{
    static const char prefix[] = "https://login.tailscale.com/";
    if (strncmp(url, prefix, sizeof(prefix) - 1) != 0 || url[sizeof(prefix) - 1] == '\0')
        return false;
    for (size_t i = sizeof(prefix) - 1; i < TAILSCALE_LOGIN_URL_SIZE; i++) {
        unsigned char byte = url[i];
        if (byte == '\0')
            return true;
        if (byte <= ' ' || byte >= 0x7f || byte == '\\')
            return false;
    }
    return false;
}

static void encode_key(char *text, const char *prefix, const uint8_t public_key[32])
{
    static const char hex[] = "0123456789abcdef";
    size_t length = strlen(prefix);
    memcpy(text, prefix, length);
    for (unsigned int i = 0; i < 32; i++) {
        text[length + 2 * i] = hex[public_key[i] >> 4];
        text[length + 2 * i + 1] = hex[public_key[i] & 15];
    }
    text[length + 64] = '\0';
}

void tailscale_control_set_discovery(TailscaleControl *control, const uint8_t public_key[32],
                                    const uint8_t underlay[4], const uint8_t underlay_mask[4])
{
    memcpy(control->disco_public, public_key, sizeof(control->disco_public));
    memcpy(control->underlay, underlay, sizeof(control->underlay));
    memcpy(control->underlay_mask, underlay_mask, sizeof(control->underlay_mask));
}

void tailscale_control_set_home_derp(TailscaleControl *control, uint16_t region)
{
    control->home_derp = region;
}

static bool add_discovery(cJSON *root, cJSON *host, const TailscaleControl *control)
{
    char disco[sizeof("discokey:") + 64];
    encode_key(disco, "discokey:", control->disco_public);
    if (!cJSON_AddStringToObject(root, "DiscoKey", disco))
        return false;
    if (control->home_derp != 0) {
        cJSON *netinfo = cJSON_AddObjectToObject(host, "NetInfo");
        if (netinfo == NULL || !cJSON_AddNumberToObject(netinfo, "PreferredDERP", control->home_derp))
            return false;
    }
    cJSON *endpoints = cJSON_AddArrayToObject(root, "Endpoints");
    if (endpoints == NULL)
        return false;
    const uint8_t *ip = control->underlay;
    if (ip[0] == 0)
        return true;

    char endpoint[22];
    snprintf(endpoint, sizeof(endpoint), "%u.%u.%u.%u:%u", ip[0], ip[1], ip[2], ip[3], TAILSCALE_UDP_PORT);
    cJSON *entry = cJSON_CreateString(endpoint);
    if (!cJSON_AddItemToArray(endpoints, entry)) {
        cJSON_Delete(entry);
        return false;
    }
    return true;
}

static char *make_request_json(const uint8_t *node_public, const char *followup, const TailscaleControl *map, bool read_only)
{
    char node[sizeof("nodekey:") + 64];
    encode_key(node, "nodekey:", node_public);

    char *json = NULL;
    cJSON *root = cJSON_CreateObject();
    if (root == NULL)
        return NULL;
    cJSON *host = cJSON_AddObjectToObject(root, "Hostinfo");
    if (host != NULL && cJSON_AddNumberToObject(root, "Version", CONTROL_VERSION) &&
        cJSON_AddStringToObject(root, "NodeKey", node) &&
        cJSON_AddStringToObject(host, "Hostname", "yaopl-ps2") &&
        cJSON_AddStringToObject(host, "OS", "ps2") &&
        (followup == NULL || cJSON_AddStringToObject(root, "Followup", followup)) &&
        (!read_only || cJSON_AddBoolToObject(root, "ReadOnly", true)) &&
        (map == NULL || add_discovery(root, host, map)))
        json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    return json;
}

static TailscaleRegistration parse_registration(const char *body, bool followup, H2ResponseStatus status, char *login_url)
{
    TailscaleRegistration result = TAILSCALE_REGISTRATION_ERROR;
    cJSON *root = cJSON_ParseWithOpts(body, NULL, true);
    if (!cJSON_IsObject(root)) {
        cJSON_Delete(root);
        return result;
    }

    const cJSON *error = cJSON_GetObjectItemCaseSensitive(root, "Error");
    const cJSON *expired = cJSON_GetObjectItemCaseSensitive(root, "NodeKeyExpired");
    const cJSON *authorized = cJSON_GetObjectItemCaseSensitive(root, "MachineAuthorized");
    const cJSON *url = cJSON_GetObjectItemCaseSensitive(root, "AuthURL");
    const cJSON *user = cJSON_GetObjectItemCaseSensitive(root, "User");
    const cJSON *user_id = cJSON_GetObjectItemCaseSensitive(user, "ID");
    bool no_url = url == NULL || (cJSON_IsString(url) && url->valuestring[0] == '\0');
    bool signed_in = followup && cJSON_IsNumber(user_id) && user_id->valuedouble > 0;

    if (error != NULL && (!cJSON_IsString(error) || error->valuestring[0] != '\0')) {
        if (cJSON_IsString(error))
            result = TAILSCALE_REGISTRATION_DENIED;
    } else if (cJSON_IsTrue(expired)) {
        result = TAILSCALE_REGISTRATION_EXPIRED;
    } else if (no_url && (status == H2_STATUS_OK || cJSON_IsTrue(authorized) || signed_in)) {
        // The Go client advances to the network map on a successful reply with no auth URL.
        result = TAILSCALE_REGISTRATION_AUTHORIZED;
    } else if (cJSON_IsString(url) && tailscale_login_url_valid(url->valuestring)) {
        memcpy(login_url, url->valuestring, strlen(url->valuestring) + 1);
        result = TAILSCALE_REGISTRATION_LOGIN;
    } else if (followup && no_url && (authorized == NULL || cJSON_IsFalse(authorized))) {
        result = TAILSCALE_REGISTRATION_PENDING;
    }

    cJSON_Delete(root);
    return result;
}

bool tailscale_control_start(TailscaleControl *control, TailscaleStream stream,
                             const uint8_t *machine_private, const uint8_t *ephemeral,
                             const uint8_t *server_public)
{
    static const uint8_t h2_start[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                                      "\x00\x00\x06\x04\x00\x00\x00\x00\x00"
                                      "\x00\x04\x00\x10\x00\x00"
                                      "\x00\x00\x04\x08\x00\x00\x00\x00\x00"
                                      "\x00\x0f\x00\x01";
    tailscale_control_close(control);
    control->stream = stream;
    if (!tailscale_noise_start(&control->noise, machine_private, ephemeral, server_public) ||
        !upgrade(control) || !write_data(control, h2_start, sizeof(h2_start) - 1)) {
        tailscale_control_close(control);
        return false;
    }
    return true;
}

TailscaleRegistration tailscale_control_register(TailscaleControl *control, const uint8_t *node_public,
                                                 const char *followup, char login_url[TAILSCALE_LOGIN_URL_SIZE])
{
    if (!tailscale_noise_ready(&control->noise) || control->stream_id >= 0x7ffffffd ||
        (followup != NULL && !tailscale_login_url_valid(followup)))
        return TAILSCALE_REGISTRATION_ERROR;
    char *request = make_request_json(node_public, followup, NULL, false);
    login_url[0] = '\0';
    char *body = malloc(REGISTER_BODY_LIMIT);
    if (request == NULL || body == NULL) {
        cJSON_free(request);
        free(body);
        return TAILSCALE_REGISTRATION_ERROR;
    }

    control->stream_id = control->stream_id == 0 ? 1 : control->stream_id + 2;
    size_t length;
    H2ResponseStatus status = H2_STATUS_UNKNOWN;
    bool read_ok = write_request(control, "/machine/register", request, node_public) &&
                   read_response(control, body, REGISTER_BODY_LIMIT, &length, false, &status);
    cJSON_free(request);

    TailscaleRegistration result = TAILSCALE_REGISTRATION_ERROR;
    if (read_ok && (status == H2_STATUS_OK || status == H2_STATUS_UNKNOWN) &&
        memchr(body, '\0', length) == NULL) {
        result = parse_registration(body, followup != NULL, status, login_url);
        control->authorized = result == TAILSCALE_REGISTRATION_AUTHORIZED;
    } else {
        tailscale_control_close(control);
        result = status == H2_STATUS_ERROR ? TAILSCALE_REGISTRATION_DENIED : TAILSCALE_REGISTRATION_RETRY;
    }

    free(body);
    return result;
}

static const char *parse_ipv4(const char *text, char suffix, uint8_t address[4])
{
    uint8_t parsed[4];
    for (unsigned int i = 0; i < 4; i++) {
        unsigned int value = 0;
        unsigned int digits = 0;
        while (*text >= '0' && *text <= '9' && digits < 3) {
            value = 10 * value + (*text - '0');
            text++;
            digits++;
        }
        if (digits == 0 || value > 255 || *text++ != (i == 3 ? suffix : '.'))
            return NULL;
        parsed[i] = value;
    }
    if (parsed[0] == 0)
        return NULL;
    memcpy(address, parsed, sizeof(parsed));
    return text;
}

static bool node_ipv4(const cJSON *node, const uint8_t *match, uint8_t output[4])
{
    const cJSON *addresses = cJSON_GetObjectItemCaseSensitive(node, "Addresses");
    const cJSON *entry;
    cJSON_ArrayForEach(entry, addresses)
    {
        uint8_t address[4];
        const char *suffix = cJSON_IsString(entry) ? parse_ipv4(entry->valuestring, '/', address) : NULL;
        if (suffix != NULL && strcmp(suffix, "32") == 0 && (match == NULL || memcmp(match, address, 4) == 0)) {
            memcpy(output, address, 4);
            return true;
        }
    }
    return false;
}

static cJSON *parse_map(const uint8_t *response, size_t length)
{
    if (length < MAP_LENGTH_SIZE)
        return NULL;
    size_t body_length = uint32_le(response);
    if (length - MAP_LENGTH_SIZE != body_length || memchr(response + MAP_LENGTH_SIZE, '\0', body_length) != NULL)
        return NULL;
    const char *body = (const char *)response + MAP_LENGTH_SIZE;
    const char *end;
    cJSON *root = cJSON_ParseWithLengthOpts(body, body_length, &end, false);
    if (root == NULL)
        return NULL;
    while (end < body + body_length && (*end == ' ' || *end == '\r' || *end == '\n' || *end == '\t'))
        end++;
    if (end != body + body_length) {
        cJSON_Delete(root);
        return NULL;
    }
    return root;
}

static bool tailnet_lock_enabled(const cJSON *map)
{
    const cJSON *lock = cJSON_GetObjectItemCaseSensitive(map, "TKAInfo");
    return lock != NULL && !cJSON_IsNull(lock) &&
           !cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(lock, "Disabled"));
}

static bool peer_allowed(const cJSON *node)
{
    return !cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(node, "Expired")) &&
           !cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(node, "UnsignedPeerAPIOnly")) &&
           !cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(node, "IsJailed"));
}

static bool node_key(const cJSON *node, const char *field, const char *prefix, uint8_t output[32]);

static bool map_ipv4(const uint8_t *response, size_t length, const uint8_t *expected_node, uint8_t address[4])
{
    cJSON *root = parse_map(response, length);
    if (root == NULL)
        return false;
    const cJSON *node = cJSON_GetObjectItemCaseSensitive(root, "Node");
    uint8_t key[32];
    bool valid = !tailnet_lock_enabled(root) && peer_allowed(node) &&
                 (!expected_node || (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(node, "MachineAuthorized")) &&
                                     node_key(node, "Key", "nodekey:", key) &&
                                     memcmp(key, expected_node, sizeof(key)) == 0)) &&
                 node_ipv4(node, NULL, address);
    cJSON_Delete(root);
    return valid;
}

bool tailscale_map_ipv4(const uint8_t *response, size_t length, uint8_t address[4])
{
    return map_ipv4(response, length, NULL, address);
}

static int hex_digit(char digit)
{
    if (digit >= '0' && digit <= '9')
        return digit - '0';
    if (digit >= 'a' && digit <= 'f')
        return digit - 'a' + 10;
    return -1;
}

static bool node_key(const cJSON *node, const char *field, const char *prefix, uint8_t output[32])
{
    const cJSON *key = cJSON_GetObjectItemCaseSensitive(node, field);
    size_t length = strlen(prefix);
    if (!cJSON_IsString(key) || strlen(key->valuestring) != length + 64 ||
        strncmp(key->valuestring, prefix, length) != 0)
        return false;
    const char *hex = key->valuestring + length;
    uint8_t parsed[32];
    uint8_t bits = 0;
    for (unsigned int i = 0; i < 32; i++) {
        int hi = hex_digit(hex[2 * i]), lo = hex_digit(hex[2 * i + 1]);
        if (hi < 0 || lo < 0)
            return false;
        parsed[i] = (hi << 4) | lo;
        bits |= parsed[i];
    }
    if (bits == 0)
        return false;
    memcpy(output, parsed, sizeof(parsed));
    return true;
}

static unsigned int parse_port(const char *text)
{
    unsigned int port = 0;
    while (*text >= '0' && *text <= '9' && port <= 65535) {
        port = port * 10 + (*text - '0');
        text++;
    }
    return *text == '\0' && port <= 65535 ? port : 0;
}

static bool endpoint_on_lan(const TailscaleControl *control, const uint8_t address[4])
{
    if (control == NULL || control->underlay[0] == 0)
        return false;

    bool has_mask = false;
    for (unsigned int i = 0; i < sizeof(control->underlay); i++) {
        uint8_t mask = control->underlay_mask[i];
        if ((address[i] & mask) != (control->underlay[i] & mask))
            return false;
        has_mask |= mask != 0;
    }
    return has_mask;
}

static bool node_endpoint(const cJSON *node, const TailscaleControl *control, TailscalePeer *peer)
{
    const cJSON *endpoints = cJSON_GetObjectItemCaseSensitive(node, "Endpoints");
    const cJSON *entry;
    bool found = false;

    cJSON_ArrayForEach(entry, endpoints)
    {
        uint8_t address[4];
        const char *text = cJSON_IsString(entry) ? parse_ipv4(entry->valuestring, ':', address) : NULL;
        if (text == NULL || address[0] == 0 || (address[0] == 100 && (address[1] & 0xc0) == 64))
            continue;
        unsigned int port = parse_port(text);
        if (port == 0)
            continue;

        bool on_lan = endpoint_on_lan(control, address);
        if (found && !on_lan)
            continue;

        // Peers on different LANs can share a subnet. Keep the original
        // endpoint as a second discovery candidate when preferring a LAN IP.
        if (found) {
            memcpy(peer->alternate_endpoint.address, peer->endpoint, sizeof(peer->endpoint));
            peer->alternate_endpoint.port = peer->endpoint_port;
        }
        memcpy(peer->endpoint, address, sizeof(peer->endpoint));
        peer->endpoint_port = port;
        found = true;
        if (on_lan)
            return true;
    }
    return found;
}

static bool copy_relay_name(const cJSON *value, char *out, size_t capacity)
{
    if (!cJSON_IsString(value))
        return false;
    const char *name = value->valuestring;
    size_t length = strlen(name);
    if (length == 0 || length >= capacity)
        return false;
    for (size_t i = 0; i < length; i++) {
        const char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '.'))
            return false;
    }
    memcpy(out, name, length + 1);
    return true;
}

static bool node_relays(const cJSON *map, const cJSON *node, TailscalePeer *peer)
{
    const cJSON *home = cJSON_GetObjectItemCaseSensitive(node, "HomeDERP");
    int region = cJSON_IsNumber(home) ? home->valueint : 0;
    if (region <= 0) {
        const cJSON *legacy = cJSON_GetObjectItemCaseSensitive(node, "DERP");
        if (cJSON_IsString(legacy) && !strncmp(legacy->valuestring, "127.3.3.40:", 11))
            region = parse_port(legacy->valuestring + 11);
    }
    if (region <= 0 || region > 65535)
        return false;

    char id[6];
    snprintf(id, sizeof(id), "%u", (unsigned int)region);
    const cJSON *derp = cJSON_GetObjectItemCaseSensitive(map, "DERPMap");
    const cJSON *regions = cJSON_GetObjectItemCaseSensitive(derp, "Regions");
    const cJSON *nodes = cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(regions, id), "Nodes");
    const cJSON *entry;
    unsigned int count = 0;
    cJSON_ArrayForEach(entry, nodes)
    {
        if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(entry, "STUNOnly")))
            continue;
        TailscaleRelay relay = {0};
        if (!copy_relay_name(cJSON_GetObjectItemCaseSensitive(entry, "HostName"), relay.host, sizeof(relay.host)))
            continue;
        const cJSON *cert = cJSON_GetObjectItemCaseSensitive(entry, "CertName");
        if (cJSON_IsString(cert) && cert->valuestring[0] != '\0') {
            if (!copy_relay_name(cert, relay.certificate, sizeof(relay.certificate)))
                continue;
        } else {
            memcpy(relay.certificate, relay.host, sizeof(relay.host));
        }
        const cJSON *address = cJSON_GetObjectItemCaseSensitive(entry, "IPv4");
        if (cJSON_IsString(address) && address->valuestring[0] != '\0' &&
            !parse_ipv4(address->valuestring, '\0', relay.ipv4))
            continue;
        const cJSON *port = cJSON_GetObjectItemCaseSensitive(entry, "DERPPort");
        int number = cJSON_IsNumber(port) ? port->valueint : 0;
        if (number < 0 || number > 65535)
            continue;
        relay.port = number == 0 ? 443 : number;
        peer->relays[count++] = relay;
        if (count == TAILSCALE_RELAY_COUNT)
            break;
    }
    if (count != 0)
        peer->derp_region = region;
    return count != 0;
}

static size_t dns_name_length(const char *name)
{
    size_t length = strlen(name);
    return length != 0 && name[length - 1] == '.' ? length - 1 : length;
}

static const cJSON *named_peer(const cJSON *nodes, const cJSON *self, const char *hostname)
{
    size_t length = dns_name_length(hostname);
    if (length == 0)
        return NULL;

    // Short names expand within our own tailnet. Shared peers need their full name.
    bool short_name = hostname[length] == '\0' && memchr(hostname, '.', length) == NULL;
    const cJSON *self_name = cJSON_GetObjectItemCaseSensitive(self, "Name");
    const char *suffix = cJSON_IsString(self_name) ? strchr(self_name->valuestring, '.') : NULL;
    size_t suffix_length = suffix ? dns_name_length(suffix) : 0;
    const cJSON *match = NULL;
    const cJSON *node;
    cJSON_ArrayForEach(node, nodes)
    {
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(node, "Name");
        if (!cJSON_IsString(name) || strncasecmp(hostname, name->valuestring, length) != 0)
            continue;

        const char *rest = name->valuestring + length;
        if (short_name) {
            if (suffix_length == 0 || *rest != '.' || dns_name_length(rest) != suffix_length ||
                strncasecmp(rest, suffix, suffix_length) != 0)
                continue;
        } else if (dns_name_length(name->valuestring) != length) {
            continue;
        }

        if (match != NULL)
            return NULL;
        match = node;
    }
    return match;
}

static TailscaleRouteStatus map_route(const uint8_t *response, size_t length, const uint8_t remote[4],
                                      const char *hostname, const TailscaleControl *control, TailscalePeer *peer)
{
    cJSON *root = parse_map(response, length);
    if (root == NULL)
        return TAILSCALE_ROUTE_UNAVAILABLE;
    bool found = false;
    const cJSON *self = cJSON_GetObjectItemCaseSensitive(root, "Node");
    const bool locked = tailnet_lock_enabled(root);
    if (!locked && (!cJSON_IsObject(self) || cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(root, "KeepAlive")))) {
        cJSON_Delete(root);
        return TAILSCALE_ROUTE_UNAVAILABLE;
    }
    if (!locked && !cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(self, "MachineAuthorized")) &&
        peer_allowed(self) && node_ipv4(self, NULL, peer->local)) {
        const cJSON *nodes = cJSON_GetObjectItemCaseSensitive(root, "Peers");
        const cJSON *node;
        if (hostname) {
            node = named_peer(nodes, self, hostname);
            if (!node_ipv4(node, NULL, peer->remote))
                node = NULL;
        } else {
            cJSON_ArrayForEach(node, nodes)
            {
                if (node_ipv4(node, remote, peer->remote))
                    break;
            }
        }
        if (node && peer_allowed(node) && node_key(node, "Key", "nodekey:", peer->peer_public)) {
            bool discovery = node_key(node, "DiscoKey", "discokey:", peer->peer_disco);
            bool direct = node_endpoint(node, discovery ? control : NULL, peer);
            bool relay = discovery && node_relays(root, node, peer);
            found = discovery ? direct || relay :
                                direct && cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(node, "IsWireGuardOnly"));
        }
    }
    cJSON_Delete(root);
    return found ? TAILSCALE_ROUTE_FOUND : TAILSCALE_ROUTE_REJECTED;
}

bool tailscale_map_route(const uint8_t *response, size_t length, const uint8_t remote[4], TailscalePeer *peer)
{
    return map_route(response, length, remote, NULL, NULL, peer) == TAILSCALE_ROUTE_FOUND;
}

static char *get_map(TailscaleControl *control, const uint8_t *node_public, size_t *length, bool read_only,
                     H2ResponseStatus *status)
{
    if ((!control->authorized && !read_only) || control->stream_id >= 0x7ffffffd)
        return NULL;
    char *request = make_request_json(node_public, NULL, control, read_only);
    char *body = malloc(MAP_BODY_LIMIT);
    if (request == NULL || body == NULL) {
        cJSON_free(request);
        free(body);
        return NULL;
    }

    control->stream_id = control->stream_id == 0 ? 1 : control->stream_id + 2;
    bool result = write_request(control, "/machine/map", request, node_public) &&
                  read_response(control, body, MAP_BODY_LIMIT, length, true, status);
    cJSON_free(request);
    if (!result) {
        tailscale_control_close(control);
        free(body);
        return NULL;
    }
    return body;
}

bool tailscale_control_ipv4(TailscaleControl *control, const uint8_t *node_public, uint8_t address[4])
{
    size_t length;
    char *body = get_map(control, node_public, &length, false, NULL);
    if (body == NULL)
        return false;
    bool valid = tailscale_map_ipv4((const uint8_t *)body, length, address);
    free(body);
    return valid;
}

bool tailscale_control_probe_ipv4(TailscaleControl *control, const uint8_t *node_public, uint8_t address[4])
{
    size_t length;
    char *body = get_map(control, node_public, &length, true, NULL);
    if (body == NULL)
        return false;
    bool valid = map_ipv4((const uint8_t *)body, length, node_public, address);
    free(body);
    if (valid)
        control->authorized = true;
    return valid;
}

TailscaleRouteStatus tailscale_control_route(TailscaleControl *control, const uint8_t *node_public,
                                            const uint8_t remote[4], const char *hostname, TailscalePeer *peer)
{
    size_t length;
    H2ResponseStatus status = H2_STATUS_UNKNOWN;
    char *body = get_map(control, node_public, &length, false, &status);
    TailscaleRouteStatus result = TAILSCALE_ROUTE_UNAVAILABLE;
    if (status == H2_STATUS_ERROR)
        result = TAILSCALE_ROUTE_REJECTED;
    else if (status != H2_STATUS_TEMPORARY_ERROR && body != NULL)
        result = map_route((const uint8_t *)body, length, remote, hostname, control, peer);
    free(body);
    return result;
}

void tailscale_control_close(TailscaleControl *control)
{
    crypto_zero(control, sizeof(*control));
}
