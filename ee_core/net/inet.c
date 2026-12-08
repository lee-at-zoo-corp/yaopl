#include <stddef.h>
#include "lwip/inet.h"
#include "lwip/pbuf.h"

u16_t htons(u16_t value) { return __builtin_bswap16(value); }
u16_t ntohs(u16_t value) { return __builtin_bswap16(value); }
u32_t htonl(u32_t value) { return __builtin_bswap32(value); }
u32_t ntohl(u32_t value) { return __builtin_bswap32(value); }

static u32_t add_bytes(u32_t sum, const u8_t *bytes, u16_t length, unsigned int *odd)
{
    for (u16_t i = 0; i < length; ++i) {
        sum += (u32_t)bytes[i] << (*odd ? 0 : 8);
        *odd ^= 1;
    }
    return sum;
}

static u16_t finish(u32_t sum)
{
    while (sum >> 16)
        sum = (sum >> 16) + (sum & 0xffff);
    return __builtin_bswap16((u16_t)~sum);
}

u16_t inet_chksum(void *data, u16_t length)
{
    unsigned int odd = 0;
    return finish(add_bytes(0, data, length, &odd));
}

u16_t inet_chksum_pbuf(struct pbuf *p)
{
    unsigned int odd = 0;
    u32_t sum = 0;
    for (; p != NULL; p = p->next)
        sum = add_bytes(sum, p->payload, p->len, &odd);
    return finish(sum);
}

u16_t inet_chksum_pseudo(struct pbuf *p, struct ip_addr *src, struct ip_addr *dest, u8_t proto, u16_t length)
{
    unsigned int odd = 0;
    u32_t sum = add_bytes(proto + length, (const u8_t *)&src->addr, sizeof(src->addr), &odd);
    sum = add_bytes(sum, (const u8_t *)&dest->addr, sizeof(dest->addr), &odd);
    for (; p != NULL; p = p->next)
        sum = add_bytes(sum, p->payload, p->len, &odd);
    return finish(sum);
}
