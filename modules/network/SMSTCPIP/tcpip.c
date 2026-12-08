/*
 * Copyright (c) 2001-2003 Swedish Institute of Computer Science.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT
 * SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING
 * IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY
 * OF SUCH DAMAGE.
 *
 * This file is part of the lwIP TCP/IP stack.
 *
 * Author: Adam Dunkels <adam@sics.se>
 *
 */

#include "lwip/opt.h"

#include "lwip/sys.h"

#include "lwip/memp.h"
#include "lwip/pbuf.h"

#include "lwip/ip.h"
#include "lwip/udp.h"
#include "lwip/tcp.h"

#include "lwip/tcpip.h"

#include <thsemap.h>

#ifdef EE_TCP_LAN
#include "lwip/timers.h"
#include "ps2ip_internal.h"
#include <sysclib.h>
#include "../common/ee_tcp_bridge.h"
#endif

static void (*tcpip_init_done)(void *arg) = NULL;
static void *tcpip_init_done_arg;
sys_mbox_t g_TCPIPMBox;

#if LWIP_TCPIP_CORE_LOCKING
/** The global semaphore to lock the stack. */
sys_sem_t lock_tcpip_core;
#endif /* LWIP_TCPIP_CORE_LOCKING */

#ifdef EE_TCP_LAN
// Route the EE's reserved TCP ports through its IP mailbox. ARP, other TCP
// connections and UDP continue through the ordinary IOP network stack.
int eeTcpLanReceive(struct pbuf *packet, struct netif *interface)
{
    if (!eeTcpBridgeActive() || interface != netif_default || packet->len < sizeof(struct ip_hdr))
        return false;

    const struct ip_hdr *ip = packet->payload;
    unsigned int header = IPH_HL(ip) * 4;
    if (IPH_V(ip) != 4 || IPH_PROTO(ip) != IP_PROTO_TCP || header < sizeof(*ip) ||
        header + 4 > packet->len || ip->dest.addr != interface->ip_addr.addr)
        return false;
    const uint8_t *tcp = (const uint8_t *)ip + header;
    unsigned int port = (tcp[2] << 8) | tcp[3];
    if (port - EE_TCP_LAN_FIRST_PORT >= EE_TCP_LAN_PORT_COUNT)
        return false;

    unsigned int length = ntohs(IPH_LEN(ip));
    if (length <= packet->len)
        eeTcpBridgeReceive(packet->payload, length);
    pbuf_free(packet);
    return true;
}

static bool sendEeTcp(const void *data, unsigned int length)
{
    if (netif_default == NULL || length < sizeof(struct ip_hdr))
        return false;
    const struct ip_hdr *header = data;
    struct ip_addr destination = header->dest;
    struct pbuf *packet = pbuf_alloc(PBUF_LINK, length, PBUF_RAM);
    if (packet == NULL)
        return false;
    memcpy(packet->payload, data, length);
    err_t result = netif_default->output(netif_default, packet, &destination);
    pbuf_free(packet);
    return result == ERR_OK;
}

static void serviceEeTcp(void)
{
    if (!eeTcpBridgeActive())
        return;
    // Flush a short burst before waiting for another packet or running a control request.
    if (!ps2ip_has_queued_input())
        eeTcpBridgeFlush();
    eeTcpBridgeDrain(sendEeTcp);
}

static void pollEeTcp(void *unused)
{
    (void)unused;
    serviceEeTcp();
    if (eeTcpBridgeActive())
        sys_timeout(2, pollEeTcp, NULL);
}

struct EeTcpLanRequest
{
    uint32_t ring;
    int result;
    sys_sem_t done;
};

static void setEeTcpLanRing(void *argument)
{
    struct EeTcpLanRequest *request = argument;
    sys_untimeout(pollEeTcp, NULL);
    request->result = eeTcpBridgeSetRing(request->ring);
    pollEeTcp(NULL);
    sys_sem_signal(request->done);
}

int eeTcpLanSetRing(uint32_t address)
{
    struct tcpip_msg *msg = memp_malloc(MEMP_TCPIP_MSG);
    if (msg == NULL)
        return -1;
    struct EeTcpLanRequest request = {.ring = address, .done = sys_sem_new(0)};
    if (request.done < 0) {
        memp_free(MEMP_TCPIP_MSG, msg);
        return -1;
    }

    msg->type = TCPIP_MSG_CALLBACK;
    msg->msg.cb.f = setEeTcpLanRing;
    msg->msg.cb.ctx = &request;
    sys_mbox_post(g_TCPIPMBox, msg);
    sys_sem_wait(request.done);
    sys_sem_free(request.done);
    return request.result;
}
#endif

static void tcpip_thread(void *arg)
{

    struct tcpip_msg *msg;

    ip_init();
#if LWIP_UDP
    udp_init();
#endif /* LWIP_UDP */
#if LWIP_TCP
    tcp_init();
#endif /* LWIP_TCP */
#if LWIP_TIMERS
    sys_timeouts_init();
#endif /* LWIP_TIMERS */

    tcpip_init_done(tcpip_init_done_arg);

    LOCK_TCPIP_CORE();
    while (1) {
        UNLOCK_TCPIP_CORE();
        sys_timeouts_mbox_fetch(g_TCPIPMBox, (void *)&msg);
        LOCK_TCPIP_CORE();

        switch (msg->type) {
#if !LWIP_TCPIP_CORE_LOCKING
            case TCPIP_MSG_API:
                api_msg_input(msg->msg.apimsg);
                break;
#endif /* !LWIP_TCPIP_CORE_LOCKING */

#if !LWIP_TCPIP_CORE_LOCKING_INPUT
            case TCPIP_MSG_INPUT:
                ip_input(msg->msg.inp.p, msg->msg.inp.netif);
                break;
#ifdef TAILSCALE_LEGACY_IP
            case TCPIP_MSG_INPUT_BATCH: {
                struct pbuf *packet = msg->msg.inp.p;
                do {
                    struct pbuf *next = packet->next;
                    packet->next = NULL;
                    ip_input(packet, msg->msg.inp.netif);
                    packet = next;
                } while (packet != NULL);
                break;
            }
#endif
#endif /* !LWIP_TCPIP_CORE_LOCKING_INPUT */

            case TCPIP_MSG_CALLBACK:
                msg->msg.cb.f(msg->msg.cb.ctx);
                break;

        } /* end switch */

        memp_free(MEMP_TCPIP_MSG, msg);
#ifdef EE_TCP_LAN
        serviceEeTcp();
#endif

    } /* end while */

} /* end tcpip_thread */

err_t tcpip_input(struct pbuf *p, struct netif *inp)
{

#if LWIP_TCPIP_CORE_LOCKING_INPUT
    err_t ret;
    LOCK_TCPIP_CORE();
    ret = ip_input(p, inp);
    UNLOCK_TCPIP_CORE();
    return ret;
#else  /* LWIP_TCPIP_CORE_LOCKING_INPUT */
    struct tcpip_msg *msg = memp_malloc(MEMP_TCPIP_MSG);

    if (msg) {

        msg->type = TCPIP_MSG_INPUT;
        msg->msg.inp.p = p;
        msg->msg.inp.netif = inp;
        sys_mbox_post(g_TCPIPMBox, msg);

        return ERR_OK;

    } else {

        pbuf_free(p);
        return ERR_MEM;

    } /* end else */
#endif /* LWIP_TCPIP_CORE_LOCKING_INPUT */

} /* end tcpip_input */

#ifdef TAILSCALE_LEGACY_IP
// Each buffer in this list holds one complete IP packet. This call takes ownership.
err_t tcpip_input_batch(struct pbuf *packets, struct netif *netif)
{
    struct tcpip_msg *msg = memp_malloc(MEMP_TCPIP_MSG);
    if (msg == NULL) {
        do {
            struct pbuf *next = packets->next;
            packets->next = NULL;
            pbuf_free(packets);
            packets = next;
        } while (packets != NULL);
        return ERR_MEM;
    }

    msg->type = TCPIP_MSG_INPUT_BATCH;
    msg->msg.inp.p = packets;
    msg->msg.inp.netif = netif;
    sys_mbox_post(g_TCPIPMBox, msg);
    return ERR_OK;
}
#endif

void tcpip_apimsg(struct api_msg *apimsg)
{

#if LWIP_TCPIP_CORE_LOCKING
    LOCK_TCPIP_CORE();
    api_msg_input(apimsg);
    UNLOCK_TCPIP_CORE();
#else  /* LWIP_TCPIP_CORE_LOCKING */
    struct tcpip_msg *msg = memp_malloc(MEMP_TCPIP_MSG);

    if (msg) {

        msg->type = TCPIP_MSG_API;
        msg->msg.apimsg = apimsg;
        sys_mbox_post(g_TCPIPMBox, msg);
        sys_mbox_fetch(apimsg->msg.conn->mbox, NULL);
    }
#endif /* LWIP_TCPIP_CORE_LOCKING */

} /* end tcpip_apimsg */

void tcpip_init(void (*initfunc)(void *), void *arg)
{

    tcpip_init_done = initfunc;
    tcpip_init_done_arg = arg;

    g_TCPIPMBox = sys_mbox_new();
#if LWIP_TCPIP_CORE_LOCKING
    lock_tcpip_core = sys_sem_new(1);
#endif /* LWIP_TCPIP_CORE_LOCKING */

    sys_thread_new(tcpip_thread, NULL, TCPIP_THREAD_PRIO);

} /* end tcpip_init */
