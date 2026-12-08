#include "irx_imports.h"
#include "derp.h"

typedef enum
{
    TCP_IDLE,
    TCP_CONNECTING,
    TCP_CANCELLED,
    TCP_COMPLETE,
} ConnectState;

// Legacy lwIP blocks in connect. A timed-out job must leave a worker for the next relay.
static struct ConnectJob
{
    struct sockaddr_in address;
    int wake;
    int fd;
    ConnectState state;
    bool available;
} jobs[TAILSCALE_RELAY_COUNT];

static struct ConnectJob *current;

static void connect_worker(void *argument)
{
    struct ConnectJob *job = argument;
    for (;;) {
        WaitSema(job->wake);
        int fd = lwip_socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (fd >= 0 && (fd >= FD_SETSIZE ||
                           lwip_connect(fd, (struct sockaddr *)&job->address, sizeof(job->address)) != 0)) {
            lwip_close(fd);
            fd = -1;
        }

        int irq;
        CpuSuspendIntr(&irq);
        bool cancelled = job->state == TCP_CANCELLED;
        job->fd = fd;
        job->state = cancelled ? TCP_IDLE : TCP_COMPLETE;
        CpuResumeIntr(irq);
        if (cancelled && fd >= 0)
            lwip_close(fd);
    }
}

void derp_tcp_init(void)
{
    for (unsigned int i = 0; i < TAILSCALE_RELAY_COUNT; i++) {
        struct ConnectJob *job = &jobs[i];
        iop_sema_t sema = {.initial = 0, .max = 1};
        job->wake = CreateSema(&sema);
        if (job->wake < 0)
            continue;
        iop_thread_t thread = {.attr = TH_C, .thread = connect_worker, .priority = 54, .stacksize = 0xa00};
        int id = CreateThread(&thread);
        if (id >= 0 && StartThread(id, job) == 0) {
            job->available = true;
        } else {
            if (id >= 0)
                DeleteThread(id);
            DeleteSema(job->wake);
        }
    }
}

bool derp_tcp_start(const TailscaleRelay *relay)
{
    for (unsigned int i = 0; i < TAILSCALE_RELAY_COUNT; i++) {
        struct ConnectJob *job = &jobs[i];
        int irq;
        CpuSuspendIntr(&irq);
        bool available = job->available && job->state == TCP_IDLE;
        if (available) {
            memset(&job->address, 0, sizeof(job->address));
            job->address.sin_family = AF_INET;
            job->address.sin_port = __builtin_bswap16(relay->port);
            memcpy(&job->address.sin_addr.s_addr, relay->ipv4, 4);
            job->state = TCP_CONNECTING;
        }
        CpuResumeIntr(irq);
        if (available) {
            current = job;
            SignalSema(job->wake);
            return true;
        }
    }
    return false;
}

int derp_tcp_connect(void)
{
    if (current == NULL)
        return -1;
    int irq;
    CpuSuspendIntr(&irq);
    int fd = -2;
    if (current->state == TCP_COMPLETE) {
        fd = current->fd;
        current->state = TCP_IDLE;
        current = NULL;
    }
    CpuResumeIntr(irq);
    return fd;
}

void derp_tcp_cancel(void)
{
    if (current == NULL)
        return;
    int irq;
    CpuSuspendIntr(&irq);
    int fd = -1;
    if (current->state == TCP_COMPLETE) {
        fd = current->fd;
        current->state = TCP_IDLE;
    } else {
        current->state = TCP_CANCELLED;
    }
    current = NULL;
    CpuResumeIntr(irq);
    if (fd >= 0)
        lwip_close(fd);
}

void derp_tcp_close(int fd)
{
    lwip_close(fd);
}

static int socket_ready(int fd, bool writing)
{
#ifdef TAILSCALE_LEGACY_IP
    return lwip_socket_ready(fd, writing);
#else
    fd_set ready;
    FD_ZERO(&ready);
    FD_SET(fd, &ready);
    struct timeval timeout = {0};
    return lwip_select(fd + 1, writing ? NULL : &ready, writing ? &ready : NULL, NULL, &timeout);
#endif
}

int derp_tcp_read(int fd, void *data, size_t length)
{
    int status = socket_ready(fd, false);
    if (status <= 0)
        return status == 0 ? -2 : -1;
    return lwip_recv(fd, data, length, MSG_DONTWAIT);
}

int derp_tcp_write(int fd, const void *data, size_t length)
{
    int status = socket_ready(fd, true);
    if (status <= 0)
        return status == 0 ? -2 : -1;
    // A legacy writable socket has at least one TCP segment available.
    if (length > 1460)
        length = 1460;
    return lwip_send(fd, (void *)data, length, 0);
}
