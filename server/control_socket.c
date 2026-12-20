#include "control_socket.h"
#include "task_queue.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <sys/time.h>

#define CTRL_MAX_SUBSCRIBERS 32
#define CTRL_MAX_CMD_LEN     8192
#define CTRL_BACKLOG         16
#define CTRL_MODE_CMD        0x01
#define CTRL_MODE_EVENT      0x02
#define CTRL_NUM_WORKERS     4

/* Internal state. */
static int                g_listen_fd = -1;
static char              *g_socket_path = NULL;
static volatile int       g_running = 0;
static pthread_t          g_listener_tid;

/* Event subscriber file descriptors. */
static int             g_evt_fds[CTRL_MAX_SUBSCRIBERS];
static int             g_evt_count = 0;
static pthread_mutex_t g_evt_mutex = PTHREAD_MUTEX_INITIALIZER;

/* ----------------------------------------------------------------
 * Wire helpers
 * ---------------------------------------------------------------- */

/* Send a length-prefixed frame. Returns 0 on success, -1 on error. */
static int send_frame(int fd, const void *data, uint32_t len)
{
    uint32_t net_len = htonl(len);
    if (send(fd, &net_len, 4, MSG_NOSIGNAL) != 4)
        return -1;

    uint32_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, (const char *)data + sent,
                         len - sent, MSG_NOSIGNAL);
        if (n <= 0)
            return -1;
        sent += (uint32_t)n;
    }
    return 0;
}

/* Receive a length-prefixed frame into a malloc'd buffer.
 * Caller must free *out. Returns 0 on success, -1 on error. */
static int recv_frame(int fd, char **out, uint32_t *out_len)
{
    uint32_t net_len;
    ssize_t n = recv(fd, &net_len, 4, MSG_WAITALL);
    if (n != 4)
        return -1;

    uint32_t len = ntohl(net_len);
    if (len > CTRL_MAX_CMD_LEN)
        return -1;

    char *buf = malloc(len + 1);
    if (!buf)
        return -1;

    uint32_t got = 0;
    while (got < len) {
        n = recv(fd, buf + got, len - got, 0);
        if (n <= 0) {
            free(buf);
            return -1;
        }
        got += (uint32_t)n;
    }
    buf[len] = '\0';

    *out = buf;
    *out_len = len;
    return 0;
}

/* ----------------------------------------------------------------
 * Client handlers
 * ---------------------------------------------------------------- */

/* Handle a command-mode client. Runs in its own thread.
 * Reads commands, submits them to the task queue, waits for
 * the result, and sends it back. Multiple command connections
 * can run in parallel because the task queue uses a worker pool
 * with per-thread output capture (no global mutex). */
static void handle_cmd_client(int fd)
{
    char    *cmd = NULL;
    uint32_t cmd_len;

    while (g_running) {
        if (recv_frame(fd, &cmd, &cmd_len) < 0)
            break;

        /* submit to the task queue */
        Task *t = tq_submit(cmd);
        free(cmd);
        cmd = NULL;

        if (!t) {
            /* queue is full, send error */
            uint8_t status = 1;
            const char *err = "task queue full";
            if (send(fd, &status, 1, MSG_NOSIGNAL) != 1)
                break;
            if (send_frame(fd, err, (uint32_t)strlen(err)) < 0)
                break;
            continue;
        }

        /* wait for the worker to finish */
        tq_wait(t);

        /* send response: [status byte][length-prefixed output] */
        uint8_t status = (uint8_t)t->status;
        if (send(fd, &status, 1, MSG_NOSIGNAL) != 1) {
            tq_free(t);
            break;
        }

        uint32_t out_len = t->output ? (uint32_t)t->output_len : 0;
        if (send_frame(fd, t->output ? t->output : "", out_len) < 0) {
            tq_free(t);
            break;
        }

        tq_free(t);
    }

    close(fd);
}

/* Handle an event-mode client. Runs in its own thread.
 * Adds the fd to the subscriber list and waits for disconnect. */
static void handle_evt_client(int fd)
{
    /* set a send timeout so ctrl_push_event never blocks forever */
    struct timeval tv;
    tv.tv_sec  = 10;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    /* increase send buffer for small bursts */
    int sndbuf = 262144;
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    /* Register as event subscriber. */
    pthread_mutex_lock(&g_evt_mutex);
    if (g_evt_count >= CTRL_MAX_SUBSCRIBERS) {
        pthread_mutex_unlock(&g_evt_mutex);
        close(fd);
        return;
    }
    g_evt_fds[g_evt_count++] = fd;
    pthread_mutex_unlock(&g_evt_mutex);

    /* Block until client disconnects. */
    char dummy;
    while (recv(fd, &dummy, 1, 0) > 0) {}

    /* Remove from subscriber list. */
    pthread_mutex_lock(&g_evt_mutex);
    for (int i = 0; i < g_evt_count; i++) {
        if (g_evt_fds[i] == fd) {
            g_evt_fds[i] = g_evt_fds[--g_evt_count];
            break;
        }
    }
    pthread_mutex_unlock(&g_evt_mutex);

    close(fd);
}

/* Thread wrappers for pthread_create. */
static void *cmd_thread_fn(void *arg)
{
    int fd = (int)(intptr_t)arg;
    handle_cmd_client(fd);
    return NULL;
}

static void *evt_thread_fn(void *arg)
{
    int fd = (int)(intptr_t)arg;
    handle_evt_client(fd);
    return NULL;
}

/* ----------------------------------------------------------------
 * Listener thread
 * ---------------------------------------------------------------- */

static void *listener_fn(void *arg)
{
    (void)arg;

    while (g_running) {
        int client_fd = accept(g_listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (g_running && errno != EINTR)
                perror("[ctrl] accept failed");
            continue;
        }

        /* First byte from client selects the mode. */
        uint8_t mode;
        if (recv(client_fd, &mode, 1, MSG_WAITALL) != 1) {
            close(client_fd);
            continue;
        }

        pthread_t tid;
        if (mode == CTRL_MODE_CMD) {
            pthread_create(&tid, NULL, cmd_thread_fn,
                           (void *)(intptr_t)client_fd);
            pthread_detach(tid);
        } else if (mode == CTRL_MODE_EVENT) {
            pthread_create(&tid, NULL, evt_thread_fn,
                           (void *)(intptr_t)client_fd);
            pthread_detach(tid);
        } else {
            close(client_fd);
        }
    }

    return NULL;
}

/* ----------------------------------------------------------------
 * Public API
 * ---------------------------------------------------------------- */

int ctrl_start(const char *socket_path, ctrl_cmd_handler_t handler)
{
    if (!socket_path || !handler)
        return -1;

    /* Ignore SIGPIPE so writing to a dead client does not kill us. */
    signal(SIGPIPE, SIG_IGN);

    /* Remove stale socket file if it exists. */
    unlink(socket_path);

    g_socket_path = strdup(socket_path);

    /* Start the task queue worker pool.
     * Workers call handler() to execute commands. */
    if (tq_init(CTRL_NUM_WORKERS, handler) != 0) {
        fprintf(stderr, "[ctrl] failed to start task queue\n");
        free(g_socket_path);
        g_socket_path = NULL;
        return -1;
    }

    /* Create the Unix domain socket. */
    g_listen_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (g_listen_fd < 0) {
        perror("[ctrl] socket");
        tq_shutdown();
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, socket_path, sizeof(addr.sun_path) - 1);

    if (bind(g_listen_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("[ctrl] bind");
        close(g_listen_fd);
        g_listen_fd = -1;
        tq_shutdown();
        return -1;
    }

    if (listen(g_listen_fd, CTRL_BACKLOG) < 0) {
        perror("[ctrl] listen");
        close(g_listen_fd);
        g_listen_fd = -1;
        tq_shutdown();
        return -1;
    }

    g_running = 1;
    if (pthread_create(&g_listener_tid, NULL, listener_fn, NULL) != 0) {
        perror("[ctrl] pthread_create");
        close(g_listen_fd);
        g_listen_fd = -1;
        g_running = 0;
        tq_shutdown();
        return -1;
    }

    fprintf(stderr, "[ctrl] listening on %s (%d workers)\n",
            socket_path, CTRL_NUM_WORKERS);
    return 0;
}

void ctrl_stop(void)
{
    g_running = 0;

    if (g_listen_fd >= 0) {
        shutdown(g_listen_fd, SHUT_RDWR);
        close(g_listen_fd);
        g_listen_fd = -1;
    }

    pthread_join(g_listener_tid, NULL);

    /* Shut down the task queue (waits for running tasks to finish) */
    tq_shutdown();

    /* Close all event subscribers. */
    pthread_mutex_lock(&g_evt_mutex);
    for (int i = 0; i < g_evt_count; i++)
        close(g_evt_fds[i]);
    g_evt_count = 0;
    pthread_mutex_unlock(&g_evt_mutex);

    /* Remove socket file. */
    if (g_socket_path) {
        unlink(g_socket_path);
        free(g_socket_path);
        g_socket_path = NULL;
    }

    fprintf(stderr, "[ctrl] stopped\n");
}

void ctrl_push_event(const char *event)
{
    if (!event)
        return;

    uint32_t len = (uint32_t)strlen(event);

    pthread_mutex_lock(&g_evt_mutex);
    for (int i = 0; i < g_evt_count; i++) {
        if (send_frame(g_evt_fds[i], event, len) < 0) {
            /* Client is gone. Remove it. */
            close(g_evt_fds[i]);
            g_evt_fds[i] = g_evt_fds[--g_evt_count];
            i--;
        }
    }
    pthread_mutex_unlock(&g_evt_mutex);
}