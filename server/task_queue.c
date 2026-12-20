#include "task_queue.h"
#include "cmd_output.h"
#include "control_socket.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Thread-local output stream definition. Declared extern in cmd_output.h. */
__thread FILE *cmd_output_stream = NULL;

/* ----------------------------------------------------------------
 * Internal queue structure
 * ---------------------------------------------------------------- */

static Task           *g_queue[TQ_MAX_QUEUE];
static int             g_head = 0;
static int             g_tail = 0;
static int             g_count = 0;
static pthread_mutex_t g_queue_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_queue_not_empty = PTHREAD_COND_INITIALIZER;

static pthread_t       g_workers[TQ_MAX_WORKERS];
static int             g_num_workers = 0;
static volatile int    g_running = 0;
static uint64_t        g_next_id = 1;
static tq_handler_t    g_handler = NULL;

/* ----------------------------------------------------------------
 * Queue helpers (must hold g_queue_mu)
 * ---------------------------------------------------------------- */

static int queue_full(void)
{
    return g_count >= TQ_MAX_QUEUE;
}

static void queue_push(Task *t)
{
    g_queue[g_tail] = t;
    g_tail = (g_tail + 1) % TQ_MAX_QUEUE;
    g_count++;
}

static Task *queue_pop(void)
{
    if (g_count == 0)
        return NULL;
    Task *t = g_queue[g_head];
    g_head = (g_head + 1) % TQ_MAX_QUEUE;
    g_count--;
    return t;
}

/* ----------------------------------------------------------------
 * Worker thread
 * ---------------------------------------------------------------- */

static void *worker_fn(void *arg)
{
    int worker_id = (int)(intptr_t)arg;
    (void)worker_id;

    while (1) {
        /* wait for a task */
        pthread_mutex_lock(&g_queue_mu);
        while (g_count == 0 && g_running)
            pthread_cond_wait(&g_queue_not_empty, &g_queue_mu);

        if (!g_running && g_count == 0) {
            pthread_mutex_unlock(&g_queue_mu);
            break;
        }

        Task *t = queue_pop();
        pthread_mutex_unlock(&g_queue_mu);

        if (!t)
            continue;

        /* mark as running */
        pthread_mutex_lock(&t->mu);
        t->state = TASK_RUNNING;
        pthread_mutex_unlock(&t->mu);

        /* set up per-thread output capture */
        char  *buf = NULL;
        size_t buf_size = 0;
        FILE  *mem = open_memstream(&buf, &buf_size);

        if (mem) {
            cmd_output_stream = mem;
        }

        /* execute the command. all cmd_printf calls go to our memstream. */
        g_handler(t->command);

        /* collect output */
        if (mem) {
            fflush(mem);
            cmd_output_stream = NULL;
            fclose(mem);
        }

        /* store result and wake up the waiter */
        pthread_mutex_lock(&t->mu);
        t->output = buf ? buf : strdup("");
        t->output_len = buf ? buf_size : 0;
        t->status = 0;
        t->state = TASK_DONE;
        pthread_cond_signal(&t->done_cond);
        pthread_mutex_unlock(&t->mu);

        /* push an event so the Go bridge knows a task finished.
         * the actual result goes through the command connection,
         * but this event lets WebSocket clients see activity. */
        char ev[128];
        snprintf(ev, sizeof(ev), "task_done:%lu", (unsigned long)t->id);
        ctrl_push_event(ev);
    }

    return NULL;
}

/* ----------------------------------------------------------------
 * Public API
 * ---------------------------------------------------------------- */

int tq_init(int num_workers, tq_handler_t handler)
{
    if (!handler || num_workers <= 0 || num_workers > TQ_MAX_WORKERS)
        return -1;

    g_handler = handler;
    g_running = 1;
    g_num_workers = num_workers;

    for (int i = 0; i < num_workers; i++) {
        if (pthread_create(&g_workers[i], NULL, worker_fn,
                           (void *)(intptr_t)i) != 0) {
            fprintf(stderr, "[task_queue] failed to create worker %d\n", i);
            g_num_workers = i;
            return -1;
        }
    }

    fprintf(stderr, "[task_queue] started %d workers\n", num_workers);
    return 0;
}

void tq_shutdown(void)
{
    g_running = 0;

    /* wake up all workers so they can exit */
    pthread_mutex_lock(&g_queue_mu);
    pthread_cond_broadcast(&g_queue_not_empty);
    pthread_mutex_unlock(&g_queue_mu);

    for (int i = 0; i < g_num_workers; i++)
        pthread_join(g_workers[i], NULL);

    /* free any remaining tasks in the queue */
    pthread_mutex_lock(&g_queue_mu);
    while (g_count > 0) {
        Task *t = queue_pop();
        if (t) {
            free(t->command);
            free(t->output);
            pthread_mutex_destroy(&t->mu);
            pthread_cond_destroy(&t->done_cond);
            free(t);
        }
    }
    pthread_mutex_unlock(&g_queue_mu);

    fprintf(stderr, "[task_queue] shut down\n");
}

Task *tq_submit(const char *command)
{
    Task *t = calloc(1, sizeof(Task));
    if (!t)
        return NULL;

    pthread_mutex_init(&t->mu, NULL);
    pthread_cond_init(&t->done_cond, NULL);
    t->command = strdup(command);
    t->state = TASK_PENDING;

    pthread_mutex_lock(&g_queue_mu);

    if (queue_full()) {
        pthread_mutex_unlock(&g_queue_mu);
        free(t->command);
        pthread_mutex_destroy(&t->mu);
        pthread_cond_destroy(&t->done_cond);
        free(t);
        return NULL;
    }

    t->id = g_next_id++;
    queue_push(t);
    pthread_cond_signal(&g_queue_not_empty);
    pthread_mutex_unlock(&g_queue_mu);

    return t;
}

void tq_wait(Task *task)
{
    if (!task)
        return;

    pthread_mutex_lock(&task->mu);
    while (task->state != TASK_DONE)
        pthread_cond_wait(&task->done_cond, &task->mu);
    pthread_mutex_unlock(&task->mu);
}

void tq_free(Task *task)
{
    if (!task)
        return;

    free(task->command);
    free(task->output);
    pthread_mutex_destroy(&task->mu);
    pthread_cond_destroy(&task->done_cond);
    free(task);
}