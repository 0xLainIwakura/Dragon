#ifndef TASK_QUEUE_H
#define TASK_QUEUE_H

#include <pthread.h>
#include <stdint.h>
#include <stddef.h>

#define TQ_MAX_QUEUE    256
#define TQ_MAX_WORKERS  8

/* Task states */
#define TASK_PENDING    0
#define TASK_RUNNING    1
#define TASK_DONE       2

/* A single queued task. Created by tq_submit, freed by tq_free. */
typedef struct {
    uint64_t        id;
    char           *command;    /* the command string (malloc'd copy) */
    int             state;      /* TASK_PENDING -> TASK_RUNNING -> TASK_DONE */
    int             status;     /* 0 = ok, 1 = error */
    char           *output;     /* captured output (malloc'd, caller frees via tq_free) */
    size_t          output_len;
    pthread_mutex_t mu;
    pthread_cond_t  done_cond;  /* signaled when state becomes TASK_DONE */
} Task;

/* Callback type. Same as ctrl_cmd_handler_t.
 * The function runs the command and writes output via cmd_printf. */
typedef void (*tq_handler_t)(const char *command);

/* Start the task queue with num_workers threads.
 * handler is the function that executes commands (handle_command).
 * Returns 0 on success, -1 on error. */
int tq_init(int num_workers, tq_handler_t handler);

/* Stop all workers and clean up. Waits for running tasks to finish. */
void tq_shutdown(void);

/* Submit a command to the queue. Returns a Task pointer.
 * The caller must call tq_wait() then tq_free() when done.
 * Returns NULL if the queue is full. */
Task *tq_submit(const char *command);

/* Block until the task is done. After this call, task->output
 * and task->status are valid. */
void tq_wait(Task *task);

/* Free a completed task. Must be called after tq_wait(). */
void tq_free(Task *task);

#endif