#ifndef CONTROL_SOCKET_H
#define CONTROL_SOCKET_H

#include <pthread.h>
#include <stdint.h>

/* Callback type. The function receives a command string and writes
 * output via cmd_printf (see cmd_output.h). It must be safe to call
 * from multiple threads concurrently. */
typedef void (*ctrl_cmd_handler_t)(const char *command);

/* Start the control socket listener thread and the task queue
 * worker pool. The workers call handler() to execute commands.
 * Removes any stale socket file before binding.
 * Returns 0 on success, -1 on error. */
int ctrl_start(const char *socket_path, ctrl_cmd_handler_t handler);

/* Stop the listener, shut down workers, disconnect all clients,
 * remove socket file. */
void ctrl_stop(void);

/* Push an event string to all connected event subscribers.
 * Safe to call from any thread. Format: "type:message" */
void ctrl_push_event(const char *event);

#endif