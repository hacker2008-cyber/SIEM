#ifndef SECTOOL_H
#define SECTOOL_H

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#define SECTOOL_VERSION "1.0.0"
#define DEFAULT_HTTP_PORT 8080
#define DEFAULT_DB_PATH "sectool.db"
#define MAX_RECENT_PACKETS 500
#define MAX_BLOCKLIST 256
#define MAX_TRACKED_IPS 512
#define MAX_TRACKED_PORTS 64
#define MAX_IFACES 32

typedef enum {
    PROTO_OTHER = 0,
    PROTO_TCP   = 1,
    PROTO_UDP   = 2,
    PROTO_ICMP  = 3
} ProtocolType;

typedef enum {
    MODE_IDS_PASSIVE = 0,
    MODE_IPS_ACTIVE  = 1
} SecurityMode;

typedef enum {
    SEV_LOW      = 0,
    SEV_MEDIUM   = 1,
    SEV_HIGH     = 2,
    SEV_CRITICAL = 3
} SeverityLevel;

typedef struct {
    uint64_t id;
    time_t timestamp;
    char timestamp_str[32];
    char src_ip[64];
    char dst_ip[64];
    uint16_t src_port;
    uint16_t dst_port;
    ProtocolType protocol;
    char proto_name[16];
    uint32_t length;
    uint8_t tcp_flags;
    char info[128];
    bool is_blocked;
} PacketEvent;

typedef struct {
    uint64_t id;
    time_t timestamp;
    char timestamp_str[32];
    char rule_id[32];
    char rule_name[64];
    SeverityLevel severity;
    char severity_str[16];
    char src_ip[64];
    char dst_ip[64];
    uint16_t dst_port;
    char description[256];
    char action_taken[64];
} AlertEvent;

typedef struct {
    char ip[64];
    char reason[192];
    char blocked_at[32];
    char unblocked_at[32];
    char fw_rule_name[96];
    char fw_status[64]; /* APPLIED, SIMULATED, UNBLOCKED, ERROR */
    bool active;
    uint64_t blocked_packets;
} BlockEntry;

typedef struct {
    char name[256];
    char description[256];
    char ipv4[64];
    bool is_loopback;
} NetInterfaceInfo;

typedef struct {
    uint64_t total_packets;
    uint64_t total_bytes;
    uint64_t tcp_packets;
    uint64_t udp_packets;
    uint64_t icmp_packets;
    uint64_t other_packets;
    uint64_t total_alerts;
    uint64_t critical_alerts;
    uint64_t high_alerts;
    uint64_t medium_alerts;
    uint64_t low_alerts;
    uint64_t blocked_packets;
    uint32_t active_blocked_ips;
    uint64_t packets_last_sec;
    uint64_t bytes_last_sec;
    time_t start_time;
    SecurityMode mode;
    bool capture_running;
    bool npcap_available;
    bool firewall_admin;
    char active_iface[256];
    char active_iface_desc[256];
} SiemStats;

/* Global state accessors */
extern CRITICAL_SECTION g_state_lock;
extern SiemStats g_stats;

/* Database module (src/db.c) */
int db_init(const char *db_path);
void db_close(void);
void db_insert_packet(const PacketEvent *pkt);
void db_insert_alert(const AlertEvent *alert);
void db_insert_log(const char *event_type, const char *severity, const char *src_ip, const char *message, const char *source_module);
void db_upsert_block(const BlockEntry *entry);
void db_mark_unblocked(const char *ip, const char *unblocked_at);
void db_increment_blocked_count(const char *ip);
int db_load_active_blocks(BlockEntry *out_entries, int max_entries);
void db_load_initial_counts(SiemStats *stats);

int db_query_packets_json(char *buf, size_t buf_size, int limit, const char *proto_filter);
int db_query_alerts_json(char *buf, size_t buf_size, int limit, const char *sev_filter);
int db_query_blocklist_json(char *buf, size_t buf_size);
int db_query_logs_json(char *buf, size_t buf_size, int limit, const char *search_q);
int db_query_analytics_json(char *buf, size_t buf_size);
int db_query_preview_json(char *buf, size_t buf_size);

/* Capture module (src/capture.c) */
int capture_init(void);
int capture_list_interfaces(NetInterfaceInfo *out_ifaces, int max_ifaces);
int capture_start(const char *iface_name);
void capture_stop(void);
void capture_cleanup(void);
void capture_process_packet(PacketEvent *pkt);
int capture_get_recent_packets_json(char *buf, size_t buf_size, int limit, const char *proto_filter);
void capture_tick_throughput(void);

/* IDS & Correlation module (src/ids_correlator.c) */
void ids_init(void);
void ids_analyze_packet(const PacketEvent *pkt);
void ids_raise_alert(const char *rule_id, const char *rule_name, SeverityLevel sev,
                     const char *src_ip, const char *dst_ip, uint16_t dst_port,
                     const char *description);

/* IPS & Firewall module (src/ips.c) */
void ips_init(void);
bool ips_is_ip_blocked(const char *ip);
void ips_set_mode(SecurityMode mode);
int ips_block_ip(const char *ip, const char *reason, bool force_block);
int ips_unblock_ip(const char *ip);
int ips_verify_rule(const char *ip, char *status_out, size_t status_len);
void ips_record_blocked_packet(const char *ip);
int ips_get_blocklist_json(char *buf, size_t buf_size);

/* Simulation / controlled test helper (src/capture.c) */
int simulate_scenario(const char *scenario);

/* HTTP server (src/http_server.c) & Embedded Web UI (src/web_ui.c) */
int http_server_start(int port);
void http_server_stop(void);
void web_ui_send_html(SOCKET client);

/* Utility helpers */
void format_timestamp(time_t t, char *buf, size_t len);
const char *proto_to_str(ProtocolType p);
const char *severity_to_str(SeverityLevel s);
int json_escape(const char *src, char *dst, size_t dst_size);
bool is_valid_ipv4(const char *ip);
bool is_local_or_protected_ip(const char *ip);

#endif /* SECTOOL_H */
