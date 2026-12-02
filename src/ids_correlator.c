#include "sectool.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PORT_SCAN_WINDOW_SEC   10
#define PORT_SCAN_THRESHOLD    8
#define SYN_FLOOD_WINDOW_SEC   5
#define SYN_FLOOD_THRESHOLD    25
#define CONN_BURST_WINDOW_SEC  10
#define CONN_BURST_THRESHOLD   12
#define ICMP_FLOOD_WINDOW_SEC  5
#define ICMP_FLOOD_THRESHOLD   15
#define ALERT_COOLDOWN_SEC     15

typedef struct {
    uint16_t port;
    time_t ts;
} PortHit;

typedef struct {
    bool used;
    char src_ip[64];
    PortHit ports[MAX_TRACKED_PORTS];
    int port_count;

    time_t syn_times[64];
    int syn_count;

    time_t icmp_times[64];
    int icmp_count;

    uint16_t burst_port;
    time_t burst_times[32];
    int burst_count;

    time_t last_alert_portscan;
    time_t last_alert_synflood;
    time_t last_alert_burst;
    time_t last_alert_icmp;
    time_t last_alert_stealth;
} IpTracker;

static IpTracker g_trackers[MAX_TRACKED_IPS];
static CRITICAL_SECTION g_ids_lock;
static bool g_ids_init = false;
static uint64_t g_next_alert_id = 1;

void ids_init(void) {
    if (!g_ids_init) {
        InitializeCriticalSection(&g_ids_lock);
        g_ids_init = true;
    }
    EnterCriticalSection(&g_ids_lock);
    memset(g_trackers, 0, sizeof(g_trackers));
    LeaveCriticalSection(&g_ids_lock);
}

static IpTracker *get_or_create_tracker(const char *src_ip, time_t now) {
    int free_idx = -1;
    int oldest_idx = 0;
    time_t oldest_ts = now + 1;

    for (int i = 0; i < MAX_TRACKED_IPS; i++) {
        if (g_trackers[i].used && strcmp(g_trackers[i].src_ip, src_ip) == 0) {
            return &g_trackers[i];
        }
        if (!g_trackers[i].used && free_idx < 0) {
            free_idx = i;
        }
        if (g_trackers[i].used) {
            time_t t = g_trackers[i].last_alert_portscan;
            if (t < oldest_ts) {
                oldest_ts = t;
                oldest_idx = i;
            }
        }
    }

    int idx = (free_idx >= 0) ? free_idx : oldest_idx;
    memset(&g_trackers[idx], 0, sizeof(IpTracker));
    g_trackers[idx].used = true;
    snprintf(g_trackers[idx].src_ip, sizeof(g_trackers[idx].src_ip), "%s", src_ip);
    return &g_trackers[idx];
}

void ids_raise_alert(const char *rule_id, const char *rule_name, SeverityLevel sev,
                     const char *src_ip, const char *dst_ip, uint16_t dst_port,
                     const char *description) {
    AlertEvent alert;
    memset(&alert, 0, sizeof(alert));
    alert.id = g_next_alert_id++;
    alert.timestamp = time(NULL);
    format_timestamp(alert.timestamp, alert.timestamp_str, sizeof(alert.timestamp_str));
    snprintf(alert.rule_id, sizeof(alert.rule_id), "%s", rule_id);
    snprintf(alert.rule_name, sizeof(alert.rule_name), "%s", rule_name);
    alert.severity = sev;
    snprintf(alert.severity_str, sizeof(alert.severity_str), "%s", severity_to_str(sev));
    snprintf(alert.src_ip, sizeof(alert.src_ip), "%s", src_ip ? src_ip : "-");
    snprintf(alert.dst_ip, sizeof(alert.dst_ip), "%s", dst_ip ? dst_ip : "-");
    alert.dst_port = dst_port;
    snprintf(alert.description, sizeof(alert.description), "%s", description);

    if (g_stats.mode == MODE_IPS_ACTIVE && sev >= SEV_HIGH) {
        char reason[192];
        snprintf(reason, sizeof(reason), "[%s] %s", rule_id, rule_name);
        ips_block_ip(alert.src_ip, reason, false);
        snprintf(alert.action_taken, sizeof(alert.action_taken), "IPS Blocked IP");
    } else if (g_stats.mode == MODE_IPS_ACTIVE) {
        snprintf(alert.action_taken, sizeof(alert.action_taken), "Alert Logged (Monitored)");
    } else {
        snprintf(alert.action_taken, sizeof(alert.action_taken), "Alert Only (IDS Passive)");
    }

    EnterCriticalSection(&g_state_lock);
    g_stats.total_alerts++;
    switch (sev) {
        case SEV_CRITICAL: g_stats.critical_alerts++; break;
        case SEV_HIGH:     g_stats.high_alerts++; break;
        case SEV_MEDIUM:   g_stats.medium_alerts++; break;
        default:           g_stats.low_alerts++; break;
    }
    LeaveCriticalSection(&g_state_lock);

    db_insert_alert(&alert);

    char log_msg[384];
    snprintf(log_msg, sizeof(log_msg), "%s: %s (%s)", rule_name, description, alert.action_taken);
    db_insert_log("IDS_ALERT", alert.severity_str, alert.src_ip, log_msg, "IDS/CORRELATOR");

    printf("[ALERT][%s] %s | %s -> %s | %s\n",
           alert.severity_str, alert.rule_id, alert.src_ip, alert.dst_ip, alert.description);
}

void ids_analyze_packet(const PacketEvent *pkt) {
    if (!g_ids_init || !pkt || strlen(pkt->src_ip) == 0) return;

    time_t now = pkt->timestamp ? pkt->timestamp : time(NULL);

    EnterCriticalSection(&g_ids_lock);
    IpTracker *tr = get_or_create_tracker(pkt->src_ip, now);

    if (pkt->protocol == PROTO_TCP) {
        bool is_syn_only = (pkt->tcp_flags & 0x02) && !(pkt->tcp_flags & 0x10);
        bool is_xmas = (pkt->tcp_flags & 0x29) == 0x29; /* FIN|PSH|URG */
        bool is_null = (pkt->tcp_flags == 0);
        bool is_fin_only = (pkt->tcp_flags == 0x01);

        /* Rule IDS-105: Stealth TCP Scan Flags */
        if ((is_xmas || is_null || is_fin_only) &&
            (now - tr->last_alert_stealth >= ALERT_COOLDOWN_SEC)) {
            tr->last_alert_stealth = now;
            const char *scan_type = is_xmas ? "Xmas Tree (FIN/PSH/URG)" :
                                    is_null ? "TCP NULL Scan" : "TCP FIN Scan";
            char desc[256];
            snprintf(desc, sizeof(desc), "%s detected from %s targeting port %u",
                     scan_type, pkt->src_ip, pkt->dst_port);
            LeaveCriticalSection(&g_ids_lock);
            ids_raise_alert("IDS-105", "Stealth TCP Scan Pattern", SEV_HIGH,
                            pkt->src_ip, pkt->dst_ip, pkt->dst_port, desc);
            EnterCriticalSection(&g_ids_lock);
        }

        if (is_syn_only && pkt->dst_port > 0) {
            /* Prune expired port hits and count distinct ports within 10s */
            int write_pos = 0;
            bool port_exists = false;
            for (int i = 0; i < tr->port_count; i++) {
                if (now - tr->ports[i].ts <= PORT_SCAN_WINDOW_SEC) {
                    if (tr->ports[i].port == pkt->dst_port) {
                        tr->ports[i].ts = now;
                        port_exists = true;
                    }
                    tr->ports[write_pos++] = tr->ports[i];
                }
            }
            tr->port_count = write_pos;
            if (!port_exists && tr->port_count < MAX_TRACKED_PORTS) {
                tr->ports[tr->port_count].port = pkt->dst_port;
                tr->ports[tr->port_count].ts = now;
                tr->port_count++;
            }

            /* Rule IDS-101: Correlated Port Scan (8+ distinct ports in 10 seconds) */
            if (tr->port_count >= PORT_SCAN_THRESHOLD &&
                (now - tr->last_alert_portscan >= ALERT_COOLDOWN_SEC)) {
                int distinct_ports = tr->port_count;
                tr->last_alert_portscan = now;
                char desc[256];
                snprintf(desc, sizeof(desc),
                         "Port scan correlated: %s probed %d distinct ports within %ds (latest port %u)",
                         pkt->src_ip, distinct_ports, PORT_SCAN_WINDOW_SEC, pkt->dst_port);
                LeaveCriticalSection(&g_ids_lock);
                ids_raise_alert("IDS-101", "Port Scan Detected", SEV_HIGH,
                                pkt->src_ip, pkt->dst_ip, pkt->dst_port, desc);
                EnterCriticalSection(&g_ids_lock);
            }

            /* Rule IDS-102: SYN Flood Detection (25+ SYNs in 5 seconds) */
            int syn_w = 0;
            for (int i = 0; i < tr->syn_count; i++) {
                if (now - tr->syn_times[i] <= SYN_FLOOD_WINDOW_SEC) {
                    tr->syn_times[syn_w++] = tr->syn_times[i];
                }
            }
            tr->syn_count = syn_w;
            if (tr->syn_count < 64) {
                tr->syn_times[tr->syn_count++] = now;
            }
            if (tr->syn_count >= SYN_FLOOD_THRESHOLD &&
                (now - tr->last_alert_synflood >= ALERT_COOLDOWN_SEC)) {
                int syns = tr->syn_count;
                tr->last_alert_synflood = now;
                char desc[256];
                snprintf(desc, sizeof(desc),
                         "Possible SYN flood: %d TCP SYN packets from %s in %ds targeting port %u",
                         syns, pkt->src_ip, SYN_FLOOD_WINDOW_SEC, pkt->dst_port);
                LeaveCriticalSection(&g_ids_lock);
                ids_raise_alert("IDS-102", "SYN Flood Activity", SEV_CRITICAL,
                                pkt->src_ip, pkt->dst_ip, pkt->dst_port, desc);
                EnterCriticalSection(&g_ids_lock);
            }

            /* Rule IDS-103: Repeated Connection Attempts to same port */
            if (tr->burst_port != pkt->dst_port) {
                tr->burst_port = pkt->dst_port;
                tr->burst_count = 0;
            }
            int bw = 0;
            for (int i = 0; i < tr->burst_count; i++) {
                if (now - tr->burst_times[i] <= CONN_BURST_WINDOW_SEC) {
                    tr->burst_times[bw++] = tr->burst_times[i];
                }
            }
            tr->burst_count = bw;
            if (tr->burst_count < 32) {
                tr->burst_times[tr->burst_count++] = now;
            }
            if (tr->burst_count >= CONN_BURST_THRESHOLD &&
                (now - tr->last_alert_burst >= ALERT_COOLDOWN_SEC)) {
                int attempts = tr->burst_count;
                tr->last_alert_burst = now;
                char desc[256];
                snprintf(desc, sizeof(desc),
                         "Repeated connection attempts: %d rapid connections from %s to port %u in %ds",
                         attempts, pkt->src_ip, pkt->dst_port, CONN_BURST_WINDOW_SEC);
                LeaveCriticalSection(&g_ids_lock);
                ids_raise_alert("IDS-103", "Repeated Connection Attempts", SEV_MEDIUM,
                                pkt->src_ip, pkt->dst_ip, pkt->dst_port, desc);
                EnterCriticalSection(&g_ids_lock);
            }
        }
    } else if (pkt->protocol == PROTO_ICMP) {
        /* Rule IDS-104: ICMP Flood / Ping Sweep */
        int iw = 0;
        for (int i = 0; i < tr->icmp_count; i++) {
            if (now - tr->icmp_times[i] <= ICMP_FLOOD_WINDOW_SEC) {
                tr->icmp_times[iw++] = tr->icmp_times[i];
            }
        }
        tr->icmp_count = iw;
        if (tr->icmp_count < 64) {
            tr->icmp_times[tr->icmp_count++] = now;
        }
        if (tr->icmp_count >= ICMP_FLOOD_THRESHOLD &&
            (now - tr->last_alert_icmp >= ALERT_COOLDOWN_SEC)) {
            int ic = tr->icmp_count;
            tr->last_alert_icmp = now;
            char desc[256];
            snprintf(desc, sizeof(desc),
                     "ICMP flood/sweep detected: %d ICMP packets from %s within %ds",
                     ic, pkt->src_ip, ICMP_FLOOD_WINDOW_SEC);
            LeaveCriticalSection(&g_ids_lock);
            ids_raise_alert("IDS-104", "ICMP Flood / Ping Sweep", SEV_MEDIUM,
                            pkt->src_ip, pkt->dst_ip, 0, desc);
            EnterCriticalSection(&g_ids_lock);
        }
    }

    LeaveCriticalSection(&g_ids_lock);
}
