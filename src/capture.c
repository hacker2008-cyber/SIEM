#include "sectool.h"
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Minimal WinPcap/Npcap ABI definitions so no external SDK headers are required */
#define PCAP_ERRBUF_SIZE 256
#define DLT_NULL   0
#define DLT_EN10MB 1
#define DLT_RAW    12
#define DLT_RAW2   101
#define DLT_LOOP   108

typedef struct pcap pcap_t;

typedef struct pcap_addr {
    struct pcap_addr *next;
    struct sockaddr *addr;
    struct sockaddr *netmask;
    struct sockaddr *broadaddr;
    struct sockaddr *dstaddr;
} pcap_addr_t;

typedef struct pcap_if {
    struct pcap_if *next;
    char *name;
    char *description;
    pcap_addr_t *addresses;
    uint32_t flags;
} pcap_if_t;

struct pcap_pkthdr {
    struct timeval ts;
    uint32_t caplen;
    uint32_t len;
};

typedef int     (*fn_pcap_findalldevs)(pcap_if_t **, char *);
typedef void    (*fn_pcap_freealldevs)(pcap_if_t *);
typedef pcap_t *(*fn_pcap_open_live)(const char *, int, int, int, char *);
typedef int     (*fn_pcap_next_ex)(pcap_t *, struct pcap_pkthdr **, const unsigned char **);
typedef void    (*fn_pcap_close)(pcap_t *);
typedef int     (*fn_pcap_datalink)(pcap_t *);
typedef const char *(*fn_pcap_lib_version)(void);

static HMODULE g_wpcap_dll = NULL;
static fn_pcap_findalldevs p_findalldevs = NULL;
static fn_pcap_freealldevs p_freealldevs = NULL;
static fn_pcap_open_live   p_open_live   = NULL;
static fn_pcap_next_ex     p_next_ex     = NULL;
static fn_pcap_close       p_close       = NULL;
static fn_pcap_datalink    p_datalink    = NULL;
static fn_pcap_lib_version p_lib_version = NULL;

static pcap_t *g_pcap_handle = NULL;
static int g_datalink_type = DLT_EN10MB;
static HANDLE g_capture_thread = NULL;
static HANDLE g_flow_thread = NULL;
static volatile bool g_stop_flag = false;

static PacketEvent g_ring[MAX_RECENT_PACKETS];
static int g_ring_head = 0;
static int g_ring_count = 0;
static uint64_t g_next_pkt_id = 1;
static CRITICAL_SECTION g_ring_lock;
static bool g_ring_lock_init = false;

static uint64_t g_sec_packets = 0;
static uint64_t g_sec_bytes = 0;
extern int g_http_port;

static NetInterfaceInfo g_cached_ifaces[MAX_IFACES];
static int g_cached_iface_count = 0;
static volatile bool g_ifaces_ready = false;

static void capture_populate_interfaces(void);
static int start_os_flow_monitor(void);

static bool is_npcap_admin_only(void) {
    HKEY hKey = NULL;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE,
                      "SYSTEM\\CurrentControlSet\\Services\\npcap\\Parameters",
                      0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD val = 0, sz = sizeof(val);
        if (RegQueryValueExA(hKey, "AdminOnly", NULL, NULL, (LPBYTE)&val, &sz) == ERROR_SUCCESS) {
            RegCloseKey(hKey);
            return val != 0;
        }
        RegCloseKey(hKey);
    }
    return false;
}

static bool is_virtual_adapter(const NetInterfaceInfo *info) {
    if (!info) return false;
    if (info->is_loopback) return true;
    const char *d = info->description;
    return strstr(d, "VirtualBox") != NULL ||
           strstr(d, "VMware") != NULL ||
           strstr(d, "Hyper-V") != NULL ||
           strstr(d, "vEthernet") != NULL ||
           strstr(d, "Bluetooth") != NULL ||
           strstr(d, "TAP-Windows") != NULL ||
           strstr(d, "Loopback") != NULL;
}

int capture_init(void) {
    if (!g_ring_lock_init) {
        InitializeCriticalSection(&g_ring_lock);
        g_ring_lock_init = true;
    }

    /* Check if Npcap requires Administrator privileges before calling wpcap.dll */
    if (!g_stats.firewall_admin && is_npcap_admin_only()) {
        EnterCriticalSection(&g_state_lock);
        g_stats.npcap_available = false;
        LeaveCriticalSection(&g_state_lock);
        return -1;
    }

    SetDllDirectoryA("C:\\Windows\\System32\\Npcap");
    g_wpcap_dll = LoadLibraryA("C:\\Windows\\System32\\Npcap\\wpcap.dll");
    SetDllDirectoryA(NULL);
    if (!g_wpcap_dll) {
        g_wpcap_dll = LoadLibraryA("wpcap.dll");
    }

    if (!g_wpcap_dll) {
        EnterCriticalSection(&g_state_lock);
        g_stats.npcap_available = false;
        LeaveCriticalSection(&g_state_lock);
        return -1;
    }

    p_findalldevs = (fn_pcap_findalldevs)(void *)GetProcAddress(g_wpcap_dll, "pcap_findalldevs");
    p_freealldevs = (fn_pcap_freealldevs)(void *)GetProcAddress(g_wpcap_dll, "pcap_freealldevs");
    p_open_live   = (fn_pcap_open_live)(void *)GetProcAddress(g_wpcap_dll, "pcap_open_live");
    p_next_ex     = (fn_pcap_next_ex)(void *)GetProcAddress(g_wpcap_dll, "pcap_next_ex");
    p_close       = (fn_pcap_close)(void *)GetProcAddress(g_wpcap_dll, "pcap_close");
    p_datalink    = (fn_pcap_datalink)(void *)GetProcAddress(g_wpcap_dll, "pcap_datalink");
    p_lib_version = (fn_pcap_lib_version)(void *)GetProcAddress(g_wpcap_dll, "pcap_lib_version");

    if (!p_findalldevs || !p_freealldevs || !p_open_live || !p_next_ex || !p_close || !p_datalink) {
        FreeLibrary(g_wpcap_dll);
        g_wpcap_dll = NULL;
        EnterCriticalSection(&g_state_lock);
        g_stats.npcap_available = false;
        LeaveCriticalSection(&g_state_lock);
        return -1;
    }

    EnterCriticalSection(&g_state_lock);
    g_stats.npcap_available = true;
    LeaveCriticalSection(&g_state_lock);
    capture_populate_interfaces();
    return 0;
}

static void capture_populate_interfaces(void) {
    if (!g_wpcap_dll || !p_findalldevs) return;

    pcap_if_t *alldevs = NULL;
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    if (p_findalldevs(&alldevs, errbuf) == -1) {
        return;
    }

    int count = 0;
    for (pcap_if_t *d = alldevs; d != NULL && count < MAX_IFACES; d = d->next) {
        NetInterfaceInfo *info = &g_cached_ifaces[count++];
        memset(info, 0, sizeof(*info));
        snprintf(info->name, sizeof(info->name), "%s", d->name ? d->name : "");
        snprintf(info->description, sizeof(info->description), "%s",
                 d->description ? d->description : (d->name ? d->name : "Unknown Adapter"));
        info->is_loopback = (d->flags & 0x1) != 0 ||
                            (d->name && strstr(d->name, "Loopback") != NULL) ||
                            (d->description && strstr(d->description, "Loopback") != NULL);

        for (pcap_addr_t *a = d->addresses; a != NULL; a = a->next) {
            if (a->addr && a->addr->sa_family == AF_INET) {
                struct sockaddr_in *sin = (struct sockaddr_in *)a->addr;
                inet_ntop(AF_INET, &sin->sin_addr, info->ipv4, sizeof(info->ipv4));
                break;
            }
        }
    }

    p_freealldevs(alldevs);
    g_cached_iface_count = count;
    g_ifaces_ready = true;
}

int capture_list_interfaces(NetInterfaceInfo *out_ifaces, int max_ifaces) {
    if (!out_ifaces || max_ifaces <= 0) return 0;
    if (!g_ifaces_ready) {
        /* Provide OS Live Flow Monitor as selectable fallback interface */
        memset(&out_ifaces[0], 0, sizeof(NetInterfaceInfo));
        snprintf(out_ifaces[0].name, sizeof(out_ifaces[0].name), "OS_LIVE_FLOW");
        snprintf(out_ifaces[0].description, sizeof(out_ifaces[0].description),
                 "Windows OS Live Traffic Monitor (iphlpapi)");
        snprintf(out_ifaces[0].ipv4, sizeof(out_ifaces[0].ipv4), "0.0.0.0");
        return 1;
    }
    int n = g_cached_iface_count < max_ifaces ? g_cached_iface_count : max_ifaces;
    memcpy(out_ifaces, g_cached_ifaces, (size_t)n * sizeof(NetInterfaceInfo));
    return n;
}

static void describe_tcp_flags(uint8_t flags, char *buf, size_t len) {
    buf[0] = '\0';
    if (flags == 0) {
        snprintf(buf, len, "NULL");
        return;
    }
    const char *names[6] = {"FIN", "SYN", "RST", "PSH", "ACK", "URG"};
    uint8_t masks[6] = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20};
    bool first = true;
    for (int i = 0; i < 6; i++) {
        if (flags & masks[i]) {
            if (!first) strncat(buf, ",", len - strlen(buf) - 1);
            strncat(buf, names[i], len - strlen(buf) - 1);
            first = false;
        }
    }
}

static void parse_ipv4_packet(const unsigned char *ip_data, uint32_t ip_len, uint32_t total_wire_len) {
    if (ip_len < 20) return;
    uint8_t version = (ip_data[0] >> 4) & 0x0F;
    uint8_t ihl = (ip_data[0] & 0x0F) * 4;
    if (version != 4 || ihl < 20 || ip_len < ihl) return;

    uint8_t proto_num = ip_data[9];
    struct in_addr src_addr, dst_addr;
    memcpy(&src_addr.s_addr, ip_data + 12, 4);
    memcpy(&dst_addr.s_addr, ip_data + 16, 4);

    PacketEvent pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.timestamp = time(NULL);
    format_timestamp(pkt.timestamp, pkt.timestamp_str, sizeof(pkt.timestamp_str));
    inet_ntop(AF_INET, &src_addr, pkt.src_ip, sizeof(pkt.src_ip));
    inet_ntop(AF_INET, &dst_addr, pkt.dst_ip, sizeof(pkt.dst_ip));
    pkt.length = total_wire_len;

    const unsigned char *l4 = ip_data + ihl;
    uint32_t l4_len = ip_len - ihl;

    if (proto_num == 6 && l4_len >= 20) {
        pkt.protocol = PROTO_TCP;
        pkt.src_port = (uint16_t)((l4[0] << 8) | l4[1]);
        pkt.dst_port = (uint16_t)((l4[2] << 8) | l4[3]);
        pkt.tcp_flags = l4[13] & 0x3F;

        if ((pkt.src_port == (uint16_t)g_http_port || pkt.dst_port == (uint16_t)g_http_port) &&
            (strcmp(pkt.src_ip, "127.0.0.1") == 0 || strcmp(pkt.dst_ip, "127.0.0.1") == 0)) {
            return;
        }

        char fbuf[64] = {0};
        describe_tcp_flags(pkt.tcp_flags, fbuf, sizeof(fbuf));
        snprintf(pkt.info, sizeof(pkt.info), "TCP [%s] %u -> %u", fbuf, pkt.src_port, pkt.dst_port);
    } else if (proto_num == 17 && l4_len >= 8) {
        pkt.protocol = PROTO_UDP;
        pkt.src_port = (uint16_t)((l4[0] << 8) | l4[1]);
        pkt.dst_port = (uint16_t)((l4[2] << 8) | l4[3]);
        snprintf(pkt.info, sizeof(pkt.info), "UDP Datagram %u -> %u (len=%u)",
                 pkt.src_port, pkt.dst_port, pkt.length);
    } else if (proto_num == 1 && l4_len >= 4) {
        pkt.protocol = PROTO_ICMP;
        uint8_t icmp_type = l4[0];
        uint8_t icmp_code = l4[1];
        const char *tname = (icmp_type == 8) ? "Echo Request" :
                            (icmp_type == 0) ? "Echo Reply" :
                            (icmp_type == 3) ? "Dest Unreachable" : "ICMP Packet";
        snprintf(pkt.info, sizeof(pkt.info), "%s (type=%u, code=%u)", tname, icmp_type, icmp_code);
    } else {
        pkt.protocol = PROTO_OTHER;
        snprintf(pkt.info, sizeof(pkt.info), "IPv4 Protocol #%u", proto_num);
    }

    snprintf(pkt.proto_name, sizeof(pkt.proto_name), "%s", proto_to_str(pkt.protocol));
    capture_process_packet(&pkt);
}

void capture_process_packet(PacketEvent *pkt) {
    if (!pkt) return;
    if (pkt->timestamp == 0) pkt->timestamp = time(NULL);
    if (pkt->timestamp_str[0] == '\0') {
        format_timestamp(pkt->timestamp, pkt->timestamp_str, sizeof(pkt->timestamp_str));
    }
    if (pkt->proto_name[0] == '\0') {
        snprintf(pkt->proto_name, sizeof(pkt->proto_name), "%s", proto_to_str(pkt->protocol));
    }

    if (g_stats.mode == MODE_IPS_ACTIVE && ips_is_ip_blocked(pkt->src_ip)) {
        pkt->is_blocked = true;
        ips_record_blocked_packet(pkt->src_ip);
    }

    EnterCriticalSection(&g_ring_lock);
    pkt->id = g_next_pkt_id++;
    g_ring[g_ring_head] = *pkt;
    g_ring_head = (g_ring_head + 1) % MAX_RECENT_PACKETS;
    if (g_ring_count < MAX_RECENT_PACKETS) g_ring_count++;
    g_sec_packets++;
    g_sec_bytes += pkt->length;
    LeaveCriticalSection(&g_ring_lock);

    EnterCriticalSection(&g_state_lock);
    g_stats.total_packets++;
    g_stats.total_bytes += pkt->length;
    switch (pkt->protocol) {
        case PROTO_TCP:  g_stats.tcp_packets++; break;
        case PROTO_UDP:  g_stats.udp_packets++; break;
        case PROTO_ICMP: g_stats.icmp_packets++; break;
        default:         g_stats.other_packets++; break;
    }
    if (pkt->is_blocked) {
        g_stats.blocked_packets++;
    }
    LeaveCriticalSection(&g_state_lock);

    db_insert_packet(pkt);
    ids_analyze_packet(pkt);
}

/* ---------- Live OS Traffic Flow Monitor (works without Admin / Npcap) ---------- */

typedef struct {
    DWORD local_ip;
    DWORD remote_ip;
    uint16_t local_port;
    uint16_t remote_port;
    DWORD state;
    uint8_t proto; /* 6=TCP, 17=UDP */
} FlowKey;

#define MAX_SEEN_FLOWS 1024
static FlowKey g_seen_flows[MAX_SEEN_FLOWS];
static int g_seen_flow_count = 0;

static bool flow_seen_or_add(const FlowKey *k) {
    for (int i = 0; i < g_seen_flow_count; i++) {
        if (memcmp(&g_seen_flows[i], k, sizeof(FlowKey)) == 0) {
            return true;
        }
    }
    if (g_seen_flow_count < MAX_SEEN_FLOWS) {
        g_seen_flows[g_seen_flow_count++] = *k;
    } else {
        /* Shift half out when table fills */
        memmove(g_seen_flows, g_seen_flows + MAX_SEEN_FLOWS / 2,
                (MAX_SEEN_FLOWS / 2) * sizeof(FlowKey));
        g_seen_flow_count = MAX_SEEN_FLOWS / 2;
        g_seen_flows[g_seen_flow_count++] = *k;
    }
    return false;
}

static const char *tcp_state_name(DWORD st) {
    switch (st) {
        case MIB_TCP_STATE_LISTEN:     return "LISTEN";
        case MIB_TCP_STATE_SYN_SENT:   return "SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD:   return "SYN_RCVD";
        case MIB_TCP_STATE_ESTAB:      return "ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1:  return "FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2:  return "FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        case MIB_TCP_STATE_TIME_WAIT:  return "TIME_WAIT";
        default:                       return "TCP_FLOW";
    }
}

static void ip_to_str(DWORD ip_net, char *buf, size_t len) {
    struct in_addr a;
    a.s_addr = ip_net;
    inet_ntop(AF_INET, &a, buf, len);
}

static DWORD WINAPI os_flow_monitor_proc(LPVOID param) {
    (void)param;
    g_seen_flow_count = 0;
    DWORD prev_icmp_in = 0, prev_icmp_out = 0;
    MIB_ICMP icmp_st;
    if (GetIcmpStatistics(&icmp_st) == NO_ERROR) {
        prev_icmp_in  = icmp_st.stats.icmpInStats.dwMsgs;
        prev_icmp_out = icmp_st.stats.icmpOutStats.dwMsgs;
    }

    bool first_pass = true;

    while (!g_stop_flag) {
        /* 1. Poll live TCP connections */
        DWORD sz = 0;
        GetExtendedTcpTable(NULL, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        if (sz > 0) {
            MIB_TCPTABLE_OWNER_PID *tbl = (MIB_TCPTABLE_OWNER_PID *)malloc(sz);
            if (tbl && GetExtendedTcpTable(tbl, &sz, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
                int emitted_initial = 0;
                for (DWORD i = 0; i < tbl->dwNumEntries && !g_stop_flag; i++) {
                    MIB_TCPROW_OWNER_PID *row = &tbl->table[i];
                    if (row->dwState == MIB_TCP_STATE_LISTEN) continue;

                    uint16_t lp = ntohs((uint16_t)row->dwLocalPort);
                    uint16_t rp = ntohs((uint16_t)row->dwRemotePort);
                    if (lp == (uint16_t)g_http_port || rp == (uint16_t)g_http_port) continue;
                    if (row->dwRemoteAddr == 0) continue;

                    FlowKey fk = {row->dwLocalAddr, row->dwRemoteAddr, lp, rp, row->dwState, 6};
                    if (!flow_seen_or_add(&fk)) {
                        if (first_pass && emitted_initial >= 15) continue;
                        emitted_initial++;

                        PacketEvent pkt;
                        memset(&pkt, 0, sizeof(pkt));
                        pkt.timestamp = time(NULL);
                        format_timestamp(pkt.timestamp, pkt.timestamp_str, sizeof(pkt.timestamp_str));
                        ip_to_str(row->dwLocalAddr, pkt.src_ip, sizeof(pkt.src_ip));
                        ip_to_str(row->dwRemoteAddr, pkt.dst_ip, sizeof(pkt.dst_ip));
                        pkt.src_port = lp;
                        pkt.dst_port = rp;
                        pkt.protocol = PROTO_TCP;
                        snprintf(pkt.proto_name, sizeof(pkt.proto_name), "TCP");
                        pkt.length = (row->dwState == MIB_TCP_STATE_ESTAB) ? 256 : 64;
                        pkt.tcp_flags = (row->dwState == MIB_TCP_STATE_SYN_SENT) ? 0x02 :
                                        (row->dwState == MIB_TCP_STATE_SYN_RCVD) ? 0x12 : 0x18;
                        snprintf(pkt.info, sizeof(pkt.info), "TCP [%s] PID=%lu (%u -> %u)",
                                 tcp_state_name(row->dwState),
                                 (unsigned long)row->dwOwningPid, lp, rp);
                        capture_process_packet(&pkt);
                    }
                }
            }
            free(tbl);
        }

        /* 2. Poll live UDP endpoints */
        sz = 0;
        GetExtendedUdpTable(NULL, &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0);
        if (sz > 0) {
            MIB_UDPTABLE_OWNER_PID *utbl = (MIB_UDPTABLE_OWNER_PID *)malloc(sz);
            if (utbl && GetExtendedUdpTable(utbl, &sz, FALSE, AF_INET, UDP_TABLE_OWNER_PID, 0) == NO_ERROR) {
                int emitted_u = 0;
                for (DWORD i = 0; i < utbl->dwNumEntries && !g_stop_flag; i++) {
                    MIB_UDPROW_OWNER_PID *row = &utbl->table[i];
                    uint16_t lp = ntohs((uint16_t)row->dwLocalPort);
                    FlowKey fk = {row->dwLocalAddr, 0, lp, 0, 0, 17};
                    if (!flow_seen_or_add(&fk)) {
                        if (first_pass && emitted_u >= 6) continue;
                        emitted_u++;

                        PacketEvent pkt;
                        memset(&pkt, 0, sizeof(pkt));
                        pkt.timestamp = time(NULL);
                        format_timestamp(pkt.timestamp, pkt.timestamp_str, sizeof(pkt.timestamp_str));
                        ip_to_str(row->dwLocalAddr, pkt.src_ip, sizeof(pkt.src_ip));
                        snprintf(pkt.dst_ip, sizeof(pkt.dst_ip), "255.255.255.255");
                        pkt.src_port = lp;
                        pkt.dst_port = lp;
                        pkt.protocol = PROTO_UDP;
                        snprintf(pkt.proto_name, sizeof(pkt.proto_name), "UDP");
                        pkt.length = 96;
                        snprintf(pkt.info, sizeof(pkt.info), "UDP Socket Active PID=%lu (port %u)",
                                 (unsigned long)row->dwOwningPid, lp);
                        capture_process_packet(&pkt);
                    }
                }
            }
            free(utbl);
        }

        /* 3. Poll ICMP packet deltas */
        if (GetIcmpStatistics(&icmp_st) == NO_ERROR) {
            DWORD cur_in  = icmp_st.stats.icmpInStats.dwMsgs;
            DWORD cur_out = icmp_st.stats.icmpOutStats.dwMsgs;
            DWORD delta = (cur_in > prev_icmp_in ? cur_in - prev_icmp_in : 0) +
                          (cur_out > prev_icmp_out ? cur_out - prev_icmp_out : 0);
            if (delta > 0 && !first_pass) {
                DWORD emit = delta > 20 ? 20 : delta;
                for (DWORD k = 0; k < emit; k++) {
                    PacketEvent pkt;
                    memset(&pkt, 0, sizeof(pkt));
                    pkt.timestamp = time(NULL);
                    format_timestamp(pkt.timestamp, pkt.timestamp_str, sizeof(pkt.timestamp_str));
                    snprintf(pkt.src_ip, sizeof(pkt.src_ip), "127.0.0.1");
                    snprintf(pkt.dst_ip, sizeof(pkt.dst_ip), "0.0.0.0");
                    pkt.protocol = PROTO_ICMP;
                    snprintf(pkt.proto_name, sizeof(pkt.proto_name), "ICMP");
                    pkt.length = 64;
                    snprintf(pkt.info, sizeof(pkt.info), "OS ICMP Echo Activity detected");
                    capture_process_packet(&pkt);
                }
            }
            prev_icmp_in = cur_in;
            prev_icmp_out = cur_out;
        }

        first_pass = false;
        Sleep(500);
    }

    EnterCriticalSection(&g_state_lock);
    g_stats.capture_running = false;
    LeaveCriticalSection(&g_state_lock);
    return 0;
}

static int start_os_flow_monitor(void) {
    g_stop_flag = false;
    EnterCriticalSection(&g_state_lock);
    g_stats.capture_running = true;
    snprintf(g_stats.active_iface, sizeof(g_stats.active_iface), "OS_LIVE_FLOW");
    snprintf(g_stats.active_iface_desc, sizeof(g_stats.active_iface_desc),
             "Windows Live Traffic (iphlpapi - Run as Admin for Raw Npcap)");
    LeaveCriticalSection(&g_state_lock);

    g_flow_thread = CreateThread(NULL, 0, os_flow_monitor_proc, NULL, 0, NULL);
    if (!g_flow_thread) {
        EnterCriticalSection(&g_state_lock);
        g_stats.capture_running = false;
        LeaveCriticalSection(&g_state_lock);
        return -1;
    }

    db_insert_log("CAPTURE_START", "LOW", "SYSTEM",
                  "Live OS traffic monitor started (iphlpapi TCP/UDP/ICMP)", "CAPTURE");
    return 0;
}

/* ---------- Npcap Raw Capture Thread ---------- */

static DWORD WINAPI capture_thread_proc(LPVOID param) {
    (void)param;
    struct pcap_pkthdr *header = NULL;
    const unsigned char *data = NULL;

    while (!g_stop_flag && g_pcap_handle) {
        int res = p_next_ex(g_pcap_handle, &header, &data);
        if (res == 0) {
            continue;
        }
        if (res < 0) {
            break;
        }
        if (!header || !data || header->caplen < 14) {
            continue;
        }

        if (g_datalink_type == DLT_EN10MB) {
            if (header->caplen < 14) continue;
            uint16_t ethertype = (uint16_t)((data[12] << 8) | data[13]);
            uint32_t offset = 14;
            if (ethertype == 0x8100 && header->caplen >= 18) {
                ethertype = (uint16_t)((data[16] << 8) | data[17]);
                offset = 18;
            }
            if (ethertype == 0x0800 && header->caplen > offset) {
                parse_ipv4_packet(data + offset, header->caplen - offset, header->len);
            }
        } else if (g_datalink_type == DLT_NULL || g_datalink_type == DLT_LOOP) {
            if (header->caplen <= 4) continue;
            uint32_t af = 0;
            memcpy(&af, data, 4);
            if (af == 2 || ntohl(af) == 2) {
                parse_ipv4_packet(data + 4, header->caplen - 4, header->len);
            }
        } else if (g_datalink_type == DLT_RAW || g_datalink_type == DLT_RAW2) {
            parse_ipv4_packet(data, header->caplen, header->len);
        }
    }

    EnterCriticalSection(&g_state_lock);
    g_stats.capture_running = false;
    LeaveCriticalSection(&g_state_lock);
    return 0;
}

int capture_start(const char *iface_name) {
    capture_stop();

    if (iface_name && strcmp(iface_name, "OS_LIVE_FLOW") == 0) {
        return start_os_flow_monitor();
    }

    if (!g_wpcap_dll || !p_open_live || !g_ifaces_ready || g_cached_iface_count == 0) {
        return start_os_flow_monitor();
    }

    int count = g_cached_iface_count;
    int chosen = -1;
    if (iface_name && strlen(iface_name) > 0) {
        for (int i = 0; i < count; i++) {
            if (strcmp(g_cached_ifaces[i].name, iface_name) == 0 ||
                strstr(g_cached_ifaces[i].description, iface_name) != NULL) {
                chosen = i;
                break;
            }
        }
    }
    if (chosen < 0) {
        /* 1. Prefer physical Wi-Fi / Ethernet NIC with an IPv4 address */
        for (int i = 0; i < count; i++) {
            if (!is_virtual_adapter(&g_cached_ifaces[i]) && strlen(g_cached_ifaces[i].ipv4) > 0) {
                chosen = i;
                break;
            }
        }
    }
    if (chosen < 0) {
        /* 2. Any non-loopback adapter with IPv4 */
        for (int i = 0; i < count; i++) {
            if (!g_cached_ifaces[i].is_loopback && strlen(g_cached_ifaces[i].ipv4) > 0) {
                chosen = i;
                break;
            }
        }
    }
    if (chosen < 0) chosen = 0;

    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    g_pcap_handle = p_open_live(g_cached_ifaces[chosen].name, 65536, 1, 250, errbuf);
    if (!g_pcap_handle) {
        fprintf(stderr, "[CAPTURE] Npcap open failed (%s); falling back to OS Live Flow Monitor.\n", errbuf);
        return start_os_flow_monitor();
    }

    g_datalink_type = p_datalink(g_pcap_handle);
    g_stop_flag = false;

    EnterCriticalSection(&g_state_lock);
    g_stats.capture_running = true;
    snprintf(g_stats.active_iface, sizeof(g_stats.active_iface), "%.255s", g_cached_ifaces[chosen].name);
    snprintf(g_stats.active_iface_desc, sizeof(g_stats.active_iface_desc), "%.180s (%.60s)",
             g_cached_ifaces[chosen].description,
             strlen(g_cached_ifaces[chosen].ipv4) > 0 ? g_cached_ifaces[chosen].ipv4 : "No IPv4");
    LeaveCriticalSection(&g_state_lock);

    g_capture_thread = CreateThread(NULL, 0, capture_thread_proc, NULL, 0, NULL);
    if (!g_capture_thread) {
        p_close(g_pcap_handle);
        g_pcap_handle = NULL;
        return start_os_flow_monitor();
    }

    char msg[384];
    snprintf(msg, sizeof(msg), "Live Npcap packet capture started on %s", g_stats.active_iface_desc);
    db_insert_log("CAPTURE_START", "LOW", "SYSTEM", msg, "CAPTURE");
    return 0;
}

void capture_stop(void) {
    g_stop_flag = true;
    if (g_capture_thread) {
        WaitForSingleObject(g_capture_thread, 1500);
        CloseHandle(g_capture_thread);
        g_capture_thread = NULL;
    }
    if (g_flow_thread) {
        WaitForSingleObject(g_flow_thread, 1500);
        CloseHandle(g_flow_thread);
        g_flow_thread = NULL;
    }
    if (g_pcap_handle && p_close) {
        p_close(g_pcap_handle);
        g_pcap_handle = NULL;
    }
    EnterCriticalSection(&g_state_lock);
    g_stats.capture_running = false;
    LeaveCriticalSection(&g_state_lock);
}

void capture_cleanup(void) {
    capture_stop();
    if (g_wpcap_dll) {
        FreeLibrary(g_wpcap_dll);
        g_wpcap_dll = NULL;
    }
    if (g_ring_lock_init) {
        DeleteCriticalSection(&g_ring_lock);
        g_ring_lock_init = false;
    }
}

void capture_tick_throughput(void) {
    if (!g_ring_lock_init) return;
    EnterCriticalSection(&g_ring_lock);
    uint64_t p = g_sec_packets;
    uint64_t b = g_sec_bytes;
    g_sec_packets = 0;
    g_sec_bytes = 0;
    LeaveCriticalSection(&g_ring_lock);

    EnterCriticalSection(&g_state_lock);
    g_stats.packets_last_sec = p;
    g_stats.bytes_last_sec = b;
    LeaveCriticalSection(&g_state_lock);
}

int capture_get_recent_packets_json(char *buf, size_t buf_size, int limit, const char *proto_filter) {
    if (!buf || buf_size < 16) return 0;
    if (limit <= 0 || limit > MAX_RECENT_PACKETS) limit = 100;
    bool use_filter = proto_filter && strlen(proto_filter) > 0 && _stricmp(proto_filter, "ALL") != 0;

    EnterCriticalSection(&g_ring_lock);
    size_t pos = 0;
    pos += (size_t)snprintf(buf + pos, buf_size - pos, "[");
    int emitted = 0;

    for (int i = 0; i < g_ring_count && emitted < limit; i++) {
        int idx = (g_ring_head - 1 - i + MAX_RECENT_PACKETS) % MAX_RECENT_PACKETS;
        PacketEvent *pkt = &g_ring[idx];
        if (use_filter && _stricmp(pkt->proto_name, proto_filter) != 0) {
            continue;
        }
        char row[768], e_src[128], e_dst[128], e_info[256], e_ts[64];
        json_escape(pkt->timestamp_str, e_ts, sizeof(e_ts));
        json_escape(pkt->src_ip, e_src, sizeof(e_src));
        json_escape(pkt->dst_ip, e_dst, sizeof(e_dst));
        json_escape(pkt->info, e_info, sizeof(e_info));

        snprintf(row, sizeof(row),
            "%s{\"id\":%llu,\"timestamp\":\"%s\",\"src_ip\":\"%s\",\"dst_ip\":\"%s\","
            "\"src_port\":%u,\"dst_port\":%u,\"protocol\":\"%s\",\"length\":%u,"
            "\"info\":\"%s\",\"is_blocked\":%s}",
            emitted > 0 ? "," : "",
            (unsigned long long)pkt->id, e_ts, e_src, e_dst,
            pkt->src_port, pkt->dst_port, pkt->proto_name, pkt->length,
            e_info, pkt->is_blocked ? "true" : "false");
        if (pos + strlen(row) + 4 >= buf_size) break;
        pos += (size_t)snprintf(buf + pos, buf_size - pos, "%s", row);
        emitted++;
    }

    snprintf(buf + pos, buf_size - pos, "]");
    LeaveCriticalSection(&g_ring_lock);
    return (int)strlen(buf);
}

static void make_pkt(PacketEvent *pkt, const char *src, const char *dst,
                     uint16_t sp, uint16_t dp, ProtocolType proto,
                     uint8_t flags, uint32_t len, const char *info) {
    memset(pkt, 0, sizeof(*pkt));
    pkt->timestamp = time(NULL);
    format_timestamp(pkt->timestamp, pkt->timestamp_str, sizeof(pkt->timestamp_str));
    snprintf(pkt->src_ip, sizeof(pkt->src_ip), "%s", src);
    snprintf(pkt->dst_ip, sizeof(pkt->dst_ip), "%s", dst);
    pkt->src_port = sp;
    pkt->dst_port = dp;
    pkt->protocol = proto;
    snprintf(pkt->proto_name, sizeof(pkt->proto_name), "%s", proto_to_str(proto));
    pkt->tcp_flags = flags;
    pkt->length = len;
    snprintf(pkt->info, sizeof(pkt->info), "%s", info);
}

int simulate_scenario(const char *scenario) {
    if (!scenario) return -1;
    PacketEvent pkt;

    if (_stricmp(scenario, "normal") == 0) {
        make_pkt(&pkt, "192.168.1.15", "192.168.1.1", 51422, 53, PROTO_UDP, 0, 74, "UDP DNS Query example.com");
        capture_process_packet(&pkt);
        make_pkt(&pkt, "192.168.1.15", "93.184.216.34", 51423, 443, PROTO_TCP, 0x18, 512, "TCP [PSH,ACK] HTTPS TLS Data");
        capture_process_packet(&pkt);
        make_pkt(&pkt, "192.168.1.15", "8.8.8.8", 0, 0, PROTO_ICMP, 0, 64, "Echo Request (type=8, code=0)");
        capture_process_packet(&pkt);
        make_pkt(&pkt, "8.8.8.8", "192.168.1.15", 0, 0, PROTO_ICMP, 0, 64, "Echo Reply (type=0, code=0)");
        capture_process_packet(&pkt);
        return 4;
    } else if (_stricmp(scenario, "portscan") == 0) {
        uint16_t ports[10] = {21, 22, 23, 25, 80, 110, 139, 443, 445, 3389};
        for (int i = 0; i < 10; i++) {
            char info[96];
            snprintf(info, sizeof(info), "TCP [SYN] Port Scan Probe -> %u", ports[i]);
            make_pkt(&pkt, "203.0.113.45", "192.168.1.10", (uint16_t)(41000 + i), ports[i], PROTO_TCP, 0x02, 60, info);
            capture_process_packet(&pkt);
        }
        return 10;
    } else if (_stricmp(scenario, "synflood") == 0) {
        for (int i = 0; i < 28; i++) {
            make_pkt(&pkt, "198.51.100.77", "192.168.1.10", (uint16_t)(30000 + i), 80, PROTO_TCP, 0x02, 54, "TCP [SYN] High-rate SYN flood");
            capture_process_packet(&pkt);
        }
        return 28;
    } else if (_stricmp(scenario, "icmp") == 0) {
        for (int i = 0; i < 16; i++) {
            make_pkt(&pkt, "198.51.100.99", "192.168.1.10", 0, 0, PROTO_ICMP, 0, 74, "Echo Request (ICMP Sweep/Flood)");
            capture_process_packet(&pkt);
        }
        return 16;
    } else if (_stricmp(scenario, "bruteforce") == 0) {
        for (int i = 0; i < 14; i++) {
            make_pkt(&pkt, "203.0.113.88", "192.168.1.10", (uint16_t)(52000 + i), 22, PROTO_TCP, 0x02, 66, "TCP [SYN] Repeated SSH connection attempt");
            capture_process_packet(&pkt);
        }
        return 14;
    } else if (_stricmp(scenario, "stealth") == 0) {
        make_pkt(&pkt, "203.0.113.120", "192.168.1.10", 44444, 8080, PROTO_TCP, 0x29, 60, "TCP [FIN,PSH,URG] Xmas Tree Scan");
        capture_process_packet(&pkt);
        return 1;
    }
    return -1;
}
