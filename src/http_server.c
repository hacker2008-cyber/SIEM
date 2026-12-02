#include "sectool.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static SOCKET g_listen_sock = INVALID_SOCKET;
static HANDLE g_server_thread = NULL;
static volatile bool g_server_stop = false;
int g_http_port = DEFAULT_HTTP_PORT;

static int send_all(SOCKET s, const char *data, int len) {
    int sent = 0;
    while (sent < len) {
        int n = send(s, data + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += n;
    }
    return sent;
}

static void send_http_response(SOCKET s, const char *status, const char *content_type,
                               const char *body, int body_len) {
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
        "HTTP/1.1 %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %d\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n\r\n",
        status, content_type, body_len);
    send_all(s, hdr, hlen);
    if (body && body_len > 0) {
        send_all(s, body, body_len);
    }
}

static void send_json(SOCKET s, const char *status, const char *json) {
    send_http_response(s, status, "application/json; charset=utf-8", json, (int)strlen(json));
}

/* Simple JSON field extractor for flat {"key":"value"} payloads */
static bool extract_json_str(const char *json, const char *key, char *out, size_t out_len) {
    if (!json || !key || !out || out_len == 0) return false;
    out[0] = '\0';
    char pat[96];
    snprintf(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(json, pat);
    if (!p) return false;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t' || *p == ':' || *p == '\r' || *p == '\n') p++;
    if (*p != '\"') return false;
    p++;
    size_t j = 0;
    while (*p && *p != '\"' && j + 1 < out_len) {
        if (*p == '\\' && *(p + 1)) p++;
        out[j++] = *p++;
    }
    out[j] = '\0';
    return j > 0;
}

static void get_query_param(const char *query, const char *key, char *out, size_t out_len) {
    out[0] = '\0';
    if (!query || !key) return;
    size_t klen = strlen(key);
    const char *p = query;
    while (*p) {
        if (strncmp(p, key, klen) == 0 && p[klen] == '=') {
            p += klen + 1;
            size_t j = 0;
            while (*p && *p != '&' && j + 1 < out_len) {
                if (*p == '+') {
                    out[j++] = ' ';
                    p++;
                } else if (*p == '%' && p[1] && p[2]) {
                    char hex[3] = {p[1], p[2], '\0'};
                    out[j++] = (char)strtol(hex, NULL, 16);
                    p += 3;
                } else {
                    out[j++] = *p++;
                }
            }
            out[j] = '\0';
            return;
        }
        p = strchr(p, '&');
        if (!p) break;
        p++;
    }
}

static DWORD WINAPI client_worker(LPVOID param) {
    SOCKET client = (SOCKET)(uintptr_t)param;
    char *req = (char *)calloc(1, 16384);
    if (!req) {
        closesocket(client);
        return 0;
    }

    int total = 0;
    int content_length = 0;
    char *header_end = NULL;

    while (total < 16383) {
        int n = recv(client, req + total, 16383 - total, 0);
        if (n <= 0) break;
        total += n;
        req[total] = '\0';
        header_end = strstr(req, "\r\n\r\n");
        if (header_end) {
            const char *cl = strstr(req, "Content-Length:");
            if (!cl) cl = strstr(req, "content-length:");
            if (cl) content_length = atoi(cl + 15);
            int hdr_bytes = (int)(header_end - req) + 4;
            if (total - hdr_bytes >= content_length) break;
        }
    }

    if (total <= 0) {
        free(req);
        closesocket(client);
        return 0;
    }

    char method[16] = {0}, raw_path[512] = {0};
    sscanf(req, "%15s %511s", method, raw_path);

    char path[512] = {0};
    char query[512] = {0};
    char *qmark = strchr(raw_path, '?');
    if (qmark) {
        size_t plen = (size_t)(qmark - raw_path);
        if (plen >= sizeof(path)) plen = sizeof(path) - 1;
        memcpy(path, raw_path, plen);
        path[plen] = '\0';
        snprintf(query, sizeof(query), "%s", qmark + 1);
    } else {
        snprintf(path, sizeof(path), "%s", raw_path);
    }

    const char *body = header_end ? (header_end + 4) : "";

    if (strcmp(method, "GET") == 0 && (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0)) {
        web_ui_send_html(client);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/status") == 0) {
        SiemStats st;
        EnterCriticalSection(&g_state_lock);
        st = g_stats;
        LeaveCriticalSection(&g_state_lock);

        char e_iface[320], e_desc[320];
        json_escape(st.active_iface, e_iface, sizeof(e_iface));
        json_escape(st.active_iface_desc, e_desc, sizeof(e_desc));

        long uptime = (long)(time(NULL) - st.start_time);
        char json[2048];
        snprintf(json, sizeof(json),
            "{\"version\":\"%s\",\"uptime_sec\":%ld,"
            "\"mode\":\"%s\",\"capture_running\":%s,"
            "\"npcap_available\":%s,\"firewall_admin\":%s,"
            "\"active_iface\":\"%s\",\"active_iface_desc\":\"%s\","
            "\"total_packets\":%llu,\"total_bytes\":%llu,"
            "\"tcp_packets\":%llu,\"udp_packets\":%llu,"
            "\"icmp_packets\":%llu,\"other_packets\":%llu,"
            "\"total_alerts\":%llu,\"critical_alerts\":%llu,"
            "\"high_alerts\":%llu,\"medium_alerts\":%llu,\"low_alerts\":%llu,"
            "\"blocked_packets\":%llu,\"active_blocked_ips\":%u,"
            "\"packets_per_sec\":%llu,\"bytes_per_sec\":%llu}",
            SECTOOL_VERSION, uptime,
            st.mode == MODE_IPS_ACTIVE ? "IPS_ACTIVE" : "IDS_PASSIVE",
            st.capture_running ? "true" : "false",
            st.npcap_available ? "true" : "false",
            st.firewall_admin ? "true" : "false",
            e_iface, e_desc,
            (unsigned long long)st.total_packets, (unsigned long long)st.total_bytes,
            (unsigned long long)st.tcp_packets, (unsigned long long)st.udp_packets,
            (unsigned long long)st.icmp_packets, (unsigned long long)st.other_packets,
            (unsigned long long)st.total_alerts, (unsigned long long)st.critical_alerts,
            (unsigned long long)st.high_alerts, (unsigned long long)st.medium_alerts,
            (unsigned long long)st.low_alerts,
            (unsigned long long)st.blocked_packets, st.active_blocked_ips,
            (unsigned long long)st.packets_last_sec, (unsigned long long)st.bytes_last_sec);
        send_json(client, "200 OK", json);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/packets") == 0) {
        char proto[32], lim_s[16];
        get_query_param(query, "proto", proto, sizeof(proto));
        get_query_param(query, "limit", lim_s, sizeof(lim_s));
        int limit = atoi(lim_s);
        if (limit <= 0) limit = 100;

        char *buf = (char *)malloc(131072);
        if (buf) {
            capture_get_recent_packets_json(buf, 131072, limit, proto);
            if (strcmp(buf, "[]") == 0) {
                db_query_packets_json(buf, 131072, limit, proto);
            }
            send_json(client, "200 OK", buf);
            free(buf);
        } else {
            send_json(client, "500 Internal Server Error", "{\"error\":\"oom\"}");
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/alerts") == 0) {
        char sev[32], lim_s[16];
        get_query_param(query, "severity", sev, sizeof(sev));
        get_query_param(query, "limit", lim_s, sizeof(lim_s));
        int limit = atoi(lim_s);
        if (limit <= 0) limit = 100;

        char *buf = (char *)malloc(131072);
        if (buf) {
            db_query_alerts_json(buf, 131072, limit, sev);
            send_json(client, "200 OK", buf);
            free(buf);
        } else {
            send_json(client, "500 Internal Server Error", "{\"error\":\"oom\"}");
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/blocklist") == 0) {
        char *buf = (char *)malloc(65536);
        if (buf) {
            ips_get_blocklist_json(buf, 65536);
            send_json(client, "200 OK", buf);
            free(buf);
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/logs") == 0) {
        char q[128], lim_s[16];
        get_query_param(query, "q", q, sizeof(q));
        get_query_param(query, "limit", lim_s, sizeof(lim_s));
        int limit = atoi(lim_s);
        if (limit <= 0) limit = 150;

        char *buf = (char *)malloc(131072);
        if (buf) {
            db_query_logs_json(buf, 131072, limit, q);
            send_json(client, "200 OK", buf);
            free(buf);
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/analytics") == 0) {
        char *buf = (char *)malloc(65536);
        if (buf) {
            db_query_analytics_json(buf, 65536);
            send_json(client, "200 OK", buf);
            free(buf);
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/db-preview") == 0) {
        char buf[2048];
        db_query_preview_json(buf, sizeof(buf));
        send_json(client, "200 OK", buf);
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/interfaces") == 0) {
        NetInterfaceInfo ifaces[MAX_IFACES];
        int n = capture_list_interfaces(ifaces, MAX_IFACES);
        char *buf = (char *)malloc(32768);
        if (buf) {
            size_t pos = 0;
            pos += (size_t)snprintf(buf + pos, 32768 - pos, "[");
            for (int i = 0; i < n; i++) {
                char en[320], ed[320], eip[96];
                json_escape(ifaces[i].name, en, sizeof(en));
                json_escape(ifaces[i].description, ed, sizeof(ed));
                json_escape(ifaces[i].ipv4, eip, sizeof(eip));
                pos += (size_t)snprintf(buf + pos, 32768 - pos,
                    "%s{\"name\":\"%s\",\"description\":\"%s\",\"ipv4\":\"%s\",\"loopback\":%s}",
                    i > 0 ? "," : "", en, ed, eip, ifaces[i].is_loopback ? "true" : "false");
            }
            snprintf(buf + pos, 32768 - pos, "]");
            send_json(client, "200 OK", buf);
            free(buf);
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/mode") == 0) {
        char mode_str[32];
        if (extract_json_str(body, "mode", mode_str, sizeof(mode_str))) {
            if (_stricmp(mode_str, "IPS_ACTIVE") == 0) {
                ips_set_mode(MODE_IPS_ACTIVE);
            } else {
                ips_set_mode(MODE_IDS_PASSIVE);
            }
            send_json(client, "200 OK", "{\"ok\":true}");
        } else {
            send_json(client, "400 Bad Request", "{\"ok\":false,\"error\":\"missing mode\"}");
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/capture") == 0) {
        char action[32], iface[256];
        extract_json_str(body, "action", action, sizeof(action));
        extract_json_str(body, "interface", iface, sizeof(iface));
        if (_stricmp(action, "stop") == 0) {
            capture_stop();
            send_json(client, "200 OK", "{\"ok\":true,\"running\":false}");
        } else {
            int rc = capture_start(iface);
            send_json(client, "200 OK", rc == 0 ? "{\"ok\":true,\"running\":true}" : "{\"ok\":false,\"error\":\"failed to open interface\"}");
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/ips/block") == 0) {
        char ip[64], reason[192];
        if (extract_json_str(body, "ip", ip, sizeof(ip)) && is_valid_ipv4(ip)) {
            if (!extract_json_str(body, "reason", reason, sizeof(reason))) {
                snprintf(reason, sizeof(reason), "Manual Administrator Block");
            }
            ips_block_ip(ip, reason, true);
            send_json(client, "200 OK", "{\"ok\":true}");
        } else {
            send_json(client, "400 Bad Request", "{\"ok\":false,\"error\":\"invalid IPv4 address\"}");
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/ips/unblock") == 0) {
        char ip[64];
        if (extract_json_str(body, "ip", ip, sizeof(ip)) && is_valid_ipv4(ip)) {
            int rc = ips_unblock_ip(ip);
            send_json(client, "200 OK", rc == 0 ? "{\"ok\":true}" : "{\"ok\":false}");
        } else {
            send_json(client, "400 Bad Request", "{\"ok\":false,\"error\":\"invalid IPv4 address\"}");
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/ips/verify") == 0) {
        char ip[64];
        if (extract_json_str(body, "ip", ip, sizeof(ip)) && is_valid_ipv4(ip)) {
            char st[256], e_st[384], resp[512];
            int rc = ips_verify_rule(ip, st, sizeof(st));
            json_escape(st, e_st, sizeof(e_st));
            snprintf(resp, sizeof(resp), "{\"ok\":%s,\"status\":\"%s\"}", rc == 0 ? "true" : "false", e_st);
            send_json(client, "200 OK", resp);
        } else {
            send_json(client, "400 Bad Request", "{\"ok\":false,\"error\":\"invalid ip\"}");
        }
    } else if (strcmp(method, "POST") == 0 && strcmp(path, "/api/simulate") == 0) {
        char scen[64];
        if (extract_json_str(body, "scenario", scen, sizeof(scen))) {
            int cnt = simulate_scenario(scen);
            char resp[128];
            snprintf(resp, sizeof(resp), "{\"ok\":%s,\"injected\":%d}", cnt >= 0 ? "true" : "false", cnt);
            send_json(client, "200 OK", resp);
        } else {
            send_json(client, "400 Bad Request", "{\"ok\":false,\"error\":\"missing scenario\"}");
        }
    } else if (strcmp(method, "GET") == 0 && strcmp(path, "/api/report.csv") == 0) {
        /* Export security report CSV from SQLite */
        char *alerts_json = (char *)malloc(65536);
        char *csv = (char *)malloc(131072);
        if (alerts_json && csv) {
            db_query_alerts_json(alerts_json, 65536, 200, "ALL");
            SiemStats st;
            EnterCriticalSection(&g_state_lock);
            st = g_stats;
            LeaveCriticalSection(&g_state_lock);
            int off = snprintf(csv, 131072,
                "SecTool SIEM Security Report\r\n"
                "Total Packets,%llu\r\nTCP Packets,%llu\r\nUDP Packets,%llu\r\nICMP Packets,%llu\r\n"
                "Total Alerts,%llu\r\nActive Blocked IPs,%u\r\nBlocked Packets,%llu\r\n\r\n"
                "Alert JSON Snapshot:\r\n%s\r\n",
                (unsigned long long)st.total_packets,
                (unsigned long long)st.tcp_packets,
                (unsigned long long)st.udp_packets,
                (unsigned long long)st.icmp_packets,
                (unsigned long long)st.total_alerts,
                st.active_blocked_ips,
                (unsigned long long)st.blocked_packets,
                alerts_json);
            char hdr[256];
            int hlen = snprintf(hdr, sizeof(hdr),
                "HTTP/1.1 200 OK\r\nContent-Type: text/csv\r\n"
                "Content-Disposition: attachment; filename=\"sectool_report.csv\"\r\n"
                "Content-Length: %d\r\nConnection: close\r\n\r\n", off);
            send_all(client, hdr, hlen);
            send_all(client, csv, off);
        }
        free(alerts_json);
        free(csv);
    } else {
        send_json(client, "404 Not Found", "{\"error\":\"not found\"}");
    }

    free(req);
    closesocket(client);
    return 0;
}

static DWORD WINAPI server_accept_loop(LPVOID param) {
    (void)param;
    while (!g_server_stop && g_listen_sock != INVALID_SOCKET) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(g_listen_sock, &rfds);
        struct timeval tv = {0, 250000};
        int ready = select(0, &rfds, NULL, NULL, &tv);
        if (ready > 0) {
            SOCKET client = accept(g_listen_sock, NULL, NULL);
            if (client != INVALID_SOCKET) {
                HANDLE h = CreateThread(NULL, 0, client_worker, (LPVOID)(uintptr_t)client, 0, NULL);
                if (h) CloseHandle(h);
                else closesocket(client);
            }
        }
    }
    return 0;
}

int http_server_start(int port) {
    g_http_port = port;
    g_listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_listen_sock == INVALID_SOCKET) return -1;

    BOOL opt = TRUE;
    setsockopt(g_listen_sock, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, sizeof(opt));

    struct sockaddr_in addr;
    ZeroMemory(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);

    if (bind(g_listen_sock, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR) {
        closesocket(g_listen_sock);
        g_listen_sock = INVALID_SOCKET;
        return -1;
    }
    if (listen(g_listen_sock, 32) == SOCKET_ERROR) {
        closesocket(g_listen_sock);
        g_listen_sock = INVALID_SOCKET;
        return -1;
    }

    g_server_stop = false;
    g_server_thread = CreateThread(NULL, 0, server_accept_loop, NULL, 0, NULL);
    return g_server_thread ? 0 : -1;
}

void http_server_stop(void) {
    g_server_stop = true;
    if (g_listen_sock != INVALID_SOCKET) {
        closesocket(g_listen_sock);
        g_listen_sock = INVALID_SOCKET;
    }
    if (g_server_thread) {
        WaitForSingleObject(g_server_thread, 1500);
        CloseHandle(g_server_thread);
        g_server_thread = NULL;
    }
}
