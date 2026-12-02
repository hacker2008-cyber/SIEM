#include "sectool.h"
#include "../third_party/sqlite/sqlite3.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static sqlite3 *g_db = NULL;
static CRITICAL_SECTION g_db_lock;
static bool g_db_lock_init = false;

static int exec_sql(const char *sql) {
    char *err = NULL;
    int rc = sqlite3_exec(g_db, sql, NULL, NULL, &err);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "[DB] SQL error: %s\n", err ? err : "unknown");
        sqlite3_free(err);
    }
    return rc;
}

int db_init(const char *db_path) {
    if (!g_db_lock_init) {
        InitializeCriticalSection(&g_db_lock);
        g_db_lock_init = true;
    }

    EnterCriticalSection(&g_db_lock);
    int rc = sqlite3_open(db_path, &g_db);
    if (rc != SQLITE_OK) {
        fprintf(stderr, "[DB] Failed to open %s: %s\n", db_path, sqlite3_errmsg(g_db));
        LeaveCriticalSection(&g_db_lock);
        return -1;
    }

    exec_sql("PRAGMA journal_mode=WAL;");
    exec_sql("PRAGMA synchronous=NORMAL;");
    exec_sql("PRAGMA busy_timeout=3000;");

    const char *schema =
        "CREATE TABLE IF NOT EXISTS packets ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  timestamp INTEGER NOT NULL,"
        "  timestamp_str TEXT NOT NULL,"
        "  src_ip TEXT NOT NULL,"
        "  dst_ip TEXT NOT NULL,"
        "  src_port INTEGER NOT NULL,"
        "  dst_port INTEGER NOT NULL,"
        "  protocol TEXT NOT NULL,"
        "  length INTEGER NOT NULL,"
        "  info TEXT,"
        "  is_blocked INTEGER DEFAULT 0"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(timestamp DESC);"
        "CREATE INDEX IF NOT EXISTS idx_packets_src ON packets(src_ip);"
        "CREATE TABLE IF NOT EXISTS alerts ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  timestamp INTEGER NOT NULL,"
        "  timestamp_str TEXT NOT NULL,"
        "  rule_id TEXT NOT NULL,"
        "  rule_name TEXT NOT NULL,"
        "  severity TEXT NOT NULL,"
        "  src_ip TEXT NOT NULL,"
        "  dst_ip TEXT NOT NULL,"
        "  dst_port INTEGER DEFAULT 0,"
        "  description TEXT NOT NULL,"
        "  action_taken TEXT NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp DESC);"
        "CREATE TABLE IF NOT EXISTS blocklist ("
        "  ip TEXT PRIMARY KEY,"
        "  reason TEXT NOT NULL,"
        "  blocked_at TEXT NOT NULL,"
        "  unblocked_at TEXT DEFAULT '',"
        "  fw_rule_name TEXT NOT NULL,"
        "  fw_status TEXT NOT NULL,"
        "  active INTEGER NOT NULL DEFAULT 1,"
        "  blocked_packets INTEGER NOT NULL DEFAULT 0"
        ");"
        "CREATE TABLE IF NOT EXISTS security_logs ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  timestamp INTEGER NOT NULL,"
        "  timestamp_str TEXT NOT NULL,"
        "  event_type TEXT NOT NULL,"
        "  severity TEXT NOT NULL,"
        "  src_ip TEXT NOT NULL,"
        "  message TEXT NOT NULL,"
        "  source_module TEXT NOT NULL"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_logs_ts ON security_logs(timestamp DESC);";

    rc = exec_sql(schema);
    LeaveCriticalSection(&g_db_lock);
    return (rc == SQLITE_OK) ? 0 : -1;
}

void db_close(void) {
    if (!g_db_lock_init) return;
    EnterCriticalSection(&g_db_lock);
    if (g_db) {
        sqlite3_close(g_db);
        g_db = NULL;
    }
    LeaveCriticalSection(&g_db_lock);
    DeleteCriticalSection(&g_db_lock);
    g_db_lock_init = false;
}

void db_insert_packet(const PacketEvent *pkt) {
    if (!g_db || !pkt) return;
    EnterCriticalSection(&g_db_lock);
    const char *sql =
        "INSERT INTO packets (timestamp, timestamp_str, src_ip, dst_ip, src_port, dst_port, protocol, length, info, is_blocked) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)pkt->timestamp);
        sqlite3_bind_text(stmt, 2, pkt->timestamp_str, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, pkt->src_ip, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, pkt->dst_ip, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 5, (int)pkt->src_port);
        sqlite3_bind_int(stmt, 6, (int)pkt->dst_port);
        sqlite3_bind_text(stmt, 7, pkt->proto_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 8, (int)pkt->length);
        sqlite3_bind_text(stmt, 9, pkt->info, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 10, pkt->is_blocked ? 1 : 0);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
    LeaveCriticalSection(&g_db_lock);
}

void db_insert_alert(const AlertEvent *alert) {
    if (!g_db || !alert) return;
    EnterCriticalSection(&g_db_lock);
    const char *sql =
        "INSERT INTO alerts (timestamp, timestamp_str, rule_id, rule_name, severity, src_ip, dst_ip, dst_port, description, action_taken) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)alert->timestamp);
        sqlite3_bind_text(stmt, 2, alert->timestamp_str, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, alert->rule_id, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, alert->rule_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, alert->severity_str, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, alert->src_ip, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 7, alert->dst_ip, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 8, (int)alert->dst_port);
        sqlite3_bind_text(stmt, 9, alert->description, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 10, alert->action_taken, -1, SQLITE_TRANSIENT);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
    LeaveCriticalSection(&g_db_lock);
}

void db_insert_log(const char *event_type, const char *severity, const char *src_ip,
                   const char *message, const char *source_module) {
    if (!g_db) return;
    time_t now = time(NULL);
    char ts[32];
    format_timestamp(now, ts, sizeof(ts));

    EnterCriticalSection(&g_db_lock);
    const char *sql =
        "INSERT INTO security_logs (timestamp, timestamp_str, event_type, severity, src_ip, message, source_module) "
        "VALUES (?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(stmt, 1, (sqlite3_int64)now);
        sqlite3_bind_text(stmt, 2, ts, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, event_type ? event_type : "INFO", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, severity ? severity : "LOW", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, src_ip ? src_ip : "-", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, message ? message : "", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 7, source_module ? source_module : "SIEM", -1, SQLITE_TRANSIENT);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
    LeaveCriticalSection(&g_db_lock);
}

void db_upsert_block(const BlockEntry *entry) {
    if (!g_db || !entry) return;
    EnterCriticalSection(&g_db_lock);
    const char *sql =
        "INSERT INTO blocklist (ip, reason, blocked_at, unblocked_at, fw_rule_name, fw_status, active, blocked_packets) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT(ip) DO UPDATE SET "
        "  reason=excluded.reason, blocked_at=excluded.blocked_at, unblocked_at=excluded.unblocked_at, "
        "  fw_rule_name=excluded.fw_rule_name, fw_status=excluded.fw_status, active=excluded.active;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, entry->ip, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, entry->reason, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 3, entry->blocked_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 4, entry->unblocked_at, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 5, entry->fw_rule_name, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 6, entry->fw_status, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 7, entry->active ? 1 : 0);
        sqlite3_bind_int64(stmt, 8, (sqlite3_int64)entry->blocked_packets);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
    LeaveCriticalSection(&g_db_lock);
}

void db_mark_unblocked(const char *ip, const char *unblocked_at) {
    if (!g_db || !ip) return;
    EnterCriticalSection(&g_db_lock);
    const char *sql =
        "UPDATE blocklist SET active=0, fw_status='UNBLOCKED', unblocked_at=? WHERE ip=?;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, unblocked_at ? unblocked_at : "", -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, ip, -1, SQLITE_TRANSIENT);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
    LeaveCriticalSection(&g_db_lock);
}

void db_increment_blocked_count(const char *ip) {
    if (!g_db || !ip) return;
    EnterCriticalSection(&g_db_lock);
    const char *sql = "UPDATE blocklist SET blocked_packets = blocked_packets + 1 WHERE ip=? AND active=1;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, ip, -1, SQLITE_TRANSIENT);
        sqlite3_step(stmt);
        sqlite3_finalize(stmt);
    }
    LeaveCriticalSection(&g_db_lock);
}

int db_load_active_blocks(BlockEntry *out_entries, int max_entries) {
    if (!g_db || !out_entries) return 0;
    int count = 0;
    EnterCriticalSection(&g_db_lock);
    const char *sql =
        "SELECT ip, reason, blocked_at, unblocked_at, fw_rule_name, fw_status, active, blocked_packets "
        "FROM blocklist ORDER BY active DESC, blocked_at DESC;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        while (sqlite3_step(stmt) == SQLITE_ROW && count < max_entries) {
            BlockEntry *e = &out_entries[count++];
            memset(e, 0, sizeof(*e));
            snprintf(e->ip, sizeof(e->ip), "%s", (const char *)sqlite3_column_text(stmt, 0));
            snprintf(e->reason, sizeof(e->reason), "%s", (const char *)sqlite3_column_text(stmt, 1));
            snprintf(e->blocked_at, sizeof(e->blocked_at), "%s", (const char *)sqlite3_column_text(stmt, 2));
            const unsigned char *ua = sqlite3_column_text(stmt, 3);
            snprintf(e->unblocked_at, sizeof(e->unblocked_at), "%s", ua ? (const char *)ua : "");
            snprintf(e->fw_rule_name, sizeof(e->fw_rule_name), "%s", (const char *)sqlite3_column_text(stmt, 4));
            snprintf(e->fw_status, sizeof(e->fw_status), "%s", (const char *)sqlite3_column_text(stmt, 5));
            e->active = sqlite3_column_int(stmt, 6) != 0;
            e->blocked_packets = (uint64_t)sqlite3_column_int64(stmt, 7);
        }
        sqlite3_finalize(stmt);
    }
    LeaveCriticalSection(&g_db_lock);
    return count;
}

void db_load_initial_counts(SiemStats *stats) {
    if (!g_db || !stats) return;
    EnterCriticalSection(&g_db_lock);
    sqlite3_stmt *stmt = NULL;

    if (sqlite3_prepare_v2(g_db,
        "SELECT COUNT(*), COALESCE(SUM(length),0), "
        "SUM(CASE WHEN protocol='TCP' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN protocol='UDP' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN protocol='ICMP' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN protocol NOT IN ('TCP','UDP','ICMP') THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN is_blocked=1 THEN 1 ELSE 0 END) FROM packets;",
        -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            stats->total_packets = (uint64_t)sqlite3_column_int64(stmt, 0);
            stats->total_bytes   = (uint64_t)sqlite3_column_int64(stmt, 1);
            stats->tcp_packets   = (uint64_t)sqlite3_column_int64(stmt, 2);
            stats->udp_packets   = (uint64_t)sqlite3_column_int64(stmt, 3);
            stats->icmp_packets  = (uint64_t)sqlite3_column_int64(stmt, 4);
            stats->other_packets = (uint64_t)sqlite3_column_int64(stmt, 5);
            stats->blocked_packets = (uint64_t)sqlite3_column_int64(stmt, 6);
        }
        sqlite3_finalize(stmt);
    }

    if (sqlite3_prepare_v2(g_db,
        "SELECT COUNT(*), "
        "SUM(CASE WHEN severity='CRITICAL' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN severity='HIGH' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN severity='MEDIUM' THEN 1 ELSE 0 END), "
        "SUM(CASE WHEN severity='LOW' THEN 1 ELSE 0 END) FROM alerts;",
        -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            stats->total_alerts    = (uint64_t)sqlite3_column_int64(stmt, 0);
            stats->critical_alerts = (uint64_t)sqlite3_column_int64(stmt, 1);
            stats->high_alerts     = (uint64_t)sqlite3_column_int64(stmt, 2);
            stats->medium_alerts   = (uint64_t)sqlite3_column_int64(stmt, 3);
            stats->low_alerts      = (uint64_t)sqlite3_column_int64(stmt, 4);
        }
        sqlite3_finalize(stmt);
    }

    if (sqlite3_prepare_v2(g_db, "SELECT COUNT(*) FROM blocklist WHERE active=1;", -1, &stmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            stats->active_blocked_ips = (uint32_t)sqlite3_column_int(stmt, 0);
        }
        sqlite3_finalize(stmt);
    }

    LeaveCriticalSection(&g_db_lock);
}

static size_t append_json(char *buf, size_t buf_size, size_t pos, const char *text) {
    if (pos >= buf_size) return pos;
    size_t len = strlen(text);
    size_t avail = buf_size - pos - 1;
    if (len > avail) len = avail;
    memcpy(buf + pos, text, len);
    buf[pos + len] = '\0';
    return pos + len;
}

int db_query_packets_json(char *buf, size_t buf_size, int limit, const char *proto_filter) {
    if (!g_db || !buf || buf_size < 16) return 0;
    if (limit <= 0 || limit > 300) limit = 100;

    EnterCriticalSection(&g_db_lock);
    bool use_filter = proto_filter && strlen(proto_filter) > 0 && _stricmp(proto_filter, "ALL") != 0;
    const char *sql = use_filter
        ? "SELECT id, timestamp_str, src_ip, dst_ip, src_port, dst_port, protocol, length, info, is_blocked "
          "FROM packets WHERE protocol=? ORDER BY id DESC LIMIT ?;"
        : "SELECT id, timestamp_str, src_ip, dst_ip, src_port, dst_port, protocol, length, info, is_blocked "
          "FROM packets ORDER BY id DESC LIMIT ?;";

    sqlite3_stmt *stmt = NULL;
    size_t pos = 0;
    pos = append_json(buf, buf_size, pos, "[");

    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        if (use_filter) {
            sqlite3_bind_text(stmt, 1, proto_filter, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int(stmt, 2, limit);
        } else {
            sqlite3_bind_int(stmt, 1, limit);
        }

        bool first = true;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            char row[1024], e_src[128], e_dst[128], e_info[256], e_ts[64], e_proto[32];
            json_escape((const char *)sqlite3_column_text(stmt, 1), e_ts, sizeof(e_ts));
            json_escape((const char *)sqlite3_column_text(stmt, 2), e_src, sizeof(e_src));
            json_escape((const char *)sqlite3_column_text(stmt, 3), e_dst, sizeof(e_dst));
            json_escape((const char *)sqlite3_column_text(stmt, 6), e_proto, sizeof(e_proto));
            const unsigned char *info = sqlite3_column_text(stmt, 8);
            json_escape(info ? (const char *)info : "", e_info, sizeof(e_info));

            snprintf(row, sizeof(row),
                "%s{\"id\":%lld,\"timestamp\":\"%s\",\"src_ip\":\"%s\",\"dst_ip\":\"%s\","
                "\"src_port\":%d,\"dst_port\":%d,\"protocol\":\"%s\",\"length\":%d,"
                "\"info\":\"%s\",\"is_blocked\":%s}",
                first ? "" : ",",
                (long long)sqlite3_column_int64(stmt, 0),
                e_ts, e_src, e_dst,
                sqlite3_column_int(stmt, 4),
                sqlite3_column_int(stmt, 5),
                e_proto,
                sqlite3_column_int(stmt, 7),
                e_info,
                sqlite3_column_int(stmt, 9) ? "true" : "false");
            if (pos + strlen(row) + 4 >= buf_size) break;
            pos = append_json(buf, buf_size, pos, row);
            first = false;
        }
        sqlite3_finalize(stmt);
    }

    pos = append_json(buf, buf_size, pos, "]");
    LeaveCriticalSection(&g_db_lock);
    return (int)pos;
}

int db_query_alerts_json(char *buf, size_t buf_size, int limit, const char *sev_filter) {
    if (!g_db || !buf || buf_size < 16) return 0;
    if (limit <= 0 || limit > 300) limit = 100;

    EnterCriticalSection(&g_db_lock);
    bool use_filter = sev_filter && strlen(sev_filter) > 0 && _stricmp(sev_filter, "ALL") != 0;
    const char *sql = use_filter
        ? "SELECT id, timestamp_str, rule_id, rule_name, severity, src_ip, dst_ip, dst_port, description, action_taken "
          "FROM alerts WHERE severity=? ORDER BY id DESC LIMIT ?;"
        : "SELECT id, timestamp_str, rule_id, rule_name, severity, src_ip, dst_ip, dst_port, description, action_taken "
          "FROM alerts ORDER BY id DESC LIMIT ?;";

    sqlite3_stmt *stmt = NULL;
    size_t pos = 0;
    pos = append_json(buf, buf_size, pos, "[");

    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        if (use_filter) {
            sqlite3_bind_text(stmt, 1, sev_filter, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int(stmt, 2, limit);
        } else {
            sqlite3_bind_int(stmt, 1, limit);
        }

        bool first = true;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            char row[1536], e_ts[64], e_rid[64], e_rname[128], e_sev[32], e_src[128], e_dst[128], e_desc[512], e_act[128];
            json_escape((const char *)sqlite3_column_text(stmt, 1), e_ts, sizeof(e_ts));
            json_escape((const char *)sqlite3_column_text(stmt, 2), e_rid, sizeof(e_rid));
            json_escape((const char *)sqlite3_column_text(stmt, 3), e_rname, sizeof(e_rname));
            json_escape((const char *)sqlite3_column_text(stmt, 4), e_sev, sizeof(e_sev));
            json_escape((const char *)sqlite3_column_text(stmt, 5), e_src, sizeof(e_src));
            json_escape((const char *)sqlite3_column_text(stmt, 6), e_dst, sizeof(e_dst));
            json_escape((const char *)sqlite3_column_text(stmt, 8), e_desc, sizeof(e_desc));
            json_escape((const char *)sqlite3_column_text(stmt, 9), e_act, sizeof(e_act));

            snprintf(row, sizeof(row),
                "%s{\"id\":%lld,\"timestamp\":\"%s\",\"rule_id\":\"%s\",\"rule_name\":\"%s\","
                "\"severity\":\"%s\",\"src_ip\":\"%s\",\"dst_ip\":\"%s\",\"dst_port\":%d,"
                "\"description\":\"%s\",\"action_taken\":\"%s\"}",
                first ? "" : ",",
                (long long)sqlite3_column_int64(stmt, 0),
                e_ts, e_rid, e_rname, e_sev, e_src, e_dst,
                sqlite3_column_int(stmt, 7), e_desc, e_act);
            if (pos + strlen(row) + 4 >= buf_size) break;
            pos = append_json(buf, buf_size, pos, row);
            first = false;
        }
        sqlite3_finalize(stmt);
    }

    pos = append_json(buf, buf_size, pos, "]");
    LeaveCriticalSection(&g_db_lock);
    return (int)pos;
}

int db_query_blocklist_json(char *buf, size_t buf_size) {
    if (!g_db || !buf || buf_size < 16) return 0;
    EnterCriticalSection(&g_db_lock);
    const char *sql =
        "SELECT ip, reason, blocked_at, unblocked_at, fw_rule_name, fw_status, active, blocked_packets "
        "FROM blocklist ORDER BY active DESC, blocked_at DESC;";
    sqlite3_stmt *stmt = NULL;
    size_t pos = 0;
    pos = append_json(buf, buf_size, pos, "[");

    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        bool first = true;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            char row[1280], e_ip[128], e_rsn[384], e_bat[64], e_uat[64], e_fw[160], e_st[128];
            json_escape((const char *)sqlite3_column_text(stmt, 0), e_ip, sizeof(e_ip));
            json_escape((const char *)sqlite3_column_text(stmt, 1), e_rsn, sizeof(e_rsn));
            json_escape((const char *)sqlite3_column_text(stmt, 2), e_bat, sizeof(e_bat));
            const unsigned char *ua = sqlite3_column_text(stmt, 3);
            json_escape(ua ? (const char *)ua : "", e_uat, sizeof(e_uat));
            json_escape((const char *)sqlite3_column_text(stmt, 4), e_fw, sizeof(e_fw));
            json_escape((const char *)sqlite3_column_text(stmt, 5), e_st, sizeof(e_st));

            snprintf(row, sizeof(row),
                "%s{\"ip\":\"%s\",\"reason\":\"%s\",\"blocked_at\":\"%s\",\"unblocked_at\":\"%s\","
                "\"fw_rule_name\":\"%s\",\"fw_status\":\"%s\",\"active\":%s,\"blocked_packets\":%lld}",
                first ? "" : ",",
                e_ip, e_rsn, e_bat, e_uat, e_fw, e_st,
                sqlite3_column_int(stmt, 6) ? "true" : "false",
                (long long)sqlite3_column_int64(stmt, 7));
            if (pos + strlen(row) + 4 >= buf_size) break;
            pos = append_json(buf, buf_size, pos, row);
            first = false;
        }
        sqlite3_finalize(stmt);
    }

    pos = append_json(buf, buf_size, pos, "]");
    LeaveCriticalSection(&g_db_lock);
    return (int)pos;
}

int db_query_logs_json(char *buf, size_t buf_size, int limit, const char *search_q) {
    if (!g_db || !buf || buf_size < 16) return 0;
    if (limit <= 0 || limit > 400) limit = 150;

    EnterCriticalSection(&g_db_lock);
    bool has_q = search_q && strlen(search_q) > 0;
    const char *sql = has_q
        ? "SELECT id, timestamp_str, event_type, severity, src_ip, message, source_module "
          "FROM security_logs WHERE src_ip LIKE ? OR message LIKE ? OR event_type LIKE ? "
          "ORDER BY id DESC LIMIT ?;"
        : "SELECT id, timestamp_str, event_type, severity, src_ip, message, source_module "
          "FROM security_logs ORDER BY id DESC LIMIT ?;";

    sqlite3_stmt *stmt = NULL;
    size_t pos = 0;
    pos = append_json(buf, buf_size, pos, "[");

    if (sqlite3_prepare_v2(g_db, sql, -1, &stmt, NULL) == SQLITE_OK) {
        char pattern[160];
        if (has_q) {
            snprintf(pattern, sizeof(pattern), "%%%s%%", search_q);
            sqlite3_bind_text(stmt, 1, pattern, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, pattern, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 3, pattern, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int(stmt, 4, limit);
        } else {
            sqlite3_bind_int(stmt, 1, limit);
        }

        bool first = true;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            char row[1024], e_ts[64], e_evt[64], e_sev[32], e_ip[128], e_msg[512], e_mod[64];
            json_escape((const char *)sqlite3_column_text(stmt, 1), e_ts, sizeof(e_ts));
            json_escape((const char *)sqlite3_column_text(stmt, 2), e_evt, sizeof(e_evt));
            json_escape((const char *)sqlite3_column_text(stmt, 3), e_sev, sizeof(e_sev));
            json_escape((const char *)sqlite3_column_text(stmt, 4), e_ip, sizeof(e_ip));
            json_escape((const char *)sqlite3_column_text(stmt, 5), e_msg, sizeof(e_msg));
            json_escape((const char *)sqlite3_column_text(stmt, 6), e_mod, sizeof(e_mod));

            snprintf(row, sizeof(row),
                "%s{\"id\":%lld,\"timestamp\":\"%s\",\"event_type\":\"%s\",\"severity\":\"%s\","
                "\"src_ip\":\"%s\",\"message\":\"%s\",\"source_module\":\"%s\"}",
                first ? "" : ",",
                (long long)sqlite3_column_int64(stmt, 0),
                e_ts, e_evt, e_sev, e_ip, e_msg, e_mod);
            if (pos + strlen(row) + 4 >= buf_size) break;
            pos = append_json(buf, buf_size, pos, row);
            first = false;
        }
        sqlite3_finalize(stmt);
    }

    pos = append_json(buf, buf_size, pos, "]");
    LeaveCriticalSection(&g_db_lock);
    return (int)pos;
}

int db_query_analytics_json(char *buf, size_t buf_size) {
    if (!g_db || !buf || buf_size < 64) return 0;
    EnterCriticalSection(&g_db_lock);

    size_t pos = 0;
    pos = append_json(buf, buf_size, pos, "{");

    /* Top source IPs by packet count */
    pos = append_json(buf, buf_size, pos, "\"top_ips\":[");
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(g_db,
        "SELECT src_ip, COUNT(*) as cnt, SUM(length) as bytes "
        "FROM packets GROUP BY src_ip ORDER BY cnt DESC LIMIT 8;",
        -1, &stmt, NULL) == SQLITE_OK) {
        bool first = true;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            char row[256], e_ip[128];
            json_escape((const char *)sqlite3_column_text(stmt, 0), e_ip, sizeof(e_ip));
            snprintf(row, sizeof(row), "%s{\"ip\":\"%s\",\"packets\":%lld,\"bytes\":%lld}",
                     first ? "" : ",", e_ip,
                     (long long)sqlite3_column_int64(stmt, 1),
                     (long long)sqlite3_column_int64(stmt, 2));
            pos = append_json(buf, buf_size, pos, row);
            first = false;
        }
        sqlite3_finalize(stmt);
    }
    pos = append_json(buf, buf_size, pos, "],");

    /* Top alerting IPs */
    pos = append_json(buf, buf_size, pos, "\"top_threat_ips\":[");
    if (sqlite3_prepare_v2(g_db,
        "SELECT src_ip, COUNT(*) as cnt, MAX(severity) as sev "
        "FROM alerts GROUP BY src_ip ORDER BY cnt DESC LIMIT 8;",
        -1, &stmt, NULL) == SQLITE_OK) {
        bool first = true;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            char row[256], e_ip[128], e_sev[32];
            json_escape((const char *)sqlite3_column_text(stmt, 0), e_ip, sizeof(e_ip));
            json_escape((const char *)sqlite3_column_text(stmt, 2), e_sev, sizeof(e_sev));
            snprintf(row, sizeof(row), "%s{\"ip\":\"%s\",\"alerts\":%lld,\"severity\":\"%s\"}",
                     first ? "" : ",", e_ip,
                     (long long)sqlite3_column_int64(stmt, 1), e_sev);
            pos = append_json(buf, buf_size, pos, row);
            first = false;
        }
        sqlite3_finalize(stmt);
    }
    pos = append_json(buf, buf_size, pos, "],");

    /* Alert rule breakdown */
    pos = append_json(buf, buf_size, pos, "\"rule_breakdown\":[");
    if (sqlite3_prepare_v2(g_db,
        "SELECT rule_id, rule_name, severity, COUNT(*) as cnt "
        "FROM alerts GROUP BY rule_id ORDER BY cnt DESC;",
        -1, &stmt, NULL) == SQLITE_OK) {
        bool first = true;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            char row[384], e_id[64], e_name[128], e_sev[32];
            json_escape((const char *)sqlite3_column_text(stmt, 0), e_id, sizeof(e_id));
            json_escape((const char *)sqlite3_column_text(stmt, 1), e_name, sizeof(e_name));
            json_escape((const char *)sqlite3_column_text(stmt, 2), e_sev, sizeof(e_sev));
            snprintf(row, sizeof(row), "%s{\"rule_id\":\"%s\",\"rule_name\":\"%s\",\"severity\":\"%s\",\"count\":%lld}",
                     first ? "" : ",", e_id, e_name, e_sev, (long long)sqlite3_column_int64(stmt, 3));
            pos = append_json(buf, buf_size, pos, row);
            first = false;
        }
        sqlite3_finalize(stmt);
    }
    pos = append_json(buf, buf_size, pos, "],");

    /* Traffic timeline (grouped by 10-second buckets, latest 18 buckets) */
    pos = append_json(buf, buf_size, pos, "\"traffic_trend\":[");
    if (sqlite3_prepare_v2(g_db,
        "SELECT bucket, SUM(cnt), SUM(bytes) FROM ("
        "  SELECT (timestamp / 10) * 10 AS bucket, COUNT(*) AS cnt, SUM(length) AS bytes "
        "  FROM packets GROUP BY bucket ORDER BY bucket DESC LIMIT 18"
        ") GROUP BY bucket ORDER BY bucket ASC;",
        -1, &stmt, NULL) == SQLITE_OK) {
        bool first = true;
        while (sqlite3_step(stmt) == SQLITE_ROW) {
            time_t bt = (time_t)sqlite3_column_int64(stmt, 0);
            char ts[32], row[192];
            struct tm tm_info;
            localtime_s(&tm_info, &bt);
            strftime(ts, sizeof(ts), "%H:%M:%S", &tm_info);
            snprintf(row, sizeof(row), "%s{\"label\":\"%s\",\"packets\":%lld,\"bytes\":%lld}",
                     first ? "" : ",", ts,
                     (long long)sqlite3_column_int64(stmt, 1),
                     (long long)sqlite3_column_int64(stmt, 2));
            pos = append_json(buf, buf_size, pos, row);
            first = false;
        }
        sqlite3_finalize(stmt);
    }
    pos = append_json(buf, buf_size, pos, "]}");

    LeaveCriticalSection(&g_db_lock);
    return (int)pos;
}

int db_query_preview_json(char *buf, size_t buf_size) {
    if (!g_db || !buf || buf_size < 64) return 0;
    EnterCriticalSection(&g_db_lock);

    const char *tables[] = {"packets", "alerts", "blocklist", "security_logs"};
    long long counts[4] = {0, 0, 0, 0};

    for (int i = 0; i < 4; i++) {
        char q[128];
        snprintf(q, sizeof(q), "SELECT COUNT(*) FROM %s;", tables[i]);
        sqlite3_stmt *stmt = NULL;
        if (sqlite3_prepare_v2(g_db, q, -1, &stmt, NULL) == SQLITE_OK) {
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                counts[i] = (long long)sqlite3_column_int64(stmt, 0);
            }
            sqlite3_finalize(stmt);
        }
    }

    size_t pos = 0;
    char hdr[512];
    snprintf(hdr, sizeof(hdr),
        "{\"db_file\":\"sectool.db\",\"sqlite_version\":\"%s\","
        "\"tables\":[{\"name\":\"packets\",\"rows\":%lld},{\"name\":\"alerts\",\"rows\":%lld},"
        "{\"name\":\"blocklist\",\"rows\":%lld},{\"name\":\"security_logs\",\"rows\":%lld}]}",
        sqlite3_libversion(), counts[0], counts[1], counts[2], counts[3]);
    pos = append_json(buf, buf_size, pos, hdr);

    LeaveCriticalSection(&g_db_lock);
    return (int)pos;
}
