#include "sectool.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static BlockEntry g_blocks[MAX_BLOCKLIST];
static int g_block_count = 0;
static CRITICAL_SECTION g_ips_lock;
static bool g_ips_init = false;

static bool check_process_elevated(void) {
    BOOL is_elevated = FALSE;
    HANDLE hToken = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
        TOKEN_ELEVATION elev;
        DWORD size = sizeof(elev);
        if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &size)) {
            is_elevated = elev.TokenIsElevated;
        }
        CloseHandle(hToken);
    }
    return is_elevated != FALSE;
}

static int run_hidden_cmd(const char *cmd_line, char *out_buf, size_t out_size) {
    if (out_buf && out_size > 0) out_buf[0] = '\0';

    SECURITY_ATTRIBUTES sa;
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = NULL;
    sa.bInheritHandle = TRUE;

    HANDLE hRead = NULL, hWrite = NULL;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) {
        return -1;
    }
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hWrite;
    si.hStdError = hWrite;

    char mutable_cmd[512];
    snprintf(mutable_cmd, sizeof(mutable_cmd), "%s", cmd_line);

    BOOL ok = CreateProcessA(NULL, mutable_cmd, NULL, NULL, TRUE,
                             CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(hWrite);

    if (!ok) {
        CloseHandle(hRead);
        return -1;
    }

    if (out_buf && out_size > 1) {
        size_t total = 0;
        DWORD read_bytes = 0;
        while (total + 1 < out_size &&
               ReadFile(hRead, out_buf + total, (DWORD)(out_size - total - 1), &read_bytes, NULL) &&
               read_bytes > 0) {
            total += read_bytes;
        }
        out_buf[total] = '\0';
    }
    CloseHandle(hRead);

    WaitForSingleObject(pi.hProcess, 4000);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return (int)exit_code;
}

static void make_rule_name(const char *ip, char *out, size_t len) {
    char clean[64];
    size_t j = 0;
    for (size_t i = 0; ip[i] != '\0' && j + 1 < sizeof(clean); i++) {
        char c = ip[i];
        clean[j++] = (c == '.' || c == ':') ? '_' : c;
    }
    clean[j] = '\0';
    snprintf(out, len, "SecTool_Block_%s", clean);
}

void ips_init(void) {
    if (!g_ips_init) {
        InitializeCriticalSection(&g_ips_lock);
        g_ips_init = true;
    }
    EnterCriticalSection(&g_ips_lock);
    g_block_count = db_load_active_blocks(g_blocks, MAX_BLOCKLIST);
    uint32_t active = 0;
    for (int i = 0; i < g_block_count; i++) {
        if (g_blocks[i].active) active++;
    }
    LeaveCriticalSection(&g_ips_lock);

    bool admin = check_process_elevated();
    EnterCriticalSection(&g_state_lock);
    g_stats.active_blocked_ips = active;
    g_stats.firewall_admin = admin;
    LeaveCriticalSection(&g_state_lock);
}

bool ips_is_ip_blocked(const char *ip) {
    if (!g_ips_init || !ip) return false;
    bool blocked = false;
    EnterCriticalSection(&g_ips_lock);
    for (int i = 0; i < g_block_count; i++) {
        if (g_blocks[i].active && strcmp(g_blocks[i].ip, ip) == 0) {
            blocked = true;
            break;
        }
    }
    LeaveCriticalSection(&g_ips_lock);
    return blocked;
}

void ips_set_mode(SecurityMode mode) {
    EnterCriticalSection(&g_state_lock);
    g_stats.mode = mode;
    LeaveCriticalSection(&g_state_lock);

    const char *mstr = (mode == MODE_IPS_ACTIVE) ? "IPS Active Drop Mode" : "IDS Passive Monitor Mode";
    db_insert_log("MODE_CHANGE", "LOW", "SYSTEM", mstr, "IPS");
    printf("[IPS] Mode switched to: %s\n", mstr);
}

int ips_block_ip(const char *ip, const char *reason, bool force_block) {
    if (!ip || !is_valid_ipv4(ip)) return -1;
    if (!force_block && g_stats.mode != MODE_IPS_ACTIVE) return 0;

    char rule_name[96];
    make_rule_name(ip, rule_name, sizeof(rule_name));

    char fw_status[64];
    if (is_local_or_protected_ip(ip)) {
        snprintf(fw_status, sizeof(fw_status), "PROTECTED_LOCAL (Logical Drop)");
    } else if (g_stats.firewall_admin) {
        /* Remove stale rule if present, then add inbound block rule in Windows Firewall */
        char del_cmd[256], add_cmd[384], out[512];
        snprintf(del_cmd, sizeof(del_cmd),
                 "netsh advfirewall firewall delete rule name=\"%s\"", rule_name);
        run_hidden_cmd(del_cmd, out, sizeof(out));

        snprintf(add_cmd, sizeof(add_cmd),
                 "netsh advfirewall firewall add rule name=\"%s\" dir=in action=block remoteip=%s enable=yes",
                 rule_name, ip);
        int rc = run_hidden_cmd(add_cmd, out, sizeof(out));
        if (rc == 0) {
            snprintf(fw_status, sizeof(fw_status), "APPLIED (WinFW Active)");
        } else {
            snprintf(fw_status, sizeof(fw_status), "FW_ERROR (Logical Drop)");
        }
    } else {
        snprintf(fw_status, sizeof(fw_status), "SIMULATED (Run as Admin for WinFW)");
    }

    char now_str[32];
    format_timestamp(time(NULL), now_str, sizeof(now_str));

    EnterCriticalSection(&g_ips_lock);
    BlockEntry *entry = NULL;
    for (int i = 0; i < g_block_count; i++) {
        if (strcmp(g_blocks[i].ip, ip) == 0) {
            entry = &g_blocks[i];
            break;
        }
    }
    if (!entry && g_block_count < MAX_BLOCKLIST) {
        entry = &g_blocks[g_block_count++];
        memset(entry, 0, sizeof(*entry));
    }

    if (entry) {
        snprintf(entry->ip, sizeof(entry->ip), "%s", ip);
        snprintf(entry->reason, sizeof(entry->reason), "%s", reason ? reason : "Suspicious activity");
        snprintf(entry->blocked_at, sizeof(entry->blocked_at), "%s", now_str);
        entry->unblocked_at[0] = '\0';
        snprintf(entry->fw_rule_name, sizeof(entry->fw_rule_name), "%s", rule_name);
        snprintf(entry->fw_status, sizeof(entry->fw_status), "%s", fw_status);
        entry->active = true;
        db_upsert_block(entry);
    }

    uint32_t active = 0;
    for (int i = 0; i < g_block_count; i++) {
        if (g_blocks[i].active) active++;
    }
    LeaveCriticalSection(&g_ips_lock);

    EnterCriticalSection(&g_state_lock);
    g_stats.active_blocked_ips = active;
    LeaveCriticalSection(&g_state_lock);

    char log_msg[384];
    snprintf(log_msg, sizeof(log_msg), "Blocked IP %s (%s) -> %s",
             ip, reason ? reason : "Manual/Policy", fw_status);
    db_insert_log("IPS_BLOCK", "HIGH", ip, log_msg, "IPS");
    printf("[IPS] %s\n", log_msg);
    return 0;
}

int ips_unblock_ip(const char *ip) {
    if (!ip || !is_valid_ipv4(ip)) return -1;

    char rule_name[96];
    make_rule_name(ip, rule_name, sizeof(rule_name));

    if (!is_local_or_protected_ip(ip) && g_stats.firewall_admin) {
        char del_cmd[256], out[512];
        snprintf(del_cmd, sizeof(del_cmd),
                 "netsh advfirewall firewall delete rule name=\"%s\"", rule_name);
        run_hidden_cmd(del_cmd, out, sizeof(out));
    }

    char now_str[32];
    format_timestamp(time(NULL), now_str, sizeof(now_str));

    EnterCriticalSection(&g_ips_lock);
    bool found = false;
    for (int i = 0; i < g_block_count; i++) {
        if (strcmp(g_blocks[i].ip, ip) == 0) {
            g_blocks[i].active = false;
            snprintf(g_blocks[i].fw_status, sizeof(g_blocks[i].fw_status), "UNBLOCKED");
            snprintf(g_blocks[i].unblocked_at, sizeof(g_blocks[i].unblocked_at), "%s", now_str);
            found = true;
            break;
        }
    }
    uint32_t active = 0;
    for (int i = 0; i < g_block_count; i++) {
        if (g_blocks[i].active) active++;
    }
    LeaveCriticalSection(&g_ips_lock);

    if (found) {
        db_mark_unblocked(ip, now_str);
    }

    EnterCriticalSection(&g_state_lock);
    g_stats.active_blocked_ips = active;
    LeaveCriticalSection(&g_state_lock);

    char log_msg[256];
    snprintf(log_msg, sizeof(log_msg), "Unblocked IP %s and removed firewall rule %s", ip, rule_name);
    db_insert_log("IPS_UNBLOCK", "LOW", ip, log_msg, "IPS");
    printf("[IPS] %s\n", log_msg);
    return found ? 0 : -1;
}

int ips_verify_rule(const char *ip, char *status_out, size_t status_len) {
    if (!ip || !is_valid_ipv4(ip) || !status_out || status_len == 0) return -1;
    char rule_name[96];
    make_rule_name(ip, rule_name, sizeof(rule_name));

    if (is_local_or_protected_ip(ip)) {
        snprintf(status_out, status_len, "VERIFIED: Protected Loopback (Logical IPS Drop Active)");
        return 0;
    }

    char cmd[256], out[1024];
    snprintf(cmd, sizeof(cmd),
             "netsh advfirewall firewall show rule name=\"%s\"", rule_name);
    int rc = run_hidden_cmd(cmd, out, sizeof(out));
    if (rc == 0 && (strstr(out, rule_name) != NULL || strstr(out, "Block") != NULL)) {
        snprintf(status_out, status_len, "VERIFIED: Windows Firewall Rule '%s' is ACTIVE (Action=Block)", rule_name);
        return 0;
    }
    if (!g_stats.firewall_admin) {
        snprintf(status_out, status_len, "LOGICAL DROP ONLY: Run SecTool as Administrator to enforce in Windows Firewall");
        return 1;
    }
    snprintf(status_out, status_len, "NOT FOUND in Windows Firewall (Rule '%s' inactive)", rule_name);
    return 1;
}

void ips_record_blocked_packet(const char *ip) {
    if (!g_ips_init || !ip) return;
    EnterCriticalSection(&g_ips_lock);
    for (int i = 0; i < g_block_count; i++) {
        if (g_blocks[i].active && strcmp(g_blocks[i].ip, ip) == 0) {
            g_blocks[i].blocked_packets++;
            break;
        }
    }
    LeaveCriticalSection(&g_ips_lock);
    db_increment_blocked_count(ip);
}

int ips_get_blocklist_json(char *buf, size_t buf_size) {
    return db_query_blocklist_json(buf, buf_size);
}
