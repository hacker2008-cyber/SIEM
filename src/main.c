#include "sectool.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <shellapi.h>

CRITICAL_SECTION g_state_lock;
SiemStats g_stats;
static volatile bool g_running = true;

static BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    (void)ctrl_type;
    g_running = false;
    return TRUE;
}

static void print_banner(void) {
    printf("========================================================================\n");
    printf("   ____  _____ ____     _____ ___   ___  _\n");
    printf("  / ___|| ____/ ___|   |_   _/ _ \\ / _ \\| |\n");
    printf("  \\___ \\|  _|| |   _____ | || | | | | | | |\n");
    printf("   ___) | |__| |__|_____|| || |_| | |_| | |___\n");
    printf("  |____/|_____\\____|     |_| \\___/ \\___/|_____|   v%s (Pure C SIEM)\n", SECTOOL_VERSION);
    printf("========================================================================\n");
    printf("  Security Information & Event Management + IDS + IPS Engine\n");
    printf("========================================================================\n\n");
}

static void print_usage(const char *prog) {
    printf("Usage: %s [options]\n", prog);
    printf("  --port <N>       HTTP dashboard port (default: %d)\n", DEFAULT_HTTP_PORT);
    printf("  --db <path>      SQLite database file (default: %s)\n", DEFAULT_DB_PATH);
    printf("  --iface <name>   Network adapter name or substring\n");
    printf("  --ips            Start directly in IPS Active Drop mode\n");
    printf("  --no-capture     Skip Npcap live capture initialization\n");
    printf("  --no-browser     Do not auto-open dashboard in browser\n");
    printf("  --help           Show this help\n");
}

static const char *g_startup_iface_arg = NULL;

static DWORD WINAPI npcap_startup_worker(LPVOID param) {
    (void)param;
    if (capture_init() == 0) {
        NetInterfaceInfo ifaces[MAX_IFACES];
        int n = capture_list_interfaces(ifaces, MAX_IFACES);
        printf("[INIT] [OK] Npcap wpcap.dll loaded (%d network interfaces detected).\n", n);
        if (capture_start(g_startup_iface_arg) == 0) {
            printf("[INIT] [OK] Live packet capture active on: %s\n", g_stats.active_iface_desc);
        }
    } else {
        printf("[INIT] [INFO] Npcap restricted to Admin; starting Windows Live Traffic Monitor (iphlpapi)...\n");
        if (capture_start("OS_LIVE_FLOW") == 0) {
            printf("[INIT] [OK] Live OS traffic capture active (TCP/UDP/ICMP flows).\n");
        }
    }
    return 0;
}

int main(int argc, char *argv[]) {
    int port = DEFAULT_HTTP_PORT;
    const char *db_path = DEFAULT_DB_PATH;
    const char *iface_arg = NULL;
    SecurityMode initial_mode = MODE_IDS_PASSIVE;
    bool open_browser = true;
    bool enable_capture = true;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--db") == 0 && i + 1 < argc) {
            db_path = argv[++i];
        } else if (strcmp(argv[i], "--iface") == 0 && i + 1 < argc) {
            iface_arg = argv[++i];
        } else if (strcmp(argv[i], "--ips") == 0) {
            initial_mode = MODE_IPS_ACTIVE;
        } else if (strcmp(argv[i], "--no-capture") == 0) {
            enable_capture = false;
        } else if (strcmp(argv[i], "--no-browser") == 0) {
            open_browser = false;
        } else if (strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
    }

    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    print_banner();
    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);
    InitializeCriticalSection(&g_state_lock);
    memset(&g_stats, 0, sizeof(g_stats));
    g_stats.start_time = time(NULL);
    g_stats.mode = initial_mode;

    /* 1. Winsock2 Initialization */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "[ERROR] Winsock2 initialization failed.\n");
        return 1;
    }
    printf("[INIT] [OK] Winsock2 network subsystem initialized.\n");

    /* 2. SQLite3 Database Initialization */
    if (db_init(db_path) != 0) {
        fprintf(stderr, "[ERROR] Failed to initialize SQLite database (%s).\n", db_path);
        WSACleanup();
        return 1;
    }
    db_load_initial_counts(&g_stats);
    printf("[INIT] [OK] SQLite3 database ready: %s (existing packets=%llu, alerts=%llu)\n",
           db_path, (unsigned long long)g_stats.total_packets, (unsigned long long)g_stats.total_alerts);

    /* 3. IDS & Correlation Engine */
    ids_init();
    printf("[INIT] [OK] IDS & Sliding-Window Event Correlation Engine armed.\n");

    /* 4. IPS & Firewall Controller */
    ips_init();
    printf("[INIT] [OK] IPS Firewall Engine ready | Mode: %s | Privileges: %s\n",
           g_stats.mode == MODE_IPS_ACTIVE ? "IPS_ACTIVE" : "IDS_PASSIVE",
           g_stats.firewall_admin ? "Administrator (WinFW Active)" : "Standard User (Logical Drop)");

    /* 5. Npcap Packet Capture Initialization (non-blocking with timeout) */
    if (enable_capture) {
        g_startup_iface_arg = iface_arg;
        printf("[INIT] Initializing Npcap packet capture...\n");
        HANDLE hCapInit = CreateThread(NULL, 0, npcap_startup_worker, NULL, 0, NULL);
        if (hCapInit) {
            DWORD wait_res = WaitForSingleObject(hCapInit, 2500);
            if (wait_res == WAIT_TIMEOUT) {
                printf("[INIT] [WARN] Npcap driver init timed out (run as Admin for live NIC capture); Test Lab ready.\n");
            }
            CloseHandle(hCapInit);
        }
    } else {
        printf("[INIT] [INFO] Live Npcap capture skipped (--no-capture).\n");
    }

    /* 6. HTTP Dashboard Server */
    if (http_server_start(port) != 0) {
        fprintf(stderr, "[ERROR] Failed to bind HTTP dashboard on port %d.\n", port);
        capture_cleanup();
        db_close();
        WSACleanup();
        return 1;
    }

    char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%d", port);
    printf("[INIT] [OK] SIEM Web Dashboard listening at %s\n", url);
    db_insert_log("SIEM_STARTUP", "LOW", "SYSTEM", "SecTool SIEM engine initialized successfully", "CORE");

    printf("\n------------------------------------------------------------------------\n");
    printf("  SecTool is running! Press Ctrl+C to stop.\n");
    printf("  Dashboard URL : %s\n", url);
    printf("  SQLite File   : %s\n", db_path);
    printf("------------------------------------------------------------------------\n\n");

    if (open_browser) {
        ShellExecuteA(NULL, "open", url, NULL, NULL, SW_SHOWNORMAL);
    }

    while (g_running) {
        Sleep(1000);
        capture_tick_throughput();
    }

    printf("\n[SHUTDOWN] Stopping SecTool SIEM...\n");
    http_server_stop();
    capture_cleanup();
    db_insert_log("SIEM_SHUTDOWN", "LOW", "SYSTEM", "SecTool SIEM stopped cleanly", "CORE");
    db_close();
    DeleteCriticalSection(&g_state_lock);
    WSACleanup();
    printf("[SHUTDOWN] Clean exit.\n");
    return 0;
}
