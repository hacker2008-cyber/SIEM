#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static void send_tcp_probe(const char *ip, uint16_t port, int timeout_ms) {
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return;

    u_long nonblock = 1;
    ioctlsocket(s, FIONBIO, &nonblock);

    struct sockaddr_in addr;
    ZeroMemory(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, ip, &addr.sin_addr);

    connect(s, (struct sockaddr *)&addr, sizeof(addr));

    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET(s, &wfds);
    struct timeval tv;
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    if (select(0, NULL, &wfds, NULL, &tv) > 0) {
        int err = 0;
        int len = sizeof(err);
        getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&err, &len);
        if (err == 0) {
            printf("  [OPEN]     %s:%u\n", ip, port);
        }
    }
    closesocket(s);
}

static void send_udp_probe(const char *ip, uint16_t port, const char *payload) {
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return;

    struct sockaddr_in addr;
    ZeroMemory(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    inet_pton(AF_INET, ip, &addr.sin_addr);

    sendto(s, payload, (int)strlen(payload), 0, (struct sockaddr *)&addr, sizeof(addr));
    closesocket(s);
}

static void send_icmp_ping(const char *ip, int count) {
    HANDLE hIcmp = IcmpCreateFile();
    if (hIcmp == INVALID_HANDLE_VALUE) {
        printf("[ICMP] IcmpCreateFile failed\n");
        return;
    }

    IPAddr dest = 0;
    inet_pton(AF_INET, ip, &dest);
    char send_data[32] = "SecTool_ICMP_Test_Packet";
    DWORD reply_size = sizeof(ICMP_ECHO_REPLY) + sizeof(send_data) + 16;
    void *reply_buf = malloc(reply_size);

    for (int i = 0; i < count; i++) {
        DWORD dw = IcmpSendEcho(hIcmp, dest, send_data, sizeof(send_data),
                                NULL, reply_buf, reply_size, 800);
        if (dw > 0) {
            PICMP_ECHO_REPLY rep = (PICMP_ECHO_REPLY)reply_buf;
            printf("  [ICMP] Reply from %s: bytes=%u time=%lums TTL=%u\n",
                   ip, rep->DataSize, rep->RoundTripTime, rep->Options.Ttl);
        } else {
            printf("  [ICMP] Echo sent to %s (seq=%d)\n", ip, i + 1);
        }
        Sleep(120);
    }

    free(reply_buf);
    IcmpCloseHandle(hIcmp);
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        printf("SecTool Pure-C Traffic & Port Scan Generator\n");
        printf("Usage:\n");
        printf("  %s <target_ip> normal     (Send TCP, UDP, ICMP normal traffic)\n", argv[0]);
        printf("  %s <target_ip> portscan   (Scan 12 ports to trigger IDS-101)\n", argv[0]);
        printf("  %s <target_ip> synburst   (Send 30 rapid TCP probes to trigger IDS-102)\n", argv[0]);
        printf("  %s <target_ip> icmp       (Send 18 ICMP Echo packets to trigger IDS-104)\n", argv[0]);
        return 1;
    }

    const char *target = argv[1];
    const char *mode = argv[2];

    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return 1;

    printf("[TRAFFIC-GEN] Target: %s | Scenario: %s\n", target, mode);

    if (_stricmp(mode, "normal") == 0) {
        printf("[TEST] Sending TCP packet...\n");
        send_tcp_probe(target, 80, 150);
        printf("[TEST] Sending UDP packet...\n");
        send_udp_probe(target, 53, "SecTool_UDP_Test");
        printf("[TEST] Sending ICMP packet...\n");
        send_icmp_ping(target, 2);
    } else if (_stricmp(mode, "portscan") == 0) {
        uint16_t ports[12] = {21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 3306, 3389};
        printf("[TEST] Scanning 12 TCP ports against %s...\n", target);
        for (int i = 0; i < 12; i++) {
            printf("  Probing %s:%u\n", target, ports[i]);
            send_tcp_probe(target, ports[i], 80);
            Sleep(60);
        }
    } else if (_stricmp(mode, "synburst") == 0) {
        printf("[TEST] Sending 30 rapid TCP probes to %s:80...\n", target);
        for (int i = 0; i < 30; i++) {
            send_tcp_probe(target, 80, 30);
            Sleep(25);
        }
    } else if (_stricmp(mode, "icmp") == 0) {
        printf("[TEST] Sending 18 ICMP Echo requests to %s...\n", target);
        send_icmp_ping(target, 18);
    } else {
        printf("[ERROR] Unknown scenario: %s\n", mode);
    }

    WSACleanup();
    printf("[TRAFFIC-GEN] Done.\n");
    return 0;
}
