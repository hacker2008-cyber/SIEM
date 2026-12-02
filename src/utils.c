#include "sectool.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

void format_timestamp(time_t t, char *buf, size_t len) {
    if (!buf || len == 0) return;
    struct tm tm_info;
    if (localtime_s(&tm_info, &t) == 0) {
        strftime(buf, len, "%Y-%m-%d %H:%M:%S", &tm_info);
    } else {
        snprintf(buf, len, "1970-01-01 00:00:00");
    }
}

const char *proto_to_str(ProtocolType p) {
    switch (p) {
        case PROTO_TCP:  return "TCP";
        case PROTO_UDP:  return "UDP";
        case PROTO_ICMP: return "ICMP";
        default:         return "OTHER";
    }
}

const char *severity_to_str(SeverityLevel s) {
    switch (s) {
        case SEV_CRITICAL: return "CRITICAL";
        case SEV_HIGH:     return "HIGH";
        case SEV_MEDIUM:   return "MEDIUM";
        default:           return "LOW";
    }
}

int json_escape(const char *src, char *dst, size_t dst_size) {
    if (!dst || dst_size == 0) return 0;
    if (!src) {
        dst[0] = '\0';
        return 0;
    }
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 7 < dst_size; i++) {
        unsigned char c = (unsigned char)src[i];
        switch (c) {
            case '\"': dst[j++] = '\\'; dst[j++] = '\"'; break;
            case '\\': dst[j++] = '\\'; dst[j++] = '\\'; break;
            case '\b': dst[j++] = '\\'; dst[j++] = 'b';  break;
            case '\f': dst[j++] = '\\'; dst[j++] = 'f';  break;
            case '\n': dst[j++] = '\\'; dst[j++] = 'n';  break;
            case '\r': dst[j++] = '\\'; dst[j++] = 'r';  break;
            case '\t': dst[j++] = '\\'; dst[j++] = 't';  break;
            default:
                if (c < 0x20) {
                    j += (size_t)snprintf(dst + j, dst_size - j, "\\u%04x", c);
                } else {
                    dst[j++] = (char)c;
                }
                break;
        }
    }
    dst[j] = '\0';
    return (int)j;
}

bool is_valid_ipv4(const char *ip) {
    if (!ip || strlen(ip) < 7 || strlen(ip) > 15) return false;
    struct in_addr addr;
    return inet_pton(AF_INET, ip, &addr) == 1;
}

bool is_local_or_protected_ip(const char *ip) {
    if (!ip) return true;
    if (strncmp(ip, "127.", 4) == 0) return true;
    if (strcmp(ip, "0.0.0.0") == 0) return true;
    if (strcmp(ip, "255.255.255.255") == 0) return true;
    return false;
}
