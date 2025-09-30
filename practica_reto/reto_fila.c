/*
 * reto_fila.c
 *
 * Raw socket que recibe y decodifica mensajes IGMP (IPv4):
 *   - IGMPv1/v2: Query (0x11), Report v1 (0x12), Report v2 (0x16), Leave (0x17)
 *   - IGMPv3: Membership Report (0x22) — se detecta y se muestra cabecera básica.
 *
 * Requiere privilegios (root/CAP_NET_RAW).
 *
 * Compilar:
 *   gcc -Wall -O2 reto_fila.c -o reto_fila
 *
 * Uso:
 *   sudo ./reto_fila [-i ifname] [-g grupo_multicast]
 *
 *   -i: Filtrar por interfaz
 *   -g: Filtrar por grupo multicast específico
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef IP_PKTINFO
#define IP_PKTINFO 8
#endif

// Contadores globales para estadísticas
static volatile sig_atomic_t keep = 1;
static unsigned long counters[256] = {0}; // Contadores por tipo IGMP
static time_t last_report_time = 0;
static const int REPORT_INTERVAL = 10; // Segundos

// Filtros
static uint32_t filter_group = 0; // 0 = no filtrar (network byte order)
static int filter_ifindex = 0;

static void on_int(int sig){ (void)sig; keep = 0; }

static const char* igmp_type_name(uint8_t t){
    switch (t) {
        case 0x11: return "Membership Query";
        case 0x12: return "Membership Report (v1)";
        case 0x16: return "Membership Report (v2)";
        case 0x17: return "Leave Group (v2)";
        case 0x22: return "Membership Report (v3)";
        default:   return "Unknown";
    }
}

// IGMPv1/v2 header (sin opciones IP)
struct igmpv2_hdr {
    uint8_t  type;
    uint8_t  max_resp_time;
    uint16_t checksum;
    uint32_t group;
} __attribute__((packed));

// Cabecera básica IGMPv3 Report
struct igmpv3_report_hdr {
    uint8_t  type;
    uint8_t  resv1;
    uint16_t checksum;
    uint16_t resv2;
    uint16_t num_groups;
} __attribute__((packed));

static void print_ipv4(uint32_t be){
    struct in_addr a; a.s_addr = be;
    char s[INET_ADDRSTRLEN]; inet_ntop(AF_INET, &a, s, sizeof(s));
    printf("%s", s);
}

// Función para mostrar estadísticas cada 10 segundos
static void show_stats(void) {
    time_t now = time(NULL);
    if (now - last_report_time >= REPORT_INTERVAL) {
        printf("\n=== Estadísticas IGMP (últimos %d segundos) ===\n", REPORT_INTERVAL);
        printf("Query (0x11):        %lu\n", counters[0x11]);
        printf("Report v1 (0x12):    %lu\n", counters[0x12]);
        printf("Report v2 (0x16):    %lu\n", counters[0x16]);
        printf("Leave (0x17):        %lu\n", counters[0x17]);
        printf("Report v3 (0x22):    %lu\n", counters[0x22]);
        
        // Contadores para otros tipos
        for (int i = 0; i < 256; i++) {
            if (counters[i] > 0 && i != 0x11 && i != 0x12 && i != 0x16 && i != 0x17 && i != 0x22) {
                printf("Tipo 0x%02x:         %lu\n", i, counters[i]);
            }
        }
        printf("=====================================\n\n");
        
        // Resetear contadores y tiempo
        memset(counters, 0, sizeof(counters));
        last_report_time = now;
    }
}

// Función para verificar si un paquete pasa el filtro de grupo
static bool passes_group_filter(uint8_t igmp_type, uint32_t group_in_packet) {
    if (filter_group == 0) return true; // Sin filtro
    
    // Para Query general (group = 0.0.0.0), mostramos si no hay filtro o si el filtro es 0.0.0.0
    if (group_in_packet == 0 && filter_group == 0) return true;
    if (group_in_packet == 0) return false;
    
    return (group_in_packet == filter_group);
}

int main(int argc, char **argv){
    const char *ifname = NULL;
    const char *group_str = NULL;
    int opt;
    
    while ((opt = getopt(argc, argv, "i:g:")) != -1) {
        switch (opt) {
            case 'i':
                ifname = optarg;
                break;
            case 'g':
                group_str = optarg;
                break;
            default:
                fprintf(stderr, "Uso: %s [-i ifname] [-g grupo_multicast]\n", argv[0]);
                return 1;
        }
    }

    // Configurar filtro de grupo si se especificó
    if (group_str) {
        struct in_addr addr;
        if (inet_pton(AF_INET, group_str, &addr) != 1) {
            fprintf(stderr, "Error: Grupo multicast '%s' inválido\n", group_str);
            return 1;
        }
        filter_group = addr.s_addr;
        printf("[igmp_sniffer] Filtrando por grupo: %s\n", group_str);
    }

    int s = socket(AF_INET, SOCK_RAW, IPPROTO_IGMP);
    if (s < 0) { perror("socket(IPPROTO_IGMP)"); return 1; }

    // Queremos recibir info de interfaz
    int on = 1;
    if (setsockopt(s, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on)) < 0) {
        perror("setsockopt(IP_PKTINFO)"); /* no fatal */
    }

    if (ifname) {
        filter_ifindex = if_nametoindex(ifname);
        if (!filter_ifindex) { perror("if_nametoindex"); close(s); return 1; }
        printf("[igmp_sniffer] Filtrando por interfaz: %s (idx=%d)\n", ifname, filter_ifindex);
    }

    signal(SIGINT, on_int);
    printf("[igmp_sniffer] Escuchando IGMP (root), Ctrl+C para salir…\n");
    last_report_time = time(NULL);

    while (keep) {
        // Recibir con ancillaries para checar interfaz
        char buf[2048];
        char cmsgbuf[256];
        struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
        struct sockaddr_in src; socklen_t slen = sizeof(src);
        struct msghdr msg; memset(&msg, 0, sizeof(msg));
        msg.msg_name = &src; msg.msg_namelen = slen;
        msg.msg_iov = &iov;  msg.msg_iovlen = 1;
        msg.msg_control = cmsgbuf; msg.msg_controllen = sizeof(cmsgbuf);

        ssize_t n = recvmsg(s, &msg, 0);
        if (n <= 0) continue;

        // Filtrado por interfaz (si se pidió)
        if (filter_ifindex) {
            struct cmsghdr *c;
            int got = 0;
            for (c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
                if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO) {
                    struct in_pktinfo *pi = (struct in_pktinfo*)CMSG_DATA(c);
                    if (pi && pi->ipi_ifindex == filter_ifindex) got = 1;
                }
            }
            if (!got) continue;
        }

        // El kernel incluye cabecera IP en sockets RAW
        if ((size_t)n < sizeof(struct iphdr)) continue;
        struct iphdr *iph = (struct iphdr*)buf;
        if (iph->version != 4) continue;
        size_t ihl = (size_t)iph->ihl * 4;
        if (n < (ssize_t)(ihl + sizeof(struct igmpv2_hdr))) continue;

        struct igmpv2_hdr *ig = (struct igmpv2_hdr*)(buf + ihl);
        uint8_t igmp_type = ig->type;

        // Aplicar filtro de grupo
        if (!passes_group_filter(igmp_type, ig->group)) {
            continue; // Saltar paquete si no pasa el filtro
        }

        // Actualizar contadores
        counters[igmp_type]++;
        show_stats();

        // Mostrar información del paquete
        struct in_addr saddr = { .s_addr = iph->saddr };
        struct in_addr daddr = { .s_addr = iph->daddr };
        char ssrc[INET_ADDRSTRLEN], sdst[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &saddr, ssrc, sizeof(ssrc));
        inet_ntop(AF_INET, &daddr, sdst, sizeof(sdst));

        printf("IGMP %s  len=%zd  src=%s  dst=%s  ",
               igmp_type_name(igmp_type), n, ssrc, sdst);

        if (igmp_type == 0x11) { // Query
            printf("Query{ MaxRespCode=%u, Group=", ig->max_resp_time);
            print_ipv4(ig->group);
            printf(" }\n");
        } else if (igmp_type == 0x12 || igmp_type == 0x16) { // Reports v1/v2
            printf("Report{ Group="); print_ipv4(ig->group); printf(" }\n");
        } else if (igmp_type == 0x17) { // Leave
            printf("Leave{ Group="); print_ipv4(ig->group); printf(" }\n");
        } else if (igmp_type == 0x22) { // v3 Report
            // Parsear cabecera IGMPv3
            if (n >= (ssize_t)(ihl + sizeof(struct igmpv3_report_hdr))) {
                struct igmpv3_report_hdr *v3hdr = (struct igmpv3_report_hdr*)ig;
                printf("Report v3{ NumGroups=%u }\n", ntohs(v3hdr->num_groups));
            } else {
                printf("Report v3 (paquete demasiado corto)\n");
            }
        } else {
            printf("Tipo 0x%02X\n", igmp_type);
        }

        fflush(stdout);
    }

    // Mostrar estadísticas finales al salir
    printf("\n=== Estadísticas finales ===\n");
    printf("Query (0x11):        %lu\n", counters[0x11]);
    printf("Report v1 (0x12):    %lu\n", counters[0x12]);
    printf("Report v2 (0x16):    %lu\n", counters[0x16]);
    printf("Leave (0x17):        %lu\n", counters[0x17]);
    printf("Report v3 (0x22):    %lu\n", counters[0x22]);
    
    for (int i = 0; i < 256; i++) {
        if (counters[i] > 0 && i != 0x11 && i != 0x12 && i != 0x16 && i != 0x17 && i != 0x22) {
            printf("Tipo 0x%02x:         %lu\n", i, counters[i]);
        }
    }

    close(s);
    return 0;
}