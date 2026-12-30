/* Guest only. Check router advertisements and the stateless DHCPv6 reply on veth0. */
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netpacket/packet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int matches(const unsigned char *packet, size_t size, int wan) {
    struct nd_router_advert ra;
    if (size < sizeof(ra)) return 0;
    memcpy(&ra, packet, sizeof(ra));
    if (ra.nd_ra_type != ND_ROUTER_ADVERT || ra.nd_ra_code != 0 ||
        (ra.nd_ra_flags_reserved & 0xc0) != (wan ? 0x40 : 0xc0) ||
        ntohs(ra.nd_ra_router_lifetime) != (wan ? 30 : 90)) return 0;

    struct in6_addr network, resolver, retired;
    inet_pton(AF_INET6, wan ? "2001:db8:41::" : "2001:db8:1::", &network);
    inet_pton(AF_INET6, wan ? "2001:db8:41::1" : "2001:db8:1::53", &resolver);
    inet_pton(AF_INET6, "2001:db8:31::", &retired);
    int prefix = 0, dns = 0, deprecated = 0;
    for (size_t offset = sizeof(ra); offset < size; ) {
        const unsigned char *p = packet + offset;
        if (size - offset < 2 || !p[1]) return 0;
        size_t len = p[1] * 8;
        if (len > size - offset) return 0;
        if (p[0] == ND_OPT_PREFIX_INFORMATION) {
            if (len != 32 || p[2] != 64 || (p[3] & 0xc0) != (wan ? 0xc0 : 0x80)) return 0;
            uint32_t valid, preferred;
            memcpy(&valid, p + 4, 4);
            memcpy(&preferred, p + 8, 4);
            valid = ntohl(valid);
            preferred = ntohl(preferred);
            if (!memcmp(p + 16, &network, 16)) {
                if (wan && (!preferred || preferred > 190 || preferred > valid || valid > 280)) return 0;
                prefix++;
            } else if (wan && !memcmp(p + 16, &retired, 16)) {
                if (preferred || valid != 20) return 0;
                deprecated++;
            } else return 0;
        }
        if (p[0] == 25) {
            const uint32_t lifetime = htonl(wan ? 20 : 90);
            if (len != 24 || memcmp(p + 4, &lifetime, 4) || memcmp(p + 8, &resolver, 16)) return 0;
            dns++;
        }
        offset += len;
    }
    return prefix == 1 && dns == 1 && deprecated == wan;
}

static unsigned u16(const unsigned char *p) {
    return (p[0] << 8) | p[1];
}

/* Only the single unfragmented DHCPv6 exchange in this isolated fixture.
 * Match the reply to the client's Information-request transaction ID. */
static int check_dhcp6(void) {
    int fd = socket(AF_PACKET, SOCK_DGRAM, htons(ETH_P_ALL));
    struct sockaddr_ll device = {
        .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL),
        .sll_ifindex = (int)if_nametoindex("veth0")
    };
    if (fd < 0 || !device.sll_ifindex ||
        bind(fd, (struct sockaddr *)&device, sizeof(device))) return 1;
    FILE *ready = fopen("/tmp/check-dhcp6.ready", "wx");
    if (!ready || fclose(ready)) return 1;

    alarm(15);
    struct in6_addr resolver;
    inet_pton(AF_INET6, "2001:db8:41::1", &resolver);
    unsigned char packet[2048], xid[3] = {0};
    int requested = 0;
    ssize_t n;
    while ((n = recv(fd, packet, sizeof(packet), 0)) > 0) {
        if (n < 52 || packet[0] >> 4 != 6 || packet[6] != IPPROTO_UDP) continue;
        const unsigned char *udp = packet + 40;
        size_t size = u16(udp + 4);
        if (size < 12 || size != u16(packet + 4) || size + 40 > (size_t)n) continue;

        if (u16(udp) == 546 && u16(udp + 2) == 547 && udp[8] == 11) {
            memcpy(xid, udp + 9, 3);
            requested = 1;
            continue;
        }
        if (!requested || u16(udp) != 547 || u16(udp + 2) != 546 ||
            udp[8] != 7 || memcmp(xid, udp + 9, 3)) continue;

        int dns = 0;
        for (size_t offset = 12; offset < size; ) {
            if (size - offset < 4) return 1;
            unsigned code = u16(udp + offset);
            size_t length = u16(udp + offset + 2);
            offset += 4;
            if (length > size - offset) return 1;
            if (code == 3 || code == 4 || code == 25) return 1; /* IA_NA, IA_TA, IA_PD */
            if (code == 23) {
                if (length != 16 || memcmp(udp + offset, &resolver, 16)) return 1;
                dns++;
            }
            offset += length;
        }
        if (dns != 1) return 1;
        puts("WAN stateless DHCPv6 DNS passed");
        return 0;
    }
    return 1;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "dhcp6")) return check_dhcp6();
    int wan = argc == 2 && !strcmp(argv[1], "wan");
    if (argc != 1 && !wan) return 1;
    int fd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "veth0", sizeof("veth0"))) return 1;
    FILE *ready = fopen("/tmp/check-ra.ready", "wx");
    if (!ready || fclose(ready)) return 1;
    alarm(25);
    unsigned char packet[2048];
    ssize_t n;
    while ((n = recv(fd, packet, sizeof(packet), 0)) > 0) {
        if (matches(packet, n, wan)) {
            if (wan) puts("WAN SLAAC flags, current and deprecated prefixes, RDNSS passed");
            else puts("radvd managed flags, router lifetime, on-link /64 and RDNSS passed");
            return 0;
        }
    }
    return 1;
}
