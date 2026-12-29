/* Guest only. Read the managed-mode router advertisement delivered to veth0. */
#include <arpa/inet.h>
#include <netinet/icmp6.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int matches(const unsigned char *packet, size_t size) {
    struct nd_router_advert ra;
    if (size < sizeof(ra)) return 0;
    memcpy(&ra, packet, sizeof(ra));
    if (ra.nd_ra_type != ND_ROUTER_ADVERT || ra.nd_ra_code != 0 ||
        (ra.nd_ra_flags_reserved & 0xc0) != 0xc0 ||
        ntohs(ra.nd_ra_router_lifetime) != 90) return 0;

    struct in6_addr network, resolver;
    inet_pton(AF_INET6, "2001:db8:1::", &network);
    inet_pton(AF_INET6, "2001:db8:1::53", &resolver);
    int prefix = 0, dns = 0;
    for (size_t offset = sizeof(ra); offset < size; ) {
        const unsigned char *p = packet + offset;
        if (size - offset < 2 || !p[1]) return 0;
        size_t len = p[1] * 8;
        if (len > size - offset) return 0;
        /* Prefix information: on-link, no autonomous address configuration. */
        if (p[0] == ND_OPT_PREFIX_INFORMATION && len == 32 && p[2] == 64 &&
            (p[3] & 0xc0) == 0x80 && !memcmp(p + 16, &network, 16)) prefix++;
        /* Recursive DNS server option, lifetime 90 seconds. */
        const uint32_t lifetime = htonl(90);
        if (p[0] == 25 && len == 24 && !memcmp(p + 4, &lifetime, 4) &&
            !memcmp(p + 8, &resolver, 16)) dns++;
        offset += len;
    }
    return prefix == 1 && dns == 1;
}

int main(void) {
    int fd = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "veth0", sizeof("veth0"))) return 1;
    FILE *ready = fopen("/tmp/check-ra.ready", "wx");
    if (!ready || fclose(ready)) return 1;
    alarm(25);
    unsigned char packet[2048];
    ssize_t n;
    while ((n = recv(fd, packet, sizeof(packet), 0)) > 0) {
        if (matches(packet, n)) {
            puts("radvd managed flags, router lifetime, on-link /64 and RDNSS passed");
            return 0;
        }
    }
    return 1;
}
