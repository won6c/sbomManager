/* Decodes canned DNS responses (A and SOA) without any network I/O. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <ares.h>
static const unsigned char a_reply[] = {
    0x12,0x34, 0x81,0x80, 0,1, 0,1, 0,0, 0,0,
    7,'e','x','a','m','p','l','e', 3,'c','o','m', 0, 0,1, 0,1,
    0xc0,0x0c, 0,1, 0,1, 0,0,0x0e,0x10, 0,4, 93,184,216,34 };
static const unsigned char soa_reply[] = {
    0x12,0x35, 0x81,0x80, 0,1, 0,1, 0,0, 0,0,
    7,'e','x','a','m','p','l','e', 3,'c','o','m', 0, 0,6, 0,1,
    0xc0,0x0c, 0,6, 0,1, 0,0,0x0e,0x10, 0,38,
    2,'n','s', 0xc0,0x0c,
    5,'a','d','m','i','n', 0xc0,0x0c,
    0,0,0,1, 0,0,0x1c,0x20, 0,0,0x0e,0x10, 0,0x12,0x75,0, 0,0,0x0e,0x10 };
int main(void) {
    struct hostent *h = NULL;
    struct ares_addrttl ttls[4];
    int n = 4;
    if (ares_parse_a_reply(a_reply, sizeof a_reply, &h, ttls, &n) == ARES_SUCCESS) {
        char ip[INET_ADDRSTRLEN];
        for (int i = 0; i < n; i++)
            printf("%s %s ttl=%d\n", h->h_name, inet_ntop(AF_INET, &ttls[i].ipaddr, ip, sizeof ip), ttls[i].ttl);
        ares_free_hostent(h);
    }
    struct ares_soa_reply *soa = NULL;
    if (ares_parse_soa_reply(soa_reply, sizeof soa_reply, &soa) == ARES_SUCCESS) {
        printf("soa %s %s serial=%u\n", soa->nsname, soa->hostmaster, soa->serial);
        ares_free_data(soa);
    }
    char *name; long len;
    if (ares_expand_name(a_reply + 12, a_reply, sizeof a_reply, &name, &len) == ARES_SUCCESS) {
        printf("question %s\n", name);
        ares_free_string(name);
    }
    return 0;
}
