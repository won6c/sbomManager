/* Sets up a resolver channel with an address sort list (config path, no queries). */
#include <stdio.h>
#include <string.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ares.h>
int main(int argc, char **argv) {
    ares_channel ch;
    struct ares_options o;
    memset(&o, 0, sizeof o);
    o.flags = ARES_FLAG_NOSEARCH;
    if (ares_library_init(ARES_LIB_INIT_ALL) != ARES_SUCCESS) return 1;
    int r = ares_init_options(&ch, &o, ARES_OPT_FLAGS);
    if (r != ARES_SUCCESS) { fprintf(stderr, "init: %s\n", ares_strerror(r)); return 1; }
    const char *sl = argc > 1 ? argv[1] : "130.155.160.0/255.255.240.0 130.155.0.0 fe80::/10";
    r = ares_set_sortlist(ch, sl);
    printf("sortlist: %s\n", ares_strerror(r));
    struct in6_addr a6;
    if (argc > 2 && ares_inet_pton(AF_INET6, argv[2], &a6) == 1) puts("valid IPv6");
    ares_destroy(ch);
    ares_library_cleanup();
    return 0;
}
