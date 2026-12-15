/* Resolves a host name with ares_getaddrinfo and a select() event loop. */
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <ares.h>
static void done(void *arg, int status, int timeouts, struct ares_addrinfo *res) {
    (void)arg; (void)timeouts;
    if (status != ARES_SUCCESS) { fprintf(stderr, "%s\n", ares_strerror(status)); return; }
    for (struct ares_addrinfo_node *n = res->nodes; n; n = n->ai_next) {
        char buf[INET6_ADDRSTRLEN];
        const void *a = n->ai_family == AF_INET
            ? (const void *)&((struct sockaddr_in *)n->ai_addr)->sin_addr
            : (const void *)&((struct sockaddr_in6 *)n->ai_addr)->sin6_addr;
        puts(inet_ntop(n->ai_family, a, buf, sizeof buf));
    }
    ares_freeaddrinfo(res);
}
int main(int argc, char **argv) {
    ares_channel ch;
    if (ares_library_init(ARES_LIB_INIT_ALL) != ARES_SUCCESS) return 1;
    if (ares_init(&ch) != ARES_SUCCESS) return 1;
    struct ares_addrinfo_hints hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    ares_getaddrinfo(ch, argc > 1 ? argv[1] : "localhost", "80", &hints, done, NULL);
    for (;;) {
        fd_set r, w; FD_ZERO(&r); FD_ZERO(&w);
        int nfds = ares_fds(ch, &r, &w);
        if (nfds == 0) break;
        struct timeval tv, *tvp = ares_timeout(ch, NULL, &tv);
        select(nfds, &r, &w, NULL, tvp);
        ares_process(ch, &r, &w);
    }
    ares_destroy(ch);
    ares_library_cleanup();
    return 0;
}
