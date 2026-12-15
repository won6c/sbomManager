/* Request generator: serialises an HTTP/2 client connection preface, SETTINGS and
 * one GET per URL path given on the command line to stdout, for replay against a
 * server (load test / fuzz seed). Only produces frames; never parses a response. */
#include <stdio.h>
#include <string.h>
#include <nghttp2/nghttp2.h>

int main(int argc, char **argv) {
    nghttp2_session_callbacks *cb;
    nghttp2_session *s;
    nghttp2_session_callbacks_new(&cb);
    if (nghttp2_session_client_new(&s, cb, NULL) != 0) return 1;
    nghttp2_session_callbacks_del(cb);
    fwrite(NGHTTP2_CLIENT_MAGIC, 1, NGHTTP2_CLIENT_MAGIC_LEN, stdout);
    nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_ENABLE_PUSH, 0},
                                   {NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 1 << 20}};
    nghttp2_submit_settings(s, NGHTTP2_FLAG_NONE, iv, 2);
    const char *host = "localhost";
    for (int i = 1; i < argc; i++) {
        nghttp2_nv nva[] = {
            {(uint8_t *)":method", (uint8_t *)"GET", 7, 3, NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *)":scheme", (uint8_t *)"http", 7, 4, NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *)":authority", (uint8_t *)host, 10, strlen(host), NGHTTP2_NV_FLAG_NONE},
            {(uint8_t *)":path", (uint8_t *)argv[i], 5, strlen(argv[i]), NGHTTP2_NV_FLAG_NONE},
        };
        if (nghttp2_submit_request(s, NULL, nva, 4, NULL, NULL) < 0) return 2;
    }
    const uint8_t *data;
    ssize_t n;
    while ((n = nghttp2_session_mem_send(s, &data)) > 0) fwrite(data, 1, (size_t)n, stdout);
    nghttp2_session_del(s);
    return n < 0 ? 3 : 0;
}
