/* Minimal h2c (prior knowledge) server over stdin/stdout, inetd style: feeds the
 * incoming bytes to a server session and answers every request with a short body. */
#include <stdio.h>
#include <string.h>
#include <nghttp2/nghttp2.h>

#define NV(n, v) {(uint8_t *)n, (uint8_t *)v, sizeof(n) - 1, sizeof(v) - 1, NGHTTP2_NV_FLAG_NONE}
static const char body[] = "hello from h2\n";

static ssize_t send_cb(nghttp2_session *s, const uint8_t *d, size_t len, int fl, void *u) {
    (void)s; (void)fl; (void)u;
    return (ssize_t)fwrite(d, 1, len, stdout);
}
static ssize_t read_cb(nghttp2_session *s, int32_t id, uint8_t *buf, size_t len,
                       uint32_t *flags, nghttp2_data_source *src, void *u) {
    (void)s; (void)id; (void)src; (void)u;
    size_t n = sizeof body - 1 < len ? sizeof body - 1 : len;
    memcpy(buf, body, n);
    *flags |= NGHTTP2_DATA_FLAG_EOF;
    return (ssize_t)n;
}
static int on_header(nghttp2_session *s, const nghttp2_frame *f, const uint8_t *name, size_t nl,
                     const uint8_t *value, size_t vl, uint8_t fl, void *u) {
    (void)s; (void)fl; (void)u;
    fprintf(stderr, "[%d] %.*s: %.*s\n", f->hd.stream_id, (int)nl, name, (int)vl, value);
    return 0;
}
static int on_frame_recv(nghttp2_session *s, const nghttp2_frame *f, void *u) {
    (void)u;
    if (f->hd.type == NGHTTP2_HEADERS && (f->hd.flags & NGHTTP2_FLAG_END_STREAM)) {
        nghttp2_nv hdrs[] = {NV(":status", "200"), NV("content-type", "text/plain")};
        nghttp2_data_provider dp;
        dp.source.ptr = NULL;
        dp.read_callback = read_cb;
        return nghttp2_submit_response(s, f->hd.stream_id, hdrs, 2, &dp);
    }
    return 0;
}
static int on_close(nghttp2_session *s, int32_t id, uint32_t err, void *u) {
    (void)s; (void)u;
    fprintf(stderr, "[%d] closed (%u)\n", id, err);
    return 0;
}

int main(void) {
    nghttp2_session_callbacks *cb;
    nghttp2_session *s;
    nghttp2_session_callbacks_new(&cb);
    nghttp2_session_callbacks_set_send_callback(cb, send_cb);
    nghttp2_session_callbacks_set_on_header_callback(cb, on_header);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cb, on_frame_recv);
    nghttp2_session_callbacks_set_on_stream_close_callback(cb, on_close);
    if (nghttp2_session_server_new(&s, cb, NULL) != 0) return 1;
    nghttp2_session_callbacks_del(cb);
    nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 100}};
    nghttp2_submit_settings(s, NGHTTP2_FLAG_NONE, iv, 1);
    uint8_t buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, stdin)) > 0) {
        if (nghttp2_session_mem_recv(s, buf, n) < 0) break;
        if (nghttp2_session_send(s) != 0) break;
        fflush(stdout);
    }
    nghttp2_session_del(s);
    return 0;
}
