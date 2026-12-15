/* Modbus/TCP slave: serves a register map with modbus_reply. Never acts as a
 * master (no modbus_read_* / modbus_write_* client calls). */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <modbus.h>
int main(int argc, char **argv) {
    const char *ip = argc > 1 ? argv[1] : "0.0.0.0";
    int port = argc > 2 ? atoi(argv[2]) : 1502;
    modbus_t *ctx = modbus_new_tcp(ip, port);
    if (!ctx) return 1;
    modbus_mapping_t *map = modbus_mapping_new(64, 64, 128, 128);
    if (!map) { modbus_free(ctx); return 1; }
    for (int i = 0; i < 128; i++) map->tab_input_registers[i] = (uint16_t)(i * 10);
    int ls = modbus_tcp_listen(ctx, 1);
    if (ls < 0) { fprintf(stderr, "listen: %s\n", modbus_strerror(errno)); return 1; }
    modbus_tcp_accept(ctx, &ls);
    for (;;) {
        uint8_t q[MODBUS_TCP_MAX_ADU_LENGTH];
        int rc = modbus_receive(ctx, q);
        if (rc > 0) modbus_reply(ctx, q, rc, map);
        else if (rc == -1) break;
    }
    close(ls);
    modbus_mapping_free(map);
    modbus_close(ctx);
    modbus_free(ctx);
    return 0;
}
