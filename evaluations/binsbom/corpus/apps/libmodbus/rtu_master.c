/* Modbus RTU master polling one slave over a serial line: reads coils and
 * holding registers, writes a coil block. Never serves requests (no modbus_reply). */
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <modbus.h>
int main(int argc, char **argv) {
    const char *dev = argc > 1 ? argv[1] : "/dev/ttyUSB0";
    int slave = argc > 2 ? atoi(argv[2]) : 1;
    modbus_t *ctx = modbus_new_rtu(dev, 19200, 'E', 8, 1);
    if (!ctx) return 1;
    modbus_set_slave(ctx, slave);
    modbus_set_response_timeout(ctx, 0, 500000);
    if (modbus_connect(ctx) == -1) {
        fprintf(stderr, "connect: %s\n", modbus_strerror(errno));
        modbus_free(ctx);
        return 1;
    }
    uint8_t coils[16];
    uint16_t regs[8];
    if (modbus_read_bits(ctx, 0, 16, coils) == 16)
        for (int i = 0; i < 16; i++) printf("coil %d = %d\n", i, coils[i]);
    if (modbus_read_registers(ctx, 0, 8, regs) == 8)
        printf("temperature %.2f\n", modbus_get_float(regs));
    uint8_t out[4] = {1, 0, 1, 1};
    if (modbus_write_bits(ctx, 32, 4, out) != 4)
        fprintf(stderr, "write: %s\n", modbus_strerror(errno));
    modbus_close(ctx);
    modbus_free(ctx);
    return 0;
}
