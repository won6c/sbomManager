/* Offline register-map tool: packs coil bitmaps and IEEE floats into a Modbus
 * register image and back. Uses the data helpers and mapping only; never
 * opens a Modbus context. */
#include <stdio.h>
#include <stdlib.h>
#include <modbus.h>
int main(int argc, char **argv) {
    modbus_mapping_t *map = modbus_mapping_new(32, 0, 16, 0);
    if (!map) return 1;
    uint8_t packed[4] = {0xA5, 0x3C, 0x0F, 0xF0};
    modbus_set_bits_from_bytes(map->tab_bits, 0, 32, packed);
    for (int i = 0; i < 4; i++)
        printf("byte %d = %02x\n", i, modbus_get_byte_from_bits(map->tab_bits, i * 8, 8));
    for (int i = 1; i < argc && i <= 8; i++)
        modbus_set_float((float)atof(argv[i]), &map->tab_registers[(i - 1) * 2]);
    for (int i = 0; i < 8; i++)
        printf("reg %d: %04x %04x -> %g\n", i * 2, map->tab_registers[i * 2],
               map->tab_registers[i * 2 + 1], modbus_get_float(&map->tab_registers[i * 2]));
    modbus_mapping_free(map);
    return 0;
}
