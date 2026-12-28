/* Deliberately vulnerable lab parser. Local fixture only.
   Format: 4-byte magic "LAB1", 1 length byte, then payload.
   Bug: payload is copied into a 16-byte heap buffer using the
   attacker-controlled length byte without a bounds check. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int parse_lab(const uint8_t *data, size_t size) {
    if (size < 5 || memcmp(data, "LAB1", 4) != 0) return 0;
    uint8_t len = data[4];
    if (size < 5u + len) return 0;
    char *buf = malloc(16);
    for (int i = 0; i < len; i++) buf[i] = data[5 + i]; /* overflow len > 16 */
    int ok = buf[0] == 'A';
    free(buf);
    return ok;
}

#ifdef LAB_MAIN
#include <stdio.h>
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    uint8_t data[512];
    size_t n = fread(data, 1, sizeof(data), f);
    fclose(f);
    return parse_lab(data, n) ? 0 : 1;
}
#endif
