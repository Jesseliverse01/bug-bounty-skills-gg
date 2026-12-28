/* libFuzzer harness for the lab parser. */
#include <stddef.h>
#include <stdint.h>

int parse_lab(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    parse_lab(data, size);
    return 0;
}
