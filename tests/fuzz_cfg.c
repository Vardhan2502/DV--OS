#include <stddef.h>
#include <stdint.h>
#include "cfg.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    DvosBootConfig cfg;
    const char *err = NULL;
    (void)dvos_cfg_parse((const char *)data, size, &cfg, &err);
    return 0;
}
