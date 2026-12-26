#ifndef k768_VERIFY_H
#define k768_VERIFY_H
#include "params.h"
#include <stddef.h>
#include "vms_types.h"

int k768_verify(const uint8_t *a, const uint8_t *b, size_t len);

void k768_cmov(uint8_t *r, const uint8_t *x, size_t len, uint8_t b);

void k768_cmov_int16(int16_t *r, int16_t v, uint16_t b);

#endif
