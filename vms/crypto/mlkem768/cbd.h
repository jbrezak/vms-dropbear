#ifndef k768_CBD_H
#define k768_CBD_H
#include "params.h"
#include "poly.h"
#include "vms_types.h"

void k768_poly_cbd_eta1(poly *r, const uint8_t buf[KYBER_ETA1 * KYBER_N / 4]);

void k768_poly_cbd_eta2(poly *r, const uint8_t buf[KYBER_ETA2 * KYBER_N / 4]);

#endif
