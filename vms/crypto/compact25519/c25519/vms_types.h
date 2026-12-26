/* Fixed-width types for VAX C, which has no <stdint.h>.
 * On VAX, char/short/long are 8/16/32 bits respectively.
 */
#ifndef VMS_CRYPTO_TYPES_H_
#define VMS_CRYPTO_TYPES_H_
#if defined(__VMS) || defined(__VAX)
typedef unsigned char uint8_t;
typedef signed char int8_t;
typedef unsigned short uint16_t;
typedef signed short int16_t;
typedef unsigned long uint32_t;
typedef signed long int32_t;
#else
#include <stdint.h>
#endif
#endif
