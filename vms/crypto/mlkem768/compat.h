#ifndef VMS_PQCLEAN_COMPAT_H_
#define VMS_PQCLEAN_COMPAT_H_
/* Preserve a compiler barrier for host builds. VAX C has no GCC assembly;
 * a volatile round trip prevents it from treating the condition as a known
 * compile-time value when selecting the rejection key.
 */
#if defined(__GNUC__) || defined(__clang__)
#define PQCLEAN_PREVENT_BRANCH_HACK(b) __asm__("" : "+r"(b) : )
#else
#define PQCLEAN_PREVENT_BRANCH_HACK(b) do { volatile unsigned char q = (b); (b) = q; } while (0)
#endif
#endif
