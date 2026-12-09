#include "kshim_all.h"

#define KSHIM_WORD_BITS (8u * sizeof(unsigned long))
static inline unsigned long *bitmap_zalloc(unsigned n, int gfp) {
    return kcalloc((n + KSHIM_WORD_BITS - 1) / KSHIM_WORD_BITS, sizeof(unsigned long), gfp);
}
static inline void bitmap_free(unsigned long *bits) { kfree(bits); }
static inline void __set_bit(unsigned n, unsigned long *bits) {
    bits[n / KSHIM_WORD_BITS] |= 1ul << (n % KSHIM_WORD_BITS);
}
static inline bool test_bit(unsigned n, const unsigned long *bits) {
    return (bits[n / KSHIM_WORD_BITS] >> (n % KSHIM_WORD_BITS)) & 1ul;
}
