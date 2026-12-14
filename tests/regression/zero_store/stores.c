/* Ordinary, nonvolatile stores exercise NZDC's loadback protection. */
#define NOINLINE __attribute__((noinline))
#define STORE_PAIR(name, type)                                               \
  NOINLINE void name##_zero(type *destination) { *destination = 0; }         \
  NOINLINE void name##_value(type *destination, unsigned long value) {       \
    *destination = (type)value;                                             \
  }

STORE_PAIR(store_byte, unsigned char)
STORE_PAIR(store_half, unsigned short)
#if __riscv_xlen == 64
STORE_PAIR(store_word, unsigned int)
#endif
STORE_PAIR(store_xlen, unsigned long)
