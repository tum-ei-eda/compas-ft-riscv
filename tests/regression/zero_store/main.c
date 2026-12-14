/* Compile separately from stores.c so every call and observation survives. */
#define DECLARE_PAIR(name, type)                         \
  void name##_zero(type *destination);                   \
  void name##_value(type *destination, unsigned long value);

DECLARE_PAIR(store_byte, unsigned char)
DECLARE_PAIR(store_half, unsigned short)
#if __riscv_xlen == 64
DECLARE_PAIR(store_word, unsigned int)
#endif
DECLARE_PAIR(store_xlen, unsigned long)

static unsigned char bytes[3];
static unsigned short halves[3];
#if __riscv_xlen == 64
static unsigned int words[3];
#endif
static unsigned long xlen_values[3];

int main(void) {
  /* High bits exercise truncation and the width mask of narrow comparisons. */
#if __riscv_xlen == 64
  const unsigned long value = 0x123456788765fedcUL;
#else
  const unsigned long value = 0x8765fedcUL;
#endif
  for (unsigned repeat = 0; repeat != 2; ++repeat) {
    bytes[0] = 0x51;
    bytes[1] = 0xff;
    bytes[2] = 0xa2;
    store_byte_zero(&bytes[1]);
    if (bytes[0] != 0x51 || bytes[1] != 0 || bytes[2] != 0xa2)
      return 11;
    store_byte_value(&bytes[1], value);
    if (bytes[0] != 0x51 || bytes[1] != 0xdc || bytes[2] != 0xa2)
      return 12;
    store_byte_value(&bytes[1], 0);
    if (bytes[0] != 0x51 || bytes[1] != 0 || bytes[2] != 0xa2)
      return 19;

    halves[0] = 0x5137;
    halves[1] = 0xffff;
    halves[2] = 0xa26b;
    store_half_zero(&halves[1]);
    if (halves[0] != 0x5137 || halves[1] != 0 || halves[2] != 0xa26b)
      return 13;
    store_half_value(&halves[1], value);
    if (halves[0] != 0x5137 || halves[1] != 0xfedc || halves[2] != 0xa26b)
      return 14;
    store_half_value(&halves[1], 0);
    if (halves[0] != 0x5137 || halves[1] != 0 || halves[2] != 0xa26b)
      return 20;

#if __riscv_xlen == 64
    words[0] = 0x13572468;
    words[1] = 0xffffffff;
    words[2] = 0xabcdef01;
    store_word_zero(&words[1]);
    if (words[0] != 0x13572468 || words[1] != 0 || words[2] != 0xabcdef01)
      return 15;
    store_word_value(&words[1], value);
    if (words[0] != 0x13572468 || words[1] != 0x8765fedc || words[2] != 0xabcdef01)
      return 16;
    store_word_value(&words[1], 0);
    if (words[0] != 0x13572468 || words[1] != 0 || words[2] != 0xabcdef01)
      return 21;
#endif

    xlen_values[0] = 0x24681357UL;
    xlen_values[1] = ~0UL;
    xlen_values[2] = 0x10293847UL;
    store_xlen_zero(&xlen_values[1]);
    if (xlen_values[0] != 0x24681357UL || xlen_values[1] != 0 ||
        xlen_values[2] != 0x10293847UL)
      return 17;
    store_xlen_value(&xlen_values[1], value);
    if (xlen_values[0] != 0x24681357UL || xlen_values[1] != value ||
        xlen_values[2] != 0x10293847UL)
      return 18;
    store_xlen_value(&xlen_values[1], 0);
    if (xlen_values[0] != 0x24681357UL || xlen_values[1] != 0 ||
        xlen_values[2] != 0x10293847UL)
      return 22;
  }
  return 42;
}
