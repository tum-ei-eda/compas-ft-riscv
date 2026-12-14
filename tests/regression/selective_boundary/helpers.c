/* Deliberately ordinary, separately compiled callees with visible effects. */
#define NOINLINE __attribute__((noinline))
typedef unsigned long long wide;
volatile unsigned wide_calls, pointer_calls, float_calls, double_calls;
volatile wide seen_wide;
volatile unsigned long seen_pointer_value, seen_pointer_bias;
volatile float seen_float;
volatile double seen_double;

/* t6 holds the shadow of a live primary s0 in protected callers. This is
   ordinary ABI use in unprotected code, and exercises call preservation. */
static inline void use_call_clobbered_registers(void) {
  __asm__ volatile("li t6, 123\n\t"
                   "fmv.w.x ft7, zero\n\t"
                   "fmv.w.x ft8, zero\n\t"
                   "fmv.w.x ft9, zero\n\t"
                   "fmv.w.x ft10, zero\n\t"
                   "fmv.w.x ft11, zero"
                   : : : "t6", "ft7", "ft8", "ft9", "ft10", "ft11");
}

NOINLINE wide boundary_wide_leaf(wide value) {
  ++wide_calls;
  seen_wide = value;
  use_call_clobbered_registers();
  return value ^ 0x1020304050607080ULL;
}

NOINLINE unsigned long boundary_pointer_leaf(const unsigned long *value,
                                            unsigned long bias) {
  ++pointer_calls;
  seen_pointer_value = *value;
  seen_pointer_bias = bias;
  use_call_clobbered_registers();
  return *value * 3 + bias;
}

NOINLINE float boundary_float_leaf(float value) {
  ++float_calls;
  seen_float = value;
  use_call_clobbered_registers();
  return value * 2.0f;
}

NOINLINE double boundary_double_leaf(double value) {
  ++double_calls;
  seen_double = value;
  use_call_clobbered_registers();
  return value * 3.0;
}
