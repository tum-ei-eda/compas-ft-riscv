typedef unsigned long long wide;
wide boundary_wide(wide value);
unsigned long boundary_pointer(const unsigned long *values, unsigned long bias);
unsigned long boundary_frame(unsigned long value);
float boundary_float(float value);
double boundary_double(double value);
extern volatile unsigned wide_calls, pointer_calls, float_calls, double_calls;
extern volatile wide seen_wide;
extern volatile unsigned long seen_pointer_value, seen_pointer_bias;
extern volatile float seen_float;
extern volatile double seen_double;

int main(void) {
  static const unsigned long values[3] = {13, 23, 37};
  for (unsigned repeat = 1; repeat <= 2; ++repeat) {
    /* Different high/low input halves and a nonidentity result exercise the
       destructive input/result overlap of a0/a1 on RV32, and a0 on RV64. */
    if (boundary_wide(0x0203040506070809ULL) != 0x061a6e42e31343c6ULL ||
        seen_wide != 0x14375a7d8d6c4b2aULL || wide_calls != repeat)
      return 11;
    if (boundary_pointer(values, 17) != 139 || seen_pointer_value != 23 ||
        seen_pointer_bias != 24 || pointer_calls != 2 * repeat - 1)
      return 12;
    if (boundary_frame(7) != 104 || seen_pointer_value != 18 ||
        seen_pointer_bias != 12 || pointer_calls != 2 * repeat)
      return 13;
    if (boundary_float(2.0f) != 11.0f || seen_float != 3.0f ||
        float_calls != repeat)
      return 14;
    if (boundary_double(3.0) != 23.0 || seen_double != 5.0 ||
        double_calls != repeat)
      return 15;
  }
  return 42;
}
