/* Each ordinary callee lives in helpers.c, so its ABI remains opaque here. */
#define NOINLINE __attribute__((noinline))
typedef unsigned long long wide;

wide boundary_wide_leaf(wide value);
unsigned long boundary_pointer_leaf(const unsigned long *value,
                                    unsigned long bias);
float boundary_float_leaf(float value);
double boundary_double_leaf(double value);

NOINLINE wide boundary_wide(wide value) {
  wide live = value + 19;
  wide result = boundary_wide_leaf(value + 0x1234567887654321ULL);
  return result + live;
}

NOINLINE unsigned long boundary_pointer(const unsigned long *values,
                                        unsigned long bias) {
  unsigned long live = bias + 29;
  unsigned long result = boundary_pointer_leaf(values + 1, bias + 7);
  return result + live;
}

NOINLINE unsigned long boundary_frame(unsigned long value) {
  unsigned long values[2] = {value + 3, value + 11};
  unsigned long live = value + 31;
  unsigned long result = boundary_pointer_leaf(values + 1, value + 5);
  return result + live;
}

NOINLINE float boundary_float(float value) {
  float live = value + 3.0f;
  float result = boundary_float_leaf(value + 1.0f);
  return result + live;
}

NOINLINE double boundary_double(double value) {
  double live = value + 5.0;
  double result = boundary_double_leaf(value + 2.0);
  return result + live;
}
