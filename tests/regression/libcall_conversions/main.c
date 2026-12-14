/* Compile separately: argument constants cannot fold the conversion helpers. */
int convert_sf_si(float);
int convert_df_si(double);
long long convert_sf_di(float);
long long convert_df_di(double);
unsigned int convert_sf_usi(float);
unsigned int convert_df_usi(double);
unsigned long long convert_sf_udi(float);
unsigned long long convert_df_udi(double);
float convert_di_sf(long long);
double convert_di_df(long long);
float convert_udi_sf(unsigned long long);
double convert_udi_df(unsigned long long);

int main(void) {
  /* Exact binary inputs; fractional inputs check truncation towards zero.
   * All inputs are in range, including the unsigned high-bit examples. */
  if (convert_sf_si(-12345.75f) != -12345 ||
      convert_sf_si(32767.5f) != 32767 || convert_sf_si(0.0f) != 0)
    return 11;
  if (convert_df_si(-7654321.75) != -7654321 ||
      convert_df_si(2147483647.5) != 2147483647 || convert_df_si(0.0) != 0)
    return 12;
  if (convert_sf_di(-4294967296.0f) != -4294967296LL ||
      convert_sf_di(4294967296.0f) != 4294967296LL ||
      convert_sf_di(-123.75f) != -123LL)
    return 13;
  if (convert_df_di(-4294967297.75) != -4294967297LL ||
      convert_df_di(4294967297.75) != 4294967297LL ||
      convert_df_di(0.0) != 0LL)
    return 14;
  if (convert_sf_usi(2147483648.0f) != 2147483648U ||
      convert_sf_usi(12345.75f) != 12345U || convert_sf_usi(0.0f) != 0U)
    return 15;
  if (convert_df_usi(4294967295.75) != 4294967295U ||
      convert_df_usi(7654321.75) != 7654321U || convert_df_usi(0.0) != 0U)
    return 16;
  if (convert_sf_udi(9223372036854775808.0f) != 9223372036854775808ULL ||
      convert_sf_udi(4294967296.0f) != 4294967296ULL ||
      convert_sf_udi(123.75f) != 123ULL)
    return 17;
  if (convert_df_udi(9223372036854777856.0) != 9223372036854777856ULL ||
      convert_df_udi(4294967297.75) != 4294967297ULL ||
      convert_df_udi(0.0) != 0ULL)
    return 18;
  if (convert_di_sf(-4294967296LL) != -4294967296.0f ||
      convert_di_sf(4294967296LL) != 4294967296.0f || convert_di_sf(0LL) != 0.0f)
    return 19;
  if (convert_di_df(-4294967297LL) != -4294967297.0 ||
      convert_di_df(4294967297LL) != 4294967297.0 || convert_di_df(0LL) != 0.0)
    return 20;
  if (convert_udi_sf(9223372036854775808ULL) != 9223372036854775808.0f ||
      convert_udi_sf(4294967296ULL) != 4294967296.0f || convert_udi_sf(0ULL) != 0.0f)
    return 21;
  if (convert_udi_df(9223372036854775808ULL) != 9223372036854775808.0 ||
      convert_udi_df(4294967297ULL) != 4294967297.0 || convert_udi_df(0ULL) != 0.0)
    return 22;
  return 42;
}
