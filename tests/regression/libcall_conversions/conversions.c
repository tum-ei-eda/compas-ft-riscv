/* Each ordinary C cast must lower to the named soft-float runtime helper. */
#define CONVERSION(name, input, output) \
  __attribute__((noinline)) output name(input value) { return (output)value; }

CONVERSION(convert_sf_si, float, int)
CONVERSION(convert_df_si, double, int)
CONVERSION(convert_sf_di, float, long long)
CONVERSION(convert_df_di, double, long long)
CONVERSION(convert_sf_usi, float, unsigned int)
CONVERSION(convert_df_usi, double, unsigned int)
CONVERSION(convert_sf_udi, float, unsigned long long)
CONVERSION(convert_df_udi, double, unsigned long long)
CONVERSION(convert_di_sf, long long, float)
CONVERSION(convert_di_df, long long, double)
CONVERSION(convert_udi_sf, unsigned long long, float)
CONVERSION(convert_udi_df, unsigned long long, double)
