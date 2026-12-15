# Recognize scalar floating-point/integer conversion libcalls

Status: implemented; focused structural, machine-verifier and fault-free runtime
validation passed on RV32 and RV64.

Compiler-generated scalar conversion helpers are missing from the DMR
duplicatable-libcall table. Calls such as `__fixdfsi` consequently receive the
ordinary user-call treatment instead of the existing LC1 duplicate-call
treatment.

**Expected behavior.** When a conversion helper is unprotected and LC1 is
enabled, COMPAS should execute it independently with the primary and shadow
arguments. The first result should remain in the primary result registers and
the second result in their shadows. Existing caller-context preservation must
retain values live across both executions. A helper explicitly selected for DMR
should continue through the protected user-call path.

**Actual behavior before the fix.** The following twelve scalar conversion
helpers are absent from `knownLibcalls2Duplicable_`:

| Source format | Signed 32-bit result | Signed 64-bit result | Unsigned 32-bit result | Unsigned 64-bit result |
| --- | --- | --- | --- | --- |
| SF / binary32 | `__fixsfsi` | `__fixsfdi` | `__fixunssfsi` | `__fixunssfdi` |
| DF / binary64 | `__fixdfsi` | `__fixdfdi` | `__fixunsdfsi` | `__fixunsdfdi` |

| Integer source | SF / binary32 result | DF / binary64 result |
| --- | --- | --- |
| Signed 64-bit | `__floatdisf` | `__floatdidf` |
| Unsigned 64-bit | `__floatundisf` | `__floatundidf` |

An unprotected call to one of these names is classified as a user call. Its
single ordinary result is copied into the shadow result, so that result does
not come from an independent conversion of the shadow argument.

**Root cause.** `RISCVDmr::analyze_function()` distinguishes known libcalls from
user calls through the manually maintained name table in
[`include/RISCVDmr.h`](../../include/RISCVDmr.h). A missing name bypasses the
existing duplicatable-libcall handling in
[`RISCVDmr::protectCalls()`](../../src/RISCVDmr.cpp), even when the runtime helper
implements a deterministic scalar operation.

**Intended fix.** Add these twelve entries with duplication enabled. Reuse the
existing argument, result and caller-snapshot handling, including both halves of
64-bit arguments and results on RV32. Preserve the existing priority for
explicitly protected callees. This change covers the named SF/DF-to-SI/DI and
DI-to-SF/DF families (the SI-to-SF/DF helpers were already present);
it is not an exhaustive audit of compiler-runtime or C-library calls.

`analyze_function()` already checks `!is_func_dmr(called_func_name)` before the
table lookup; that existing protected-callee priority is unchanged. The focused
regression exercises unprotected runtime helpers, rather than redefining and
hardening the compiler runtime itself.

**Acceptance scope.**

- Confirm that all twelve unprotected helper names use the duplicate-call path.
- Check independent primary/shadow argument setup, separate results and
  preservation of the first results across the duplicate calls, including RV32
  register pairs.
- Check emitted code with LLVM machine-instruction verification and fault-free
  execution with independent expected results for finite, representable inputs
  on the relevant RV32 and RV64 soft-float ABIs.
- Record the configurations actually tested. Out-of-range conversion behavior,
  NaN conversion behavior and other runtime-helper families are outside this
  issue's acceptance scope.

**Validation (2026-12-14).**
[`tests/regression/libcall_conversions/run.py`](../../tests/regression/libcall_conversions/run.py)
passed fourteen configurations: RV32IM/ILP32 and RV64IM/LP64, each with an
unprotected reference and NZDC, NZDC+NEMESIS and NZDC+NEMESEC under both CGS and
FGS. Normal and machine-verifier assembly each contain all twelve expected
helper names and retain the independent result banks. Both assembly variants
were linked with real `libgcc` helpers and passed the independent literal
oracle: twenty-eight QEMU executions exited with `42` and no output.

The same suite rejected the pre-fix compiler on RV32 and RV64 NZDC/CGS:
`convert_sf_si` contained only one `__fixsfsi` call where two were required.
Both pre-fix unprotected references still passed the runtime oracle. This
confirms that the structural check distinguishes the missing duplication from
ordinary fault-free arithmetic correctness. Explicitly protected helper
priority was verified by source inspection of the unchanged classification
condition, rather than by a runtime-helper redefinition test.
