# Validate arguments before selective calls to unprotected functions

Status: implemented and locally validated (14 December 2026).

A protected NZDC-family function can call an ordinary user function without
checking the outgoing register arguments against their independent shadows.
The unprotected callee has no entry check to perform that validation.

**Expected behavior.** Before a direct call from a UC3-protected caller to an
unprotected user function, COMPAS should validate the register arguments against
their shadows and then execute the ordinary call once. Values live across the
call must retain their independently preserved shadows. Copying an ordinary
return value into its shadow establishes the result of that single call; it
must not replace checks of outgoing arguments or resynchronize unrelated live
values.

**Actual behavior before the fix.** UC3 relies on protected callee entry checks,
but an unprotected target does not contain them. Selective-call adaptation saves
and restores caller context and copies ordinary return values into shadows
without adding the missing argument checks. UC1 already checks arguments in the
caller. REPAIR separately checks arguments using its current shadow mapping
before adapting the call.

**Root cause.** In
[`RISCVDmr::protectCalls()`](../../src/RISCVDmr.cpp), the UC3 branch implements
callee entry checks while the UC1 branch implements outgoing argument checks.
The selective-call path does not compensate for an unprotected callee's missing
entry checks. Preservation and return-value copying provide calling-convention
compatibility but do not validate the consumed arguments.

**Fix.** `checkCallArguments()` shares the existing UC1 register-argument checks.
UC1 retains its behavior, including EDDI pointer-origin checks. UC3 invokes the
helper for direct user calls whose named target is unprotected. The existing
call snapshots, live-through preservation and single-call return handling remain
in place. REPAIR retains its checks with the current mapping, without an
additional check against stale canonical shadow registers.

**Acceptance scope.**

- Inspect emitted code for checks of each outgoing register argument before the
  single unprotected call, across the NZDC-family modes and supported schedules.
- Verify fault-free results and preservation of independent values live across
  calls, including mixed integer/FP arguments and stack-passed scalar arguments.
  Run LLVM machine-instruction verification for the affected configurations.
- Retain UC1 pointer-argument behavior, protected-to-protected call handling and
  REPAIR's existing argument checks. Known libcalls keep their separate policy.
- Treat stack-passed scalar values as covered by the existing store checks;
  this helper does not revalidate outgoing stack memory at the call instruction.
  Indirect targets and pointed-to memory require separate coverage.

FP checks retain the existing `FEQ.S`/`FEQ.D` semantics: equal NaNs compare
unequal, and positive and negative zero compare equal. Reusing these checks can
therefore reject a fault-free NaN argument on a newly checked boundary. Finite
FP regression inputs establish only the stated existing comparison policy;
bitwise FP validation requires a separate change. See the
[hard-float regression scope](../../tests/regression/hard_float/README.adoc).

**Validation.** The new
[selective-boundary regression](../../tests/regression/selective_boundary/README.adoc)
passes all 22 configurations: RV32/RV64 references and EDDI, SWIFT and the three
NZDC modes with both schedules. Each build checks emitted argument/result
ordering, machine verification and a literal runtime oracle. The previous
compiler fails the structural check in all 12 NZDC configurations even though
their fault-free runtime oracles pass. A further 80 existing compatibility
configurations pass, covering protected callees, wide converted tail calls,
stack-passed scalar arguments and REPAIR, with and without RACFED.
