#!/usr/bin/env python3
"""Check independent zero-source NZDC store comparators and functional behavior."""

from concurrent.futures import ThreadPoolExecutor
from fnmatch import fnmatchcase
import itertools
import json
from pathlib import Path
import re
import resource
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import runner


HERE = Path(__file__).resolve().parent
MODES = ("NZDC", "NZDC+NEMESIS", "NZDC+NEMESEC")
STORES = {"sb", "sh", "sw", "sd"}


def fixtures(arch):
    widths = [("byte", "sb", "lbu", 8), ("half", "sh", "lhu", 16)]
    if arch == "rv64":
        widths.append(("word", "sw", "lw", 32))
    widths.append(("xlen", "sw" if arch == "rv32" else "sd",
                   "lw" if arch == "rv32" else "ld", int(arch[2:])))
    return [(f"store_{name}_{source}", store, load, width, source == "zero")
            for name, store, load, width in widths for source in ("zero", "value")]


def function_text(text, name):
    match = re.search(r"^" + re.escape(name) + r":[^\n]*\n(.*?)^\s*\.size\s+"
                      + re.escape(name) + r"\s*,", text, re.MULTILINE | re.DOTALL)
    if match is None:
        raise runner.TestError(f"missing fixture function {name}")
    return match[1]


def function_body(text, name):
    instructions = []
    for raw in function_text(text, name).splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(".") or line.endswith(":"):
            continue
        fields = line.split(None, 1)
        instructions.append((fields[0], tuple(part.strip() for part in
                            fields[1].split(",")) if len(fields) == 2 else ()))
    return instructions


def check_assembly(path, arch, protected):
    """Require every fixture and its exact final store/readback/check operands."""
    text = path.read_text()
    evidence = []
    for name, store, load, width, zero in fixtures(arch):
        body = function_body(text, name)
        # Ignore ABI frame spills, but require one and only one application
        # store through either copy of the destination argument.
        candidates = [(index, instruction) for index, instruction in enumerate(body)
                      if instruction[0] in STORES and len(instruction[1]) == 2
                      and instruction[1][1] in ("0(a0)", "0(s8)")]
        if len(candidates) != 1:
            raise runner.TestError(f"{name}: expected one application store, found {candidates}")
        index, instruction = candidates[0]
        expected_store = (store, ("s11" if protected and zero else "zero" if zero else "a1",
                                  "0(s8)" if protected and zero else "0(a0)"))
        if instruction != expected_store:
            raise runner.TestError(f"{name}: expected {expected_store}, found {instruction}")
        entry = dict(function=name, width=width, zero_source=zero, store=instruction)
        if protected:
            narrow = width < int(arch[2:])
            readback = (load, ("s11" if narrow or zero else "a1",
                               "0(a0)" if zero else "0(s8)"))
            expected = [readback]
            if narrow:
                # The readback overwrites s11. Architectural zero must remain
                # the independent expected operand for an original x0 source.
                expected += [("xor", ("s11", "s11", "zero" if zero else "s9")),
                             ("slli", ("s11", "s11", str(int(arch[2:]) - width)))]
            actual = body[index + 1:index + 1 + len(expected)]
            if actual != expected:
                raise runner.TestError(f"{name}: expected readback/comparator {expected}, found {actual}")
            branch_index = index + 1 + len(expected)
            if branch_index >= len(body):
                raise runner.TestError(f"{name}: missing mismatch branch")
            branch, operands = body[branch_index]
            pair = ("s11", "zero") if narrow else (("zero", "s11") if zero else ("a1", "s9"))
            compared = (operands[0], "zero") if branch == "bnez" and len(operands) == 2 else operands[:2]
            if branch not in ("bne", "bnez") or compared != pair or not operands[-1].startswith(".L"):
                raise runner.TestError(f"{name}: missing independent mismatch branch, found {body[branch_index]}")
            # A label alone is insufficient: the branch must name a real local
            # block in this emitted function.
            target = re.escape(operands[-1])
            if not re.search(r"^" + target + r":", function_text(text, name), re.MULTILINE):
                raise runner.TestError(f"{name}: missing mismatch target {operands[-1]}")
            entry.update(readback=readback, comparator=actual[1:] + [body[branch_index]])
        evidence.append(entry)
    return evidence


def check(args, tools, case, arch, target, mode, schedule, reference=None):
    directory = (args.build_dir / arch /
                 f"{target['isa']}-{target['abi']}-{target['code_model']}" / f"{mode}-{schedule}")
    result = dict(name="zero_store/operands", group="regression", arch=arch,
                  mode=mode, cfp="none", schedule=schedule, logdir=str(directory))
    try:
        selected = [item[0] for item in fixtures(arch)] if mode != "none" else []
        observed, verification = runner.build_and_run(
            args, tools, case, arch, mode, "none", schedule, selected, [], directory, target)
        result["outcome"] = observed
        if not runner.oracle_matches(case, observed) or (reference is not None and observed != reference):
            raise runner.TestError(f"literal runtime oracle or reference mismatch: {observed}")
        result["functional_status"] = "PASS"
        if verification["status"] != "PASS":
            raise runner.TestError("machine verification failed: " + "; ".join(verification["errors"]))
        result["verification"] = verification
        evidence = {}
        for suffix, label in (("s", "llc"), ("verify.s", "verify")):
            evidence[suffix] = check_assembly(directory / ("source-0." + suffix), arch, mode != "none")
            if mode != "none":
                output = (directory / ("source-0." + label + ".stdout")).read_text().splitlines()
                for function in selected:
                    expected = f"COMPAS: Running {mode} pass with {schedule.upper()} on {function}"
                    if expected not in output:
                        raise runner.TestError(f"hardening log missing: {expected}")
        (directory / "operands.json").write_text(json.dumps(evidence, indent=2) + "\n")
        result.update(status="PASS", operands=evidence,
                      detail="all store operands, machine verifier and literal runtime oracle matched")
    except (runner.TestError, OSError, ValueError, KeyError) as error:
        result.update(status="ERROR", detail=str(error))
    return result


def main():
    cli = runner.parser("regression")
    cli.description = __doc__
    cli.set_defaults(build_dir=runner.TESTS.parent / "build/tests/zero_store")
    args = cli.parse_args()
    if args.timeout <= 0 or args.build_timeout <= 0 or args.jobs <= 0:
        cli.error("timeouts and jobs must be positive")
    if args.mode and any(mode not in MODES for mode in args.mode):
        cli.error("zero_store supports NZDC, NZDC+NEMESIS and NZDC+NEMESEC; references always run")
    if args.cfp and any(cfp != "none" for cfp in args.cfp):
        cli.error("zero_store exercises DMR without CFP")
    if args.verify_machineinstrs is False:
        cli.error("machine verification is required by zero_store")
    if args.functions is not None or args.cfp_functions is not None:
        cli.error("zero_store uses fixed function selections")
    arches = args.arch or ["rv32", "rv64"]
    case = dict(adapter="freestanding", selected_arches=arches, directory=HERE,
                sources=["stores.c", "main.c"], isa="rv{bits}im", relax=False,
                verify_machineinstrs=True, expected=dict(exit=42, stdout=""))
    try:
        if args.case and not any(fnmatchcase("zero_store/operands", pattern) for pattern in args.case):
            raise runner.TestError("no zero_store configurations selected")
        targets = {arch: runner.target_profiles(args, case, arch) for arch in arches}
        modes, schedules = args.mode or MODES, args.schedule or ["cgs", "fgs"]
        if args.list:
            for arch, mode, schedule in itertools.product(arches, modes, schedules):
                print(f"zero_store/operands {arch} {mode}/none/{schedule}")
            return 0
        tools = runner.tools_for(args, [case])
        args.build_dir = args.build_dir.expanduser().resolve()
        if args.build_dir == runner.TESTS or runner.TESTS in args.build_dir.parents:
            raise runner.TestError("place build artifacts outside the tests source tree")
        args.build_dir.mkdir(parents=True, exist_ok=True)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        results = []
        for arch in arches:
            for target in targets[arch]:
                reference = check(args, tools, case, arch, target, "none", "cgs")
                runner.emit(results, reference)
                if reference["status"] != "PASS":
                    continue
                with ThreadPoolExecutor(max_workers=args.jobs) as pool:
                    for result in pool.map(lambda profile: check(args, tools, case, arch, target,
                                           *profile, reference["outcome"]), itertools.product(modes, schedules)):
                        runner.emit(results, result)
        (args.build_dir / "results.json").write_text(json.dumps(results, indent=2) + "\n")
        return int(any(result["status"] != "PASS" for result in results))
    except (runner.TestError, OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
