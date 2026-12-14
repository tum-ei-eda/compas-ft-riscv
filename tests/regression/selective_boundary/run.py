#!/usr/bin/env python3
"""Check selective user-call arguments before transfer and result resynchronization."""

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
MODES = ("EDDI", "SWIFT", "NZDC", "NZDC+NEMESIS", "NZDC+NEMESEC")
FUNCTIONS = ("boundary_wide", "boundary_pointer", "boundary_frame",
             "boundary_float", "boundary_double")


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


def writes(instruction, register):
    opcode, operands = instruction
    # Every fixture uses straight-line argument setup. Stores and control
    # transfers read their first operand; other instructions define it.
    return (bool(operands) and operands[0] == register
            and opcode not in ("sb", "sh", "sw", "sd", "fsw", "fsd", "call", "tail", "ret")
            and not opcode.startswith("b"))


def require(condition, message):
    if not condition:
        raise runner.TestError(message)


def argument_check(body, call, primary, shadow, fp=None, frame=None):
    """Require independent final argument definitions before their check.

    Checking after the final definitions excludes UC3 entry comparisons; the
    final definition must not copy the other bank (which would make the check
    vacuous). The result copy must appear only after the actual call.
    """
    definitions = {}
    for register, other in ((primary, shadow), (shadow, primary)):
        positions = [i for i in range(call) if writes(body[i], register)]
        require(bool(positions), f"{primary}/{shadow}: missing computed argument {register}")
        final = positions[-1]
        opcode, operands = body[final]
        require(other not in operands[1:],
                f"{primary}/{shadow}: final argument was copied across banks: {body[final]}")
        definitions[register] = final
    after = max(definitions.values())
    candidates = []
    for index in range(after + 1, call):
        opcode, operands = body[index]
        if fp:
            if opcode != "feq." + fp or operands != ("s11", primary, shadow):
                continue
            require(body[index + 1] == ("addi", ("s11", "s11", "-1")),
                    f"{primary}/{shadow}: missing FP mismatch conversion")
            branch = body[index + 2]
            require((branch[0] == "bnez" and len(branch[1]) == 2 and branch[1][0] == "s11")
                    or (branch[0] == "bne" and len(branch[1]) == 3
                        and branch[1][:2] == ("s11", "zero")),
                    f"{primary}/{shadow}: missing FP mismatch branch")
            candidates.append((index, branch[1][-1]))
        elif opcode == "bne" and len(operands) == 3:
            if not frame and operands[:2] == (primary, shadow):
                candidates.append((index, operands[-1]))
            elif frame and operands[:2] == ("s11", shadow):
                # EDDI checks the frame-relative relation, not equality of
                # addresses in its two separately allocated stack banks.
                setup = body[index - 1]
                if frame == "local":
                    require(setup[0] == "addi" and setup[1][:2] == ("s11", primary)
                            and int(setup[1][2]) > 0,
                            f"{primary}/{shadow}: missing independent EDDI frame displacement")
                else:
                    load = body[index - 2]
                    require(setup == ("add", ("s11", primary, "s11"))
                            and load[0] in ("lw", "ld") and load[1][0] == "s11"
                            and ("sub", ("s11", shadow, primary)) in body[:after],
                            f"{primary}/{shadow}: missing saved incoming EDDI pointer relation")
                candidates.append((index, operands[-1]))
    require(len(candidates) == 1,
            f"{primary}/{shadow}: expected one final argument check before call, found {candidates}")
    return dict(primary=primary, shadow=shadow, definitions=definitions,
                comparison=candidates[0][0], target=candidates[0][1], fp=fp, frame=frame)


def check_assembly(path, arch, mode):
    text = path.read_text()
    evidence = []
    fixtures = [
        ("boundary_wide", "boundary_wide_leaf", [("a0", "s8", None)] +
            ([("a1", "s9", None)] if arch == "rv32" else [])),
        ("boundary_pointer", "boundary_pointer_leaf", [("a0", "s8", None), ("a1", "s9", None)]),
        ("boundary_frame", "boundary_pointer_leaf", [("a0", "s8", None), ("a1", "s9", None)]),
        ("boundary_float", "boundary_float_leaf", [("fa0", "fs8", "s")]),
        ("boundary_double", "boundary_double_leaf", [("fa0", "fs8", "d")]),
    ]
    for name, callee, arguments in fixtures:
        body = function_body(text, name)
        calls = [i for i, (opcode, operands) in enumerate(body)
                 if opcode in ("call", "tail") and operands[0].split("@", 1)[0] == callee]
        require(len(calls) == 1 and body[calls[0]][0] == "call",
                f"{name}: expected exactly one returning call to {callee}, found {calls}")
        call = calls[0]
        entry = dict(function=name, callee=callee, call=call, arguments=[])
        if mode != "none":
            for primary, shadow, fp in arguments:
                relation = None
                if mode == "EDDI" and primary == "a0":
                    relation = {"boundary_frame": "local", "boundary_pointer": "incoming"}.get(name)
                checked = argument_check(body, call, primary, shadow, fp, relation)
                target = re.search(r"^" + re.escape(checked["target"]) + r":[^\n]*\n(.*?)(?=^\S+:|\Z)",
                                   function_text(text, name), re.MULTILINE | re.DOTALL)
                require(target and re.search(r"\bli\s+a0,\s*-512\s*\n\s*ecall\b", target[1]),
                        f"{name}: check target is not the local error handler")
                entry["arguments"].append(checked)
            result_pairs = arguments if name == "boundary_wide" else [arguments[0]]
            if name in ("boundary_pointer", "boundary_frame"):
                result_pairs = [("a0", "s8", None)]
            copies = []
            for primary, shadow, fp in result_pairs:
                opcode = "fmv." + fp if fp else "mv"
                matches = [i for i in range(call + 1, len(body))
                           if body[i] == (opcode, (shadow, primary))]
                require(bool(matches), f"{name}: missing post-call result resynchronization {primary}/{shadow}")
                require(not any(writes(body[i], primary) or writes(body[i], shadow)
                                for i in range(call + 1, matches[0])),
                        f"{name}: result pair overwritten before resynchronization {primary}/{shadow}")
                copies.append(matches[0])
            entry["result_copies"] = copies
        evidence.append(entry)
    return evidence


def check(args, tools, case, arch, target, mode, schedule, reference=None):
    directory = (args.build_dir / arch /
                 f"{target['isa']}-{target['abi']}-{target['code_model']}" / f"{mode}-{schedule}")
    result = dict(name="selective_boundary/arguments", group="regression", arch=arch,
                  mode=mode, cfp="none", schedule=schedule, logdir=str(directory))
    try:
        selected = list(FUNCTIONS) if mode != "none" else []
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
            evidence[suffix] = check_assembly(directory / ("source-0." + suffix), arch, mode)
            if mode != "none":
                output = (directory / ("source-0." + label + ".stdout")).read_text().splitlines()
                for function in selected:
                    expected = f"COMPAS: Running {mode} pass with {schedule.upper()} on {function}"
                    if expected not in output:
                        raise runner.TestError(f"hardening log missing: {expected}")
                helpers = (directory / ("source-1." + label + ".stdout")).read_text()
                require(not re.search(r"COMPAS: Running .* pass .* on boundary_\w+_leaf", helpers),
                        "ordinary boundary callees unexpectedly hardened")
        (directory / "operands.json").write_text(json.dumps(evidence, indent=2) + "\n")
        result.update(status="PASS", operands=evidence,
                      detail="final call arguments, result ordering, machine verifier and literal runtime oracle matched")
    except (runner.TestError, OSError, ValueError, KeyError) as error:
        result.update(status="ERROR", detail=str(error))
    return result


def main():
    cli = runner.parser("regression")
    cli.description = __doc__
    cli.set_defaults(build_dir=runner.TESTS.parent / "build/tests/selective_boundary")
    args = cli.parse_args()
    if args.timeout <= 0 or args.build_timeout <= 0 or args.jobs <= 0:
        cli.error("timeouts and jobs must be positive")
    if args.mode and any(mode not in MODES for mode in args.mode):
        cli.error("selective_boundary supports EDDI, SWIFT and the three NZDC modes; references always run")
    if args.cfp and any(cfp != "none" for cfp in args.cfp):
        cli.error("selective_boundary exercises DMR without CFP")
    if args.verify_machineinstrs is False:
        cli.error("machine verification is required by selective_boundary")
    if args.functions is not None or args.cfp_functions is not None:
        cli.error("selective_boundary uses fixed function selections")
    if args.isa is not None or args.abi is not None:
        cli.error("selective_boundary requires the fixed rv32/rv64imafd and ilp32d/lp64d profiles")
    arches = args.arch or ["rv32", "rv64"]
    case = dict(adapter="freestanding", selected_arches=arches, directory=HERE,
                sources=["callers.c", "helpers.c", "main.c"], isa="rv{bits}imafd", relax=False,
                verify_machineinstrs=True, expected=dict(exit=42, stdout=""))
    try:
        if args.case and not any(fnmatchcase("selective_boundary/arguments", pattern) for pattern in args.case):
            raise runner.TestError("no selective_boundary configurations selected")
        targets = {arch: runner.target_profiles(args, dict(case, abi="ilp32d" if arch == "rv32" else "lp64d"), arch)
                   for arch in arches}
        modes, schedules = args.mode or MODES, args.schedule or ["cgs", "fgs"]
        if args.list:
            for arch, mode, schedule in itertools.product(arches, modes, schedules):
                print(f"selective_boundary/arguments {arch} {mode}/none/{schedule}")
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
