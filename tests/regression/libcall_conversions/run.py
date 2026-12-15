#!/usr/bin/env python3
"""Check soft-float conversion duplication, independent results and real libgcc."""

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
HELPERS = {
    "convert_sf_si": "__fixsfsi", "convert_df_si": "__fixdfsi",
    "convert_sf_di": "__fixsfdi", "convert_df_di": "__fixdfdi",
    "convert_sf_usi": "__fixunssfsi", "convert_df_usi": "__fixunsdfsi",
    "convert_sf_udi": "__fixunssfdi", "convert_df_udi": "__fixunsdfdi",
    "convert_di_sf": "__floatdisf", "convert_di_df": "__floatdidf",
    "convert_udi_sf": "__floatundisf", "convert_udi_df": "__floatundidf",
}
SHADOWS = {"a0": "s8", "a1": "s9"}
VOLATILE = ["ra", *(f"a{i}" for i in range(8)), *(f"t{i}" for i in range(7))]


def function_body(text, name):
    match = re.search(r"^" + re.escape(name) + r":[^\n]*\n(.*?)^\s*\.size\s+"
                      + re.escape(name) + r"\s*,", text, re.MULTILINE | re.DOTALL)
    if match is None:
        raise runner.TestError(f"missing conversion function {name}")
    body = []
    for raw in match[1].splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(".") or line.endswith(":"):
            continue
        fields = line.split(None, 1)
        body.append((fields[0], tuple(part.strip() for part in fields[1].split(","))
                     if len(fields) == 2 else ()))
    return body


def independent_results(body, calls, arguments, results, name):
    """Follow call-result identities through the actual emitted save/copy/reload.

    A second call alone is insufficient: copying either result over both banks
    must fail. Model ordinary ABI clobbers and stack slots until the real return.
    No execution alteration is involved in this assembly data-flow check.
    """
    registers = {SHADOWS[register]: f"shadow-input:{register}" for register in arguments}
    stack = {}
    # Call frames may use a stable frame pointer even without a frontend FP
    # request. Give each incoming base its own identity, then track adjustments.
    bases = {register: (register, 0) for register in ("sp", "s0", "s1")}
    snapshots = []
    for index in range(calls[0], len(body)):
        opcode, operands = body[index]
        if opcode == "call":
            if index == calls[1]:
                actual = {register: registers.get(register) for register in arguments}
                if actual != {register: f"shadow-input:{register}" for register in arguments}:
                    raise runner.TestError(f"{name}: duplicate call did not use shadow arguments: {actual}")
            for register in VOLATILE:
                registers.pop(register, None)
                bases.pop(register, None)
            identity = "first" if index == calls[0] else "second"
            for register in results:
                registers[register] = f"{identity}:{register}"
        elif opcode == "ret":
            expected = {register: f"first:{register}" for register in results}
            expected.update({SHADOWS[register]: f"second:{register}" for register in results})
            actual = {register: registers.get(register) for register in expected}
            if actual != expected:
                raise runner.TestError(f"{name}: conversion results collapsed or lost: {actual}")
            return dict(shadow_arguments=arguments, return_values=actual,
                        first_result_slots=snapshots)
        elif opcode in ("sw", "sd", "lw", "ld") and len(operands) == 2:
            address = re.fullmatch(r"(-?\d+)\((\w+)\)", operands[1])
            base = bases.get(address[2]) if address else None
            slot = (base[0], base[1] + int(address[1])) if base else None
            if opcode in ("sw", "sd"):
                if slot is not None:
                    stack[slot] = registers.get(operands[0])
                    if calls[0] < index < calls[1] and stack[slot] in (
                            f"first:{register}" for register in results):
                        snapshots.append(dict(register=operands[0], slot=slot))
            else:
                registers[operands[0]] = stack.get(slot)
                bases.pop(operands[0], None)
        elif opcode == "mv" and len(operands) == 2:
            registers[operands[0]] = registers.get(operands[1])
            bases[operands[0]] = bases.get(operands[1])
        elif opcode == "addi" and len(operands) == 3:
            base = bases.get(operands[1])
            bases[operands[0]] = (base[0], base[1] + int(operands[2])) if base else None
            registers[operands[0]] = (registers.get(operands[1])
                                      if operands[2] == "0" else None)
        elif opcode in ("bne", "beq", "bnez", "beqz", "blt", "bge", "bltu", "bgeu", "j"):
            # The fault-free fallthrough reaches the first return; mismatch
            # blocks occur later and are outside the conversion result bundle.
            continue
        elif operands:
            # Unknown register definitions cannot silently preserve a result.
            registers.pop(operands[0], None)
            bases.pop(operands[0], None)
    raise runner.TestError(f"{name}: no return after the conversion calls")


def check_assembly(path, arch, protected):
    text = path.read_text()
    evidence = {}
    for name, helper in HELPERS.items():
        body = function_body(text, name)
        transfers = [(index, opcode, operands) for index, (opcode, operands) in enumerate(body)
                     if opcode in ("call", "tail", "jal", "jalr")]
        if (len(transfers) != (2 if protected else 1) or
                any(opcode != "call" or operands != (helper + "@plt",)
                    and operands != (helper,) for _, opcode, operands in transfers)):
            raise runner.TestError(f"{name}: expected {'two' if protected else 'one'} {helper} calls, "
                                   f"found {transfers}")
        entry = dict(helper=helper, calls=len(transfers))
        if protected:
            arguments = (["a0", "a1"] if arch == "rv32" and name.split("_")[1] in
                         ("df", "di", "udi") else ["a0"])
            results = (["a0", "a1"] if arch == "rv32" and name.endswith(("di", "df"))
                       else ["a0"])
            entry.update(independent_results(body, [call[0] for call in transfers],
                                             arguments, results, name))
        evidence[name] = entry
    return evidence


def check(args, tools, arch, target, mode, schedule):
    directory = (args.build_dir / arch /
                 f"{target['isa']}-{target['abi']}-{target['code_model']}" / f"{mode}-{schedule}")
    directory.mkdir(parents=True, exist_ok=True)
    result = dict(name="libcall_conversions/scalar", group="regression", arch=arch,
                  mode=mode, cfp="none", schedule=schedule, logdir=str(directory))
    build = lambda argv, label: runner.command(argv, directory, label, args.build_timeout)
    try:
        isa_flags = ["-march=" + target["isa"], "-mabi=" + target["abi"],
                     "-mcmodel=" + target["code_model"], "-mno-relax"]
        selected = ",".join(HELPERS)
        flags = [] if mode == "none" else [f"-{mode}={selected}"]
        if mode != "none" and schedule == "fgs":
            flags.append("-FGS=" + selected)
        assemblies = {"normal": [], "verify": []}
        evidence = {}
        for source in ("conversions", "main"):
            ir = directory / (source + ".ll")
            build([tools["clang"], "--target=riscv" + arch[2:], *isa_flags, "-O2",
                   "-ffreestanding", "-fno-optimize-sibling-calls", "-emit-llvm", "-S",
                   HERE / (source + ".c"), "-o", ir], source + ".clang")
            for kind in assemblies:
                assembly = directory / (source + "." + kind + ".s")
                compiled = build([tools["llc"], "-march=riscv" + arch[2:],
                                  "-mattr=" + ",".join(target["features"]),
                                  "-target-abi=" + target["abi"], "-code-model=" +
                                  ("small" if target["code_model"] == "medlow" else "medium"),
                                  "-O2", *flags,
                                  *(["-verify-machineinstrs"] if kind == "verify" else []),
                                  ir, "-o", assembly], source + "." + kind)
                assemblies[kind].append(assembly)
                if source == "conversions":
                    evidence[kind] = check_assembly(assembly, arch, mode != "none")
                    if mode != "none":
                        for function in HELPERS:
                            expected = f"COMPAS: Running {mode} pass with {schedule.upper()} on {function}"
                            if expected not in compiled["stdout"].splitlines():
                                raise runner.TestError(f"hardening log missing: {expected}")
        outcomes = {}
        for kind, sources in assemblies.items():
            elf = directory / (kind + ".elf")
            build([tools["cc"], *isa_flags, "-nostdlib", "-static", "-no-pie",
                   "-Wl,--build-id=none", "-Wl,-Ttext=0x10000", "-Wl,--no-relax",
                   runner.TESTS / "support/start.S", *sources, "-lgcc", "-o", elf], "link." + kind)
            observed = runner.command([tools["qemu"][arch], "-strace", elf], directory,
                                      "run." + kind, args.timeout, check=False)
            exits = re.findall(r"\bexit(?:_group)?\((-?\d+)\)", observed["stderr"])
            if exits != ["42"] or observed["host_exit"] != 42 or observed["stdout"]:
                raise runner.TestError(f"{kind}: literal runtime oracle failed: target exits {exits}")
            outcomes[kind] = dict(target_exit=42, stdout="")
        (directory / "conversions.json").write_text(json.dumps(evidence, indent=2) + "\n")
        result.update(status="PASS", verification=dict(status="PASS", errors=[]),
                      outcome=outcomes, conversions=evidence,
                      detail="twelve helpers, independent result banks and literal runtime oracles matched")
    except (runner.TestError, OSError, ValueError, KeyError) as error:
        result.update(status="ERROR", detail=str(error))
    return result


def main():
    cli = runner.parser("regression")
    cli.description = __doc__
    cli.set_defaults(build_dir=runner.TESTS.parent / "build/tests/libcall_conversions")
    args = cli.parse_args()
    if args.timeout <= 0 or args.build_timeout <= 0 or args.jobs <= 0:
        cli.error("timeouts and jobs must be positive")
    if args.mode and any(mode not in MODES for mode in args.mode):
        cli.error("libcall_conversions supports the three NZDC modes; references always run")
    if args.cfp and any(cfp != "none" for cfp in args.cfp):
        cli.error("libcall_conversions exercises DMR without CFP")
    if args.verify_machineinstrs is False:
        cli.error("machine verification is required by libcall_conversions")
    if args.functions is not None or args.cfp_functions is not None:
        cli.error("libcall_conversions uses fixed function selections")
    arches = args.arch or ["rv32", "rv64"]
    try:
        if args.case and not any(fnmatchcase("libcall_conversions/scalar", pattern) for pattern in args.case):
            raise runner.TestError("no libcall_conversions configurations selected")
        case = dict(adapter="freestanding", selected_arches=arches, isa="rv{bits}im", relax=False)
        targets = {arch: runner.target_profiles(args, case, arch) for arch in arches}
        for arch in arches:
            if any(target["isa"] != arch + "im" or target["abi"] !=
                   ("ilp32" if arch == "rv32" else "lp64") for target in targets[arch]):
                raise runner.TestError("libcall_conversions requires RV32IM/ILP32 or RV64IM/LP64 soft float")
        configurations = [("none", "cgs"), *itertools.product(args.mode or MODES,
                                                             args.schedule or ("cgs", "fgs"))]
        profiles = [(arch, target, mode, schedule) for arch in arches for target in targets[arch]
                    for mode, schedule in configurations]
        if args.list:
            for arch, _, mode, schedule in profiles:
                print(f"libcall_conversions/scalar {arch} {mode}/none/{schedule}")
            return 0
        tools = runner.tools_for(args, [case])
        args.build_dir = args.build_dir.expanduser().resolve()
        if args.build_dir == runner.TESTS or runner.TESTS in args.build_dir.parents:
            raise runner.TestError("place build artifacts outside the tests source tree")
        args.build_dir.mkdir(parents=True, exist_ok=True)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        results = []
        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            for result in pool.map(lambda profile: check(args, tools, *profile), profiles):
                runner.emit(results, result)
        (args.build_dir / "results.json").write_text(json.dumps(results, indent=2) + "\n")
        return int(any(result["status"] != "PASS" for result in results))
    except (runner.TestError, OSError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
