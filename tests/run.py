"""Run the current platform's UDDL regressions and the offline C1 tool tests."""

import argparse
import importlib.util
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TRIAGE = ROOT / "scripts" / "c1-triage"
LINUX_SUITES = ("default", "linux-local-persistence", "intent-progress-journal",
                "frozen-intent-store", "event-log")


def execute(command, directory, expected, summaries=0, drop_env=()):
    """Require positive completion evidence as well as a successful exit."""
    pending = set(expected)
    skipped = False
    optional = False
    env = dict(os.environ, DOTNET_ADD_GLOBAL_TOOLS_TO_PATH="false")
    for name in drop_env:
        env.pop(name, None)
    try:
        with subprocess.Popen(command, cwd=directory, env=env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True, errors="replace") as child:
            for line in child.stdout:
                print(line, end="", flush=True)
                line = line.strip()
                pending.discard(line)
                if re.fullmatch(r"Developer regressions: [1-9][0-9]* passed, 0 failed", line):
                    summaries -= 1
                if re.fullmatch(r"Ran [1-9][0-9]* tests? in .+", line):
                    pending.discard("unittest count")
                # The Developer launcher always excludes pinned historical QA.
                if line == "Independent historical QA: NOT RUN":
                    continue
                if line == "SKIP optional independent encoder check: 7-Zip is not installed":
                    optional = True
                elif re.search(r"\bSKIP(?:PED)?\b|\bNOT RUN\b", line, re.IGNORECASE):
                    skipped = True
            code = child.wait()
    except OSError as error:
        return "NOT RUN", 2, str(error)
    if code:
        return "FAILED", code, f"exit {code}"
    if skipped or pending or summaries:
        return "INCOMPLETE", 2, "skipped checks or missing completion evidence"
    if optional:
        return "PASS WITH OPTIONAL SKIP", 0, "7-Zip independent encoder check NOT RUN"
    return "PASS", 0, ""


def developer():
    if sys.platform == "win32":
        shell = shutil.which("pwsh") or shutil.which("powershell")
        script = ROOT / "scripts" / "test.ps1"
        args = ["-NoProfile", "-NonInteractive", "-File", str(script)]
        expected = ["Developer build and regressions: PASS"]
    elif sys.platform == "linux":
        shell = shutil.which("bash")
        script = ROOT / "scripts" / "test-linux.sh"
        args = [str(script)]
        expected = [name + ": PASS" for name in LINUX_SUITES]
    else:
        return "NOT RUN", 2, f"unsupported platform {sys.platform}"
    if not shell or not script.is_file() or not shutil.which("dotnet"):
        return "NOT RUN", 2, f"check shell, {script.name} and .NET SDK (global.json)"
    # vcvars64 sets Platform=x64, which is not a managed solution configuration.
    # Keep native compiler variables for the native controls, but do not pass
    # that platform selection into the managed Developer child.
    return execute([shell, *args], ROOT, expected, summaries=len(expected),
                   drop_env=("PLATFORM",) if sys.platform == "win32" else ())


def synthetic():
    if sys.version_info < (3, 11) or not (TRIAGE / "test_triage.py").is_file():
        return "NOT RUN", 2, "need Python 3.11+ and scripts/c1-triage/test_triage.py"
    if any(importlib.util.find_spec(name) is None for name in ("langgraph", "langsmith")):
        return "NOT RUN", 2, "use the Python environment with scripts/c1-triage/requirements.txt"
    return execute([sys.executable, "-B", "-m", "unittest", "-v", "test_triage"],
                   TRIAGE, ["unittest count", "OK"])


def windows_wal_components(native):
    if sys.platform != "win32":
        return "NOT RUN", 2, "Windows native tools required"
    shell = shutil.which("pwsh") or shutil.which("powershell")
    script = ROOT / "tests" / "native" / "run-wal-portable-windows.ps1"
    if not shell or not shutil.which("cl") or not script.is_file():
        return "NOT RUN", 2, "use Visual Studio x64 Native Tools PowerShell"
    native = Path(native).resolve()
    if not (native / "sqlite3.h").is_file() or not (native / "sqlite3.c").is_file():
        return "NOT RUN", 2, "choose generated SQLite native build directory"
    return execute([shell, "-NoProfile", "-NonInteractive", "-File", str(script),
                    "-NativeBuildDirectory", str(native)], ROOT,
                   ["WAL session call-sequence mock: 15/15 passed",
                    "PASS synthetic pager observation, distinct mapping/locking facts, read-only/unlocked/wrong-method refusal.",
                    "Portable Windows WAL component controls: PASS"])

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows-wal-components", metavar="NATIVE_BUILD_DIRECTORY",
                        help="also run portable Windows WAL component controls (not installed qualification)")
    args = parser.parse_args()
    results = []
    for name, run in (("UDDL Developer", developer), ("LangGraph synthetic", synthetic)):
        print(f"\n--- {name} ---", flush=True)
        results.append((name, *run()))

    if args.windows_wal_components:
        print("\n--- Windows WAL components ---", flush=True)
        results.append(("Windows WAL components", *windows_wal_components(args.windows_wal_components)))

    print("\nCurrent platform results")
    for name, outcome, _, detail in results:
        print(f"{name}: {outcome} {detail}".rstrip())
    print("NOT RUN (separate procedures): historical QA, native qualification,"
          " installed-system tests, live C1 and other targeted checks.")
    for _, outcome, code, _ in results:
        if outcome == "FAILED":
            return code if code > 0 else 1
    return 2 if any(code for _, _, code, _ in results) else 0


if __name__ == "__main__":
    sys.exit(main())
