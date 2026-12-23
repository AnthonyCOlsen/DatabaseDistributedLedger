#!/usr/bin/python3 -I
"""Test package only: pass the two supervisor inputs to the verified service launch."""
import argparse
import errno
import hashlib
import os
from pathlib import Path
import runpy
import sys

def main():
    installer = runpy.run_path(str(Path(__file__).with_name("install-linux.py")))
    parser = argparse.ArgumentParser()
    for name in ("deployment", "state", "registry", "dotnet", "cli", "expect"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--uid", type=int, required=True)
    parser.add_argument("--reader-uid", type=int, required=True)
    parser.add_argument("--collector-gid", type=int, required=True)
    # Accept the same sealed inputs as the isolated installer's verify action.
    seals = ("package", "inventory-sha256", "cli-sha256", "sqlite-sha256",
             "dotnet-sha256", "expect-launch-sha256")
    for name in seals:
        parser.add_argument("--" + name)
    args = parser.parse_args()
    supplied = [getattr(args, name.replace("-", "_")) is not None for name in seals]
    if any(supplied) and not all(supplied):
        parser.error("isolated launch requires all retained seal inputs")
    args.action = "isolated-verify" if all(supplied) else "verify"
    digest, settings = installer["configure"](args)
    # The inherited channel is ephemeral. Never store it in the installation
    # receipt, substitute the verified argv, or introduce another endpoint.
    for name in ("UDDL_TEST_CONFIG", "UDDL_TEST_CONTROL"):
        if name in os.environ:
            settings["env"][name] = os.environ[name]
    control = settings["env"].get("UDDL_TEST_CONTROL")
    keep = None
    if control is not None and "UDDL_TEST_CONFIG" in settings["env"]:
        if not control.isascii() or not control.isdecimal():
            raise ValueError("expected an inherited control descriptor")
        keep = int(control)
        if keep < 3 or str(keep) != control or not os.get_inheritable(keep):
            raise ValueError("expected an inherited control descriptor")
    # Leave standard streams and the supervisor's selected channel across exec.
    for entry in os.listdir("/proc/self/fd"):
        fd = int(entry)
        if fd > 2 and fd != keep:
            try:
                os.set_inheritable(fd, False)
            except OSError as exc:
                if exc.errno != errno.EBADF:
                    raise
    # Bind the retained receipt to the arguments, identity and environment at exec.
    launch_input = {key: settings[key] for key in ("argv", "uid", "gid", "env")}
    launch_input["configuration_id"] = digest
    print("test_launch_sha256=" + hashlib.sha256(installer["encode"](launch_input)).hexdigest(),
          file=sys.stderr, flush=True)
    print(digest, flush=True)
    installer["launch"](settings, keep)

if __name__ == "__main__":
    main()
