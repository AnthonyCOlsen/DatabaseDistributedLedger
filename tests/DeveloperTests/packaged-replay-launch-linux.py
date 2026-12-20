"""Exercise the packaged launcher boundary with an inert child in place of Ledger."""
import json
import os
from pathlib import Path
import runpy
import socket
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch


def fixture(package, mode, extra):
    install = runpy.run_path(str(package / "install-linux.py"))
    probe = (
        "import json,os,socket,sys\n"
        "fd=os.getenv('UDDL_TEST_CONTROL')\n"
        "assert not os.path.exists('/proc/self/fd/'+sys.argv[1])\n"
        "if fd: socket.socket(fileno=int(fd)).sendall(b'probe')\n"
        "print(json.dumps(dict(os.environ)),flush=True)\n"
    )
    env = install["launch_environment"](sys.executable, SimpleNamespace(pw_dir="/home/probe"))
    settings = {"env": env, "argv": [sys.executable, "-I", "-c", probe, extra],
                "uid": os.getuid(), "gid": os.getgid()}
    def configure(args):
        assert args.reader_uid == 1001
        assert args.action == ("isolated-verify" if mode == "isolated" else "verify")
        return "verified-receipt", settings

    # Replace only external receipt inputs and the privileged identity switch.
    # Keep the packaged final exec, argument list, environment and OS descriptors.
    with patch.object(os, "setgroups"), patch.object(os, "setresuid"), patch.object(os, "setresgid"):
        if mode == "default":
            install["launch"](settings)
        launcher = runpy.run_path(str(package / "launch-replay-test.py"))
        sys.argv = ["launcher", "--uid", "1000", "--reader-uid", "1001", "--collector-gid", "1000"]
        for key in ("deployment", "state", "registry", "dotnet", "cli", "expect"):
            sys.argv.extend(["--" + key, "fixture"])
        if mode == "isolated":
            for key in ("package", "inventory-sha256", "cli-sha256", "sqlite-sha256",
                        "dotnet-sha256", "expect-launch-sha256"):
                sys.argv.extend(["--" + key, "verified"])
        with patch.object(runpy, "run_path", return_value=dict(install, configure=configure)):
            launcher["main"]()


def run(package, variant):
    assert (package / "launch-replay-test.py").exists() == (variant == "test")
    for mode in (("legacy", "isolated") if variant == "test" else ("default",)):
        with socket.socket() as distractor:
            peer, host = socket.socketpair()
            with peer, host:
                env = dict(os.environ, UDDL_TEST_CONFIG="/protected/config",
                           UDDL_TEST_CONTROL=str(host.fileno()), UDDL_UNRELATED="discard")
                inherited = (host.fileno(), distractor.fileno()) if mode != "default" else ()
                result = subprocess.run(
                    [sys.executable, "-IB", __file__, str(package), mode, str(distractor.fileno())],
                    pass_fds=inherited, env=env, text=True, capture_output=True, check=True, timeout=10)
                output = result.stdout.splitlines()
                effective = json.loads(output[-1])
                assert "UDDL_UNRELATED" not in effective
                if mode == "default":
                    assert not result.stderr
                    assert not any(k.startswith("UDDL_TEST_") for k in effective)
                else:
                    assert output[:-1] == ["verified-receipt"]
                    assert len(result.stderr.splitlines()) == 1
                    prefix, digest = result.stderr.strip().split("=")
                    assert prefix == "test_launch_sha256" and len(bytes.fromhex(digest)) == 32
                    assert effective["UDDL_TEST_CONFIG"] == env["UDDL_TEST_CONFIG"]
                    assert effective["UDDL_TEST_CONTROL"] == str(host.fileno())
                    assert peer.recv(5) == b"probe"
                print("PASS packaged launch boundary", mode)


if __name__ == "__main__":
    path = Path(sys.argv[1]).resolve()
    if len(sys.argv) == 4:
        fixture(path, sys.argv[2], sys.argv[3])
    else:
        run(path, sys.argv[2])
