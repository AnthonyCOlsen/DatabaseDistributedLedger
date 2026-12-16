"""Inert section 8.1 controls. No service, SQL, privileges or installed resources."""
import hashlib
import importlib.util
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "build/installation"))
import isolated_profile as profile
import receipt

spec = importlib.util.spec_from_file_location("installer", Path(profile.__file__).with_name("install-linux.py"))
installer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class ProfileTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.manifest = self.root / "uddl-installation.json"

    def test_absent_and_explicit(self):
        self.assertEqual(profile.load(self.root), profile.DEFAULT)
        value = dict(profile.DEFAULT, sqlite="fork/native.so")
        self.manifest.write_text(json.dumps(value))
        self.assertEqual(profile.load(self.root), value)

    def test_malformed(self):
        good = json.dumps(profile.DEFAULT).encode()
        samples = [b"\xef\xbb\xbf" + good, good + b"{}", b" " * 4097,
                   good.replace(b'"version":', b'"version":1,"version":'),
                   good.replace(b'"version": 1', b'"version": true'),
                   good.replace(b'"version": 1', b'"version": 1.0'), good + b"//",
                   good.replace(b"REGISTRY_PARENT", b"OTHER"), b"null", b"[]", b"{}",
                   good.replace(b"sqlite", b"\xff"), good.replace(b'"sqlite":', b'"extra":1,"sqlite":')]
        for value in (None, "../x", "a/./b", "/bin/x", "x//y", "x/", "", "x y", "a\\b"):
            samples.append(json.dumps(dict(profile.DEFAULT, ledgerctl=value)).encode())
        for raw in samples:
            with self.subTest(raw=raw[:100]):
                self.manifest.write_bytes(raw)
                with self.assertRaises(ValueError):
                    profile.load(self.root)

    def test_manifest_file_type_and_traversal(self):
        self.manifest.symlink_to("missing")
        with self.assertRaises(OSError):
            profile.load(self.root)
        self.manifest.unlink()
        os.mkfifo(self.manifest)
        with self.assertRaises((OSError, ValueError)):
            profile.load(self.root)
        (self.root / "link").symlink_to(self.root)
        with self.assertRaises(OSError):
            profile.load(self.root / "link")

    def test_exact_artifact(self):
        path = self.root / "native.so"
        path.write_bytes(b"native")
        digest = hashlib.sha256(b"native").hexdigest()
        self.assertEqual(profile.verify(self.root, "native.so", digest), str(path))
        with self.assertRaises(ValueError):
            profile.verify(self.root, "native.so", "0" * 64)
        with self.assertRaises(FileNotFoundError):
            profile.verify(self.root, "Native.so", digest)
        (self.root / "alias").symlink_to(path)
        (self.root / "dir").symlink_to(self.root)
        for name in ("alias", "dir/native.so"):
            with self.assertRaises(OSError):
                profile.verify(self.root, name, digest)

    def test_package_seal(self):
        release = self.root / "src/ledgerctl/bin/Release/net10.0"
        release.mkdir(parents=True)
        archive = self.root / "package"
        archive.mkdir()
        (release / "ledgerctl.dll").write_bytes(b"managed")
        (release / "libsqlite3-uddl.so").write_bytes(b"native")
        (release / "libsqlite3.so").write_bytes(b"native")
        helper = [sys.executable, "-I", profile.__file__, self.root]
        selected = subprocess.check_output(helper, text=True).rstrip("\n")
        self.assertEqual(selected.splitlines(), ["ledgerctl.dll", "libsqlite3.so"])
        subprocess.run([*helper, release, selected, archive], check=True)
        self.assertEqual(profile.load(archive), profile.DEFAULT)
        (release / "libsqlite3.so").write_bytes(b"wrong")
        self.assertNotEqual(subprocess.run([*helper, release, selected, archive],
                                           capture_output=True).returncode, 0)

    def test_sealed_package_dependencies(self):
        from types import SimpleNamespace
        files = {"libsqlite3.so": b"fork", "ledgerctl.dll": b"cli", "runtime/dependency.dll": b"asset"}
        inventory = bytearray()
        for name, contents in files.items():
            path = self.root / name
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(contents)
            inventory.extend(f"{hashlib.sha256(contents).hexdigest()}  ./{name}\n".encode())
        dotnet = self.root / "dotnet"
        dotnet.write_bytes(b"runtime")
        args = SimpleNamespace(package=str(self.root), inventory_sha256=hashlib.sha256(inventory).hexdigest(),
                               cli=str(self.root / "ledgerctl.dll"), dotnet=str(dotnet),
                               dotnet_sha256=hashlib.sha256(b"runtime").hexdigest(),
                               cli_sha256=hashlib.sha256(b"cli").hexdigest(),
                               sqlite_sha256=hashlib.sha256(b"fork").hexdigest())
        with patch.object(installer, "protected_dir", side_effect=lambda path,*a: profile.directory(path)), \
                patch.object(installer, "protected_binary"), patch.object(installer, "read_at", return_value=inventory):
            self.assertEqual(installer.verify_isolated_package(args)["ledgerctl"]["path"], args.cli)
            (self.root / "runtime/dependency.dll").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                installer.verify_isolated_package(args)

    def test_normal_administration_commands(self):
        from types import SimpleNamespace
        root = self.root
        state = root / "state"
        state.mkdir()
        source = root / "input.json"
        source.write_text("{}")
        registry = state / "registry.json"
        ident = "c66cf477-1f12-4d29-8517-0d69c61fa566"
        raw = json.dumps({"registry_id": ident}).encode()
        args = SimpleNamespace(state=str(state), registry=str(registry), input=str(source),
                               uid=os.getuid(), cli="/pkg/ledgerctl.dll", dotnet="/runtime/dotnet")
        calls = []

        def invoke(argv, **kwargs):
            self.assertEqual((kwargs["user"], kwargs["group"], kwargs["extra_groups"]),
                             (args.uid, 4321, []))
            calls.append(argv)
            if argv[3] == "registry-publish":
                registry.write_bytes(raw)
            row = {"ok": True, "operation": "service." + argv[3], "registry_id": ident,
                   "sha256": hashlib.sha256(raw).hexdigest()}
            return SimpleNamespace(stdout=json.dumps(row).encode())

        with patch.object(installer.pwd, "getpwuid", return_value=SimpleNamespace(pw_gid=4321, pw_dir="/home/test")), \
                patch.object(installer, "protected_dir", side_effect=lambda path,*a,**kw: profile.directory(path)), \
                patch.object(installer, "local_ext4"), patch.object(installer, "read_at", return_value=raw), \
                patch.object(installer.subprocess, "run", side_effect=invoke):
            if args.uid == 0:
                args.uid = 1234
            installer.provision_isolated(args)
        base = [args.dotnet, args.cli, "service"]
        self.assertEqual(calls, [base + ["provision", "--registry", str(source)],
                                 base + ["registry-publish", "--input", str(source), "--output", str(registry)]])

    def test_receipt_publication_and_recheck(self):
        from types import SimpleNamespace
        args = SimpleNamespace(deployment=str(self.root), state="/isolated/state", uid=1234,
                               registry="/isolated/state/registry.json", expect=None,
                               action="isolated-create", input="/protected/input")
        settings = {"registry_id": "c66cf477-1f12-4d29-8517-0d69c61fa566"}
        # Use an ordinary temp directory. Mock only checks needing an installed identity.
        with profile.directory(self.root) as fd, patch.object(installer, "verify_isolated_package", return_value={}), \
                patch.object(installer, "provision_isolated") as provision, \
                patch.object(installer, "effective", side_effect=lambda *a,**kw: dict(settings)), \
                patch.object(installer, "read_at", side_effect=lambda d,n,*a,**kw: (self.root/n).read_bytes()):
            identity, launch = installer.isolated_receipt(args, fd, os.getgid())
            provision.assert_called_once()
            self.assertEqual(os.listdir(fd), [receipt.NAME])
            data = receipt.validate((self.root / receipt.NAME).read_bytes(), str(self.root))
            self.assertEqual(data["eventlog_directory"], "/isolated/state/eventlog")
            with self.assertRaises(ValueError):
                installer.isolated_receipt(args, fd, os.getgid())
            args.action = "isolated-verify"
            args.expect = identity
            args.expect_launch_sha256 = launch["launch_sha256"]
            self.assertEqual(installer.isolated_receipt(args, fd, os.getgid())[0], identity)
            args.state = "/different/state"
            with self.assertRaises(ValueError):
                installer.isolated_receipt(args, fd, os.getgid())


if __name__ == "__main__":
    unittest.main()
