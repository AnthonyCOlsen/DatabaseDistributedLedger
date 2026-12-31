"""Offline packaging selection. No runtime is loaded or installed."""

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


source = Path(__file__).resolve().parents[3] / "build/installation/linux_dotnet.py"
spec = importlib.util.spec_from_file_location("linux_dotnet", source)
linux = importlib.util.module_from_spec(spec)
spec.loader.exec_module(linux)


class Selection(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        self.root = Path(fixture.name).resolve()
        self.file("dotnet")

    def file(self, name):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        return path

    def runtime(self, version, pack=True):
        shared = f"shared/Microsoft.NETCore.App/{version}"
        self.file(f"{shared}/libcoreclr.so")
        self.file(f"{shared}/libhostpolicy.so")
        if pack:
            self.file(f"packs/Microsoft.NETCore.App.Host.linux-x64/{version}/runtimes/linux-x64/native/libnethost.so")

    def check_selection(self, version, host):
        fxr = self.file(f"host/fxr/{host}/libhostfxr.so")
        with patch.object(linux, "hostfxr", return_value=fxr) as lookup:
            pack, host_dir, runtime = linux.select(self.root)
        self.assertEqual(pack, self.root / f"packs/Microsoft.NETCore.App.Host.linux-x64/{version}"
                         / "runtimes/linux-x64/native/libnethost.so")
        lookup.assert_called_once_with(self.root, pack)
        self.assertEqual(host_dir, fxr.parent)
        self.assertEqual(runtime, self.root / "shared/Microsoft.NETCore.App" / version)

    def test_original(self):
        self.runtime("10.0.14")
        self.check_selection("10.0.14", "10.0.14")

    def test_current(self):
        self.runtime("10.0.16")
        self.check_selection("10.0.16", "10.0.16")

    def test_side_by_side(self):
        for version in ("10.0.9", "10.0.14", "10.0.16", "10.0.17-preview.1", "11.0.1"):
            self.runtime(version)
        self.check_selection("10.0.16", "11.0.1")

    def test_no_stable_runtime(self):
        self.runtime("10.0.17-preview.1")
        with self.assertRaisesRegex(ValueError, "no stable"):
            linux.select(self.root)

    def test_missing_current_pack_does_not_select_old_runtime(self):
        self.runtime("10.0.14")
        self.runtime("10.0.16", pack=False)
        with self.assertRaisesRegex(ValueError, "libnethost"):
            linux.select(self.root)

    def test_missing_hostfxr(self):
        self.runtime("10.0.16")
        with patch.object(linux, "hostfxr", return_value=self.root / "host/fxr/10.0.16/libhostfxr.so"):
            with self.assertRaisesRegex(ValueError, "libhostfxr"):
                linux.select(self.root)


if __name__ == "__main__":
    unittest.main()
