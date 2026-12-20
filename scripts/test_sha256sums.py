#!/usr/bin/env python3
"""Regression tests for the dist/SHA256SUMS.txt generator."""
from __future__ import annotations

import hashlib
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parents[1]
GENERATOR = HERE / "scripts" / "sha256sums.py"


class Sha256SumsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name)
        self.scripts = self.root / "scripts"
        self.dist = self.root / "dist"
        self.scripts.mkdir()
        self.dist.mkdir()
        shutil.copy2(GENERATOR, self.scripts / GENERATOR.name)
        self.files = {
            "MANIFEST.md": b"public manifest\n",
            "nknopen-full.exe": b"private test executable\n",
            "nknopen-src.zip": b"source archive fixture\n",
            "nknopen.exe": b"public test executable\n",
        }
        for name, data in self.files.items():
            (self.dist / name).write_bytes(data)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def generate(self) -> pathlib.Path:
        subprocess.run(
            [sys.executable, str(self.scripts / GENERATOR.name)],
            cwd=self.root,
            check=True,
            capture_output=True,
            text=True,
        )
        return self.dist / "SHA256SUMS.txt"

    def test_records_contain_only_hash_and_filename(self) -> None:
        sums = self.generate()
        expected = "".join(
            f"{hashlib.sha256(self.files[name]).hexdigest()}  {name}\n"
            for name in sorted(self.files)
        )
        self.assertEqual(expected, sums.read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("shasum"), "shasum is not installed")
    def test_standard_shasum_consumer_accepts_records(self) -> None:
        sums = self.generate()
        result = subprocess.run(
            ["shasum", "-a", "256", "-c", sums.name],
            cwd=self.dist,
            capture_output=True,
            text=True,
        )
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_includes_nknmod_subdir_when_present(self) -> None:
        nknmod = self.dist / "nknmod"
        nknmod.mkdir()
        extra = {
            "nknmod/NKNMOD.BIN": b"NKNM test container\n",
            "nknmod/ml_stub.bin": b"stub bytes\n",
        }
        for rel, data in extra.items():
            (self.dist / rel).write_bytes(data)
        sums = self.generate()
        all_files = {**self.files, **extra}
        expected = "".join(
            f"{hashlib.sha256(all_files[name]).hexdigest()}  {name}\n"
            for name in sorted(all_files)
        )
        self.assertEqual(expected, sums.read_text(encoding="utf-8"))
        if shutil.which("shasum"):
            result = subprocess.run(
                ["shasum", "-a", "256", "-c", sums.name],
                cwd=self.dist,
                capture_output=True,
                text=True,
            )
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)

    def test_includes_wave3b_nested_nknmod_artifacts_and_skips_hidden(self) -> None:
        (self.dist / ".debug.keystore").write_bytes(b"hidden root file\n")
        (self.dist / "nknopen-android.apk.idsig").write_bytes(b"ignored idsig\n")
        extra = {
            "nknmod/NKNMOD.BIN": b"NKNM wave3b main module\n",
            "nknmod/NKNPROBE.BIN": b"NKNM probe overlay\n",
            "nknmod/NKNACM.BIN": b"NKNM acm overlay\n",
            "nknmod/ml_stub.bin": b"stub bytes\n",
            "nknmod/ml_stub.txt": b"NKNSTUB=1\nSTUB_SIZE=11\n",
            "nknmod/NKNEXT/CEVABRST.NKX": b"NKNX cevaburst payload\n",
            "nknmod/NKNEXT/NPUCSTM.NKX": b"NKNX npucstm payload\n",
            "nknmod/NKNMDL/SLOT8_CSTM.BIN": b"PCNNP demo slot8 model\n",
            "nknmod/presets/LOG3G10.ZLG": b"NZLG preset payload\n",
        }
        for rel, data in extra.items():
            p = self.dist / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        (self.dist / "nknmod" / ".DS_Store").write_bytes(b"macos finder metadata\n")
        (self.dist / "nknmod" / "NKNEXT" / ".hidden.nkx").write_bytes(b"hidden ext\n")
        hidden_dir = self.dist / "nknmod" / ".tmp"
        hidden_dir.mkdir(parents=True, exist_ok=True)
        (hidden_dir / "scratch.bin").write_bytes(b"ignored temp\n")

        sums = self.generate()
        all_files = {**self.files, **extra}
        expected = "".join(
            f"{hashlib.sha256(all_files[name]).hexdigest()}  {name}\n"
            for name in sorted(all_files)
        )
        self.assertEqual(expected, sums.read_text(encoding="utf-8"))
        if shutil.which("shasum"):
            result = subprocess.run(
                ["shasum", "-a", "256", "-c", sums.name],
                cwd=self.dist,
                capture_output=True,
                text=True,
            )
            self.assertEqual(0, result.returncode, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
