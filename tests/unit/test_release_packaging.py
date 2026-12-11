"""Unit tests for release packaging staging and fail-closed P2 consistency gates."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT / "plug.cross"))

import package_release as pkg  # noqa: E402


def _create_consistent_project(root: Path, os_name: str = "windows", arch: str = "x64") -> tuple[str, Path]:
    rel_dir = root / "plug.cross" / "release" / arch
    rel_dir.mkdir(parents=True, exist_ok=True)
    host_name = f"plugxel-{arch}.exe" if os_name == "windows" else f"plugxel-{arch}"
    proxy_name = "proxy.exe" if os_name == "windows" else "proxy"
    (rel_dir / host_name).write_bytes(b"MZ_FAKE_CLEAN_HOST_BINARY")
    (rel_dir / proxy_name).write_bytes(b"MZ_FAKE_PROXY_BINARY")

    plugins_dir = root / "plugins"
    plugins_dir.mkdir(parents=True, exist_ok=True)
    pterm_perms = ["host_exec", "host_add_tab"]
    pytb_perms = ["host_exec", "fs_scoped"]
    (plugins_dir / "plugin.toml").write_text(
        f'[[plugin]]\nname = "pTerm"\nauthor = "plugxel"\nversion = "1.0.1"\npermissions = {json.dumps(pterm_perms)}\n\n'
        f'[[plugin]]\nsuite = "pYTB"\nname = "pYTB-adblock"\nauthor = "plugxel"\nversion = "1.0.0"\npermissions = {json.dumps(pytb_perms)}\n',
        encoding="utf-8",
    )

    pterm_bytes = b"\x00asm\x01\x00\x00\x00pterm"
    pterm_sha = hashlib.sha256(pterm_bytes).hexdigest()
    pterm_perms_sha = pkg.compute_permissions_hash({"permissions": pterm_perms})
    pterm_dir = plugins_dir / "pTerm"
    pterm_dir.mkdir(parents=True, exist_ok=True)
    (pterm_dir / "pTerm.hash").write_text("6570ff10", encoding="utf-8")
    (pterm_dir / "pTerm.6570ff10").write_bytes(pterm_bytes)
    (pterm_dir / "pTerm").write_bytes(pterm_bytes)
    (pterm_dir / "pTerm.integrity").write_text(
        f'wasm_sha256 = "{pterm_sha}"\npermissions_hash = "{pterm_perms_sha}"\n',
        encoding="utf-8",
    )
    # stale artifact that must not leak into packaged zip
    (pterm_dir / "pTerm.deadbeef").write_bytes(b"stale")

    pytb_bytes = b"\x00asm\x01\x00\x00\x00pytb"
    pytb_sha = hashlib.sha256(pytb_bytes).hexdigest()
    pytb_perms_sha = pkg.compute_permissions_hash({"permissions": pytb_perms})
    pytb_dir = plugins_dir / "pYTB-adblock"
    pytb_dir.mkdir(parents=True, exist_ok=True)
    (pytb_dir / "pYTB-adblock.hash").write_text("36fa0d9c", encoding="utf-8")
    (pytb_dir / "pYTB-adblock.36fa0d9c").write_bytes(pytb_bytes)
    (pytb_dir / "pYTB-adblock").write_bytes(pytb_bytes)
    (pytb_dir / "pYTB-adblock.integrity").write_text(
        f'wasm_sha256 = "{pytb_sha}"\npermissions_hash = "{pytb_perms_sha}"\n',
        encoding="utf-8",
    )
    (pytb_dir / "ext").mkdir(exist_ok=True)
    (pytb_dir / "ext" / "manifest.json").write_text('{"manifest_version": 3}', encoding="utf-8")
    (pytb_dir / "pYTB-adblock.user.js").write_text("// ==UserScript==\n", encoding="utf-8")

    (root / "pluglists.json").write_text(
        json.dumps(
            {
                "repo_version": "1.0.0",
                "plugins": [
                    {
                        "name": "pTerm",
                        "version": "1.0.1",
                        "sha256": pterm_sha,
                        "permissions_hash": pterm_perms_sha,
                    },
                    {
                        "name": "pYTB-adblock",
                        "version": "1.0.0",
                        "sha256": pytb_sha,
                        "permissions_hash": pytb_perms_sha,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    (root / "pluglists.json.minisig").write_text("untrusted comment: test\n", encoding="utf-8")
    (root / "LICENSE").write_text("MIT", encoding="utf-8")
    (root / "README.md").write_text("# Plugxel", encoding="utf-8")
    (root / "CHANGELOG.md").write_text("## Unreleased", encoding="utf-8")

    rt_dir = root / "plug.app" / "rt"
    rt_dir.mkdir(parents=True, exist_ok=True)
    pin_file = rt_dir / "pterm_hash.txt"
    pin_file.write_text(pterm_sha + "\n", encoding="utf-8")
    return pterm_sha, pin_file


class ReleasePackagingTests(unittest.TestCase):
    def test_stage_package_and_verify_windows_and_linux(self) -> None:
        for os_name in ("windows", "linux"):
            with self.subTest(os_name=os_name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _, pin_file = _create_consistent_project(root, os_name=os_name)
                    stage_dir = root / f"stage-{os_name}"
                    out_zip = root / f"plugxel-{os_name}-x64.zip"

                    pkg.stage_release_tree(root, os_name=os_name, arch="x64", stage_dir=stage_dir)
                    pkg.write_release_zip(stage_dir, out_zip, os_name=os_name)
                    verified = pkg.verify_release_artifact(
                        out_zip,
                        os_name=os_name,
                        smoke_proxy=False,
                        pterm_hash_file=pin_file,
                    )
                    self.assertEqual(verified, ["pTerm", "pYTB-adblock"])

                    with zipfile.ZipFile(out_zip, "r") as zf:
                        names = set(zf.namelist())
                    self.assertNotIn("plugins/pTerm/pTerm.deadbeef", names)
                    self.assertIn("plugins/pTerm/pTerm", names)
                    self.assertIn("plugins/pYTB-adblock/ext/manifest.json", names)

    def test_verify_rejects_bad_wasm_or_permissions_hash_in_sidecar(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, pin_file = _create_consistent_project(root, os_name="windows")
            stage_dir = root / "stage"
            pkg.stage_release_tree(root, os_name="windows", arch="x64", stage_dir=stage_dir)

            integrity_path = stage_dir / "plugins" / "pYTB-adblock" / "pYTB-adblock.integrity"
            orig_integrity = integrity_path.read_text(encoding="utf-8")

            # bad wasm sha256 fails
            integrity_path.write_text(
                f'wasm_sha256 = "{"0" * 64}"\npermissions_hash = "{"1" * 64}"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                pkg.verify_release_artifact(stage_dir, os_name="windows", smoke_proxy=False, pterm_hash_file=pin_file)

            # valid wasm sha256 but missing/wrong permissions_hash fails
            pytb_sha = pkg.sha256_file(stage_dir / "plugins" / "pYTB-adblock" / "pYTB-adblock.36fa0d9c")
            integrity_path.write_text(f'wasm_sha256 = "{pytb_sha}"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                pkg.verify_release_artifact(stage_dir, os_name="windows", smoke_proxy=False, pterm_hash_file=pin_file)

            integrity_path.write_text(
                f'wasm_sha256 = "{pytb_sha}"\npermissions_hash = "{"f" * 64}"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                pkg.verify_release_artifact(stage_dir, os_name="windows", smoke_proxy=False, pterm_hash_file=pin_file)
            integrity_path.write_text(orig_integrity, encoding="utf-8")

    def test_verify_rejects_registry_mismatch_and_untrusted_pterm_downgrade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, pin_file = _create_consistent_project(root, os_name="windows")
            stage_dir = root / "stage"
            pkg.stage_release_tree(root, os_name="windows", arch="x64", stage_dir=stage_dir)

            # valid sidecar on pTerm, but pterm_hash.txt points elsewhere -> must FAIL
            wrong_pin = root / "wrong_pterm_hash.txt"
            wrong_pin.write_text(("a" * 64) + "\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Untrusted"):
                pkg.verify_release_artifact(stage_dir, os_name="windows", smoke_proxy=False, pterm_hash_file=wrong_pin)

            # pluglists.json sha256 mismatch -> must FAIL
            pl_path = stage_dir / "pluglists.json"
            pl_data = json.loads(pl_path.read_text(encoding="utf-8"))
            pl_data["plugins"][0]["sha256"] = "b" * 64
            pl_path.write_text(json.dumps(pl_data), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "Signed registry hash mismatch"):
                pkg.verify_release_artifact(stage_dir, os_name="windows", smoke_proxy=False, pterm_hash_file=pin_file)

    def test_verify_rejects_missing_proxy_leaked_headless_and_nonexec_linux(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _, pin_file = _create_consistent_project(root, os_name="windows")
            stage_dir = root / "stage"
            pkg.stage_release_tree(root, os_name="windows", arch="x64", stage_dir=stage_dir)

            proxy_path = stage_dir / "proxy.exe"
            proxy_bytes = proxy_path.read_bytes()
            proxy_path.unlink()
            with self.assertRaises(FileNotFoundError):
                pkg.verify_release_artifact(stage_dir, os_name="windows", smoke_proxy=False, pterm_hash_file=pin_file)
            proxy_path.write_bytes(proxy_bytes)

            host_path = stage_dir / "plugxel.exe"
            host_path.write_bytes(b"MZ_PLUGXEL_HEADLESS_LEAK")
            with self.assertRaises(ValueError):
                pkg.verify_release_artifact(stage_dir, os_name="windows", smoke_proxy=False, pterm_hash_file=pin_file)

            bad_zip = root / "bad-linux.zip"
            with zipfile.ZipFile(bad_zip, "w") as zf:
                zinfo = zipfile.ZipInfo("plugxel")
                zinfo.external_attr = 0o100644 << 16
                zf.writestr(zinfo, b"ELF")
            with self.assertRaises(ValueError):
                pkg.safe_extract_zip(bad_zip, root / "out", os_name="linux")


if __name__ == "__main__":
    unittest.main()
