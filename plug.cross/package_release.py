"""Unified cross-platform release packager and verifier for Plugxel."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path

FORBIDDEN_PROD_STRINGS = (
    "PLUGXEL_HEADLESS",
    "PLUG_HEADLESS",
    "headless_stdin_worker",
    "__dump_state__",
)

REQUIRED_ROOT_FILES = (
    "pluglists.json",
    "pluglists.json.minisig",
    "LICENSE",
    "README.md",
    "CHANGELOG.md",
)

TRUSTED_BUILTIN_PLUGINS = ("pTerm",)
WASM_MAGIC = b"\x00asm"
HASH8_RE = re.compile(r"^[0-9a-fA-F]{8}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
PUBKEY_RE = re.compile(r'REGISTRY_PUBKEY:\s*&str\s*=\s*"([^"]+)"')


def detect_host_os() -> str:
    """Return normalized host OS identifier ('windows' or 'linux')."""
    return "windows" if platform.system().lower() == "windows" else "linux"


def resolve_release_dir(project_root: Path, os_name: str, arch: str) -> Path:
    """Locate the compiled binary directory produced by builder.py."""
    candidates = [project_root / "plug.cross" / "release" / arch]
    if os_name == "linux" and arch == "x64":
        candidates.append(project_root / "plug.cross" / "release" / "x86_64")
    for cand in candidates:
        if cand.exists():
            return cand
    return candidates[0]


def sha256_file(path: Path) -> str:
    """Return lowercase hex SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def compute_permissions_hash(entry: dict) -> str:
    """Compute canonical permissions hash matching utils.rs::calculate_permissions_hash."""
    perms = sorted(entry.get("permissions", []))
    cmds = sorted(
        entry.get("allowed_commands", []),
        key=lambda c: (c.get("path", ""), c.get("args_pattern", "")),
    )
    snapshot = {"permissions": perms, "allowed_commands": cmds}
    payload = json.dumps(snapshot, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def extract_registry_pubkey(project_root: Path) -> str | None:
    """Read REGISTRY_PUBKEY baked into check/mod.rs if present."""
    check_rs = project_root / "plug.app" / "rt" / "handlers" / "ops" / "cmds" / "c_plug" / "check" / "mod.rs"
    if not check_rs.is_file():
        return None
    m = PUBKEY_RE.search(check_rs.read_text(encoding="utf-8"))
    return m.group(1) if m else None


def load_trusted_hashes(pterm_hash_file: Path | None) -> set[str]:
    """Load non-empty SHA-256 trust pins from pterm_hash.txt."""
    if pterm_hash_file is None:
        return set()
    if not pterm_hash_file.is_file():
        raise FileNotFoundError(f"Missing trusted plugin hash pin file: {pterm_hash_file}")
    hashes = {
        line.strip().lower()
        for line in pterm_hash_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    if not hashes or any(not SHA256_RE.match(h) for h in hashes):
        raise ValueError(f"Invalid SHA-256 entry in trust pin file: {pterm_hash_file}")
    return hashes


def load_plugin_manifest(toml_path: Path) -> list[dict]:
    """Parse plugins/plugin.toml and validate declared plugin entries."""
    if not toml_path.exists():
        raise FileNotFoundError(f"Missing plugin manifest: {toml_path}")
    data = tomllib.loads(toml_path.read_text(encoding="utf-8"))
    plugins = data.get("plugin")
    if not isinstance(plugins, list) or not plugins:
        raise ValueError(f"No [[plugin]] entries found in {toml_path}")

    seen_names: set[str] = set()
    for entry in plugins:
        if not isinstance(entry, dict):
            raise ValueError(f"Invalid plugin table entry in {toml_path}")
        name = entry.get("name", "").strip()
        version = entry.get("version", "").strip()
        if not name or not version:
            raise ValueError(f"Plugin entry missing name or version in {toml_path}: {entry}")
        if name in seen_names:
            raise ValueError(f"Duplicate plugin entry '{name}' in {toml_path}")
        seen_names.add(name)
    return plugins


def verify_minisign_registry(
    inspect_root: Path,
    pubkey: str | None,
    require_minisign: bool = False,
) -> None:
    """Verify pluglists.json.minisig using minisign CLI when pubkey is configured."""
    if not pubkey:
        return
    minisign_bin = shutil.which("minisign")
    if not minisign_bin:
        if require_minisign:
            raise FileNotFoundError("minisign binary not found on PATH for signature verification")
        print("[WARN] minisign CLI not installed; skipping cryptographic verification of pluglists.json.minisig")
        return

    proc = subprocess.run(
        [
            minisign_bin,
            "-Vm",
            str(inspect_root / "pluglists.json"),
            "-P",
            pubkey,
            "-x",
            str(inspect_root / "pluglists.json.minisig"),
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        raise ValueError(f"[SECURITY] Minisign signature check failed on pluglists.json:\n{proc.stdout}\n{proc.stderr}")


def _verify_integrity_sidecar(
    name: str,
    integrity_path: Path,
    actual_sha: str,
    expected_perms_hash: str,
    require_permissions_hash: bool,
) -> None:
    """Validate .integrity TOML sidecar fields against actual WASM SHA-256 and manifest permissions."""
    if not integrity_path.is_file():
        raise FileNotFoundError(f"Plugin '{name}' missing integrity sidecar: {integrity_path}")

    integrity_text = integrity_path.read_text(encoding="utf-8").strip()
    if integrity_text.startswith("wasm_sha256"):
        parsed = tomllib.loads(integrity_text)
        expected_sha = str(parsed.get("wasm_sha256", "")).strip()
        sidecar_perms = str(parsed.get("permissions_hash", "")).strip()
    else:
        expected_sha = integrity_text
        sidecar_perms = ""

    if not SHA256_RE.match(expected_sha) or expected_sha.lower() != actual_sha.lower():
        raise ValueError(
            f"Plugin '{name}' integrity wasm_sha256 mismatch: expected {expected_sha}, got {actual_sha}"
        )

    if require_permissions_hash:
        if not SHA256_RE.match(sidecar_perms):
            raise ValueError(f"Plugin '{name}' integrity sidecar missing valid permissions_hash: {integrity_path}")
        if sidecar_perms.lower() != expected_perms_hash.lower():
            raise ValueError(
                f"Plugin '{name}' permissions_hash mismatch: sidecar={sidecar_perms}, manifest={expected_perms_hash}"
            )


def _verify_registry_alignment(
    name: str,
    version: str,
    actual_sha: str,
    expected_perms_hash: str,
    pdir: Path,
    registry_by_name: dict[str, dict],
    trusted_hashes: set[str] | None,
) -> None:
    """Enforce 4-way alignment between WASM binary, sidecar/fallback files, trust pins, and registry."""
    reg_entry = registry_by_name.get(name)
    if reg_entry is None:
        raise ValueError(f"[SECURITY] Plugin '{name}' in plugin.toml missing from pluglists.json")

    reg_sha = str(reg_entry.get("sha256", "")).strip().lower()
    if not SHA256_RE.match(reg_sha) or reg_sha != actual_sha.lower():
        raise ValueError(
            f"[SECURITY] Signed registry hash mismatch for '{name}': "
            f"pluglists.json={reg_sha}, packaged={actual_sha}"
        )

    reg_perms = str(reg_entry.get("permissions_hash", "")).strip().lower()
    if not SHA256_RE.match(reg_perms) or reg_perms != expected_perms_hash.lower():
        raise ValueError(
            f"[SECURITY] Signed registry permissions_hash mismatch for '{name}': "
            f"pluglists.json={reg_perms}, manifest={expected_perms_hash}"
        )

    reg_ver = str(reg_entry.get("version", "")).strip()
    if reg_ver and reg_ver != version:
        raise ValueError(
            f"[SECURITY] Registry version mismatch for '{name}': pluglists.json={reg_ver}, plugin.toml={version}"
        )

    raw_fallback = pdir / name
    if not raw_fallback.is_file():
        raise FileNotFoundError(f"Plugin '{name}' missing extensionless fallback binary: {raw_fallback}")
    fallback_sha = sha256_file(raw_fallback)
    if fallback_sha.lower() != actual_sha.lower():
        raise ValueError(
            f"[SECURITY] Fallback binary '{raw_fallback.name}' digest mismatch: "
            f"fallback={fallback_sha}, versioned={actual_sha}"
        )

    if name in TRUSTED_BUILTIN_PLUGINS and trusted_hashes is not None:
        if actual_sha.lower() not in trusted_hashes:
            raise ValueError(
                f"[SECURITY] Trusted built-in '{name}' digest ({actual_sha}) mismatches pinned "
                f"TRUSTED_PLUGIN_HASHES ({sorted(trusted_hashes)}); runtime would downgrade to Untrusted and block host_exec"
            )


def verify_plugin_dir(
    plugins_dir: Path,
    root_dir: Path,
    os_name: str,
    pluglists_data: dict | None = None,
    trusted_hashes: set[str] | None = None,
    require_permissions_hash: bool = True,
) -> list[str]:
    """Verify every [[plugin]] in plugin.toml has valid hash, WASM payload, integrity, and pin parity."""
    manifest_path = plugins_dir / "plugin.toml"
    plugins = load_plugin_manifest(manifest_path)
    registry_by_name: dict[str, dict] = {}
    if pluglists_data is not None:
        registry_by_name = {
            str(item.get("name", "")): item
            for item in pluglists_data.get("plugins", [])
            if isinstance(item, dict) and item.get("name")
        }

    verified_names: list[str] = []
    for entry in plugins:
        name = entry["name"]
        version = entry["version"]
        pdir = plugins_dir / name
        if not pdir.is_dir():
            raise FileNotFoundError(f"Declared plugin '{name}' missing directory: {pdir}")

        hash_path = pdir / f"{name}.hash"
        if not hash_path.is_file():
            raise FileNotFoundError(f"Plugin '{name}' missing hash file: {hash_path}")
        hash_val = hash_path.read_text(encoding="utf-8").strip()
        if not HASH8_RE.match(hash_val):
            raise ValueError(f"Plugin '{name}' has invalid 8-char hash '{hash_val}' in {hash_path}")

        wasm_path = pdir / f"{name}.{hash_val}"
        if not wasm_path.is_file() or wasm_path.stat().st_size < 8:
            raise FileNotFoundError(f"Plugin '{name}' missing or empty WASM binary: {wasm_path}")
        with wasm_path.open("rb") as wf:
            magic = wf.read(4)
        if magic != WASM_MAGIC:
            raise ValueError(f"Plugin '{name}' binary {wasm_path} lacks WASM magic header")

        actual_sha = sha256_file(wasm_path)
        expected_perms_hash = compute_permissions_hash(entry)
        _verify_integrity_sidecar(
            name=name,
            integrity_path=pdir / f"{name}.integrity",
            actual_sha=actual_sha,
            expected_perms_hash=expected_perms_hash,
            require_permissions_hash=require_permissions_hash,
        )

        if pluglists_data is not None:
            _verify_registry_alignment(
                name=name,
                version=version,
                actual_sha=actual_sha,
                expected_perms_hash=expected_perms_hash,
                pdir=pdir,
                registry_by_name=registry_by_name,
                trusted_hashes=trusted_hashes,
            )

        if name == "pYTB-adblock":
            proxy_name = "proxy.exe" if os_name == "windows" else "proxy"
            proxy_path = root_dir / proxy_name
            if not proxy_path.is_file() or proxy_path.stat().st_size == 0:
                raise FileNotFoundError(f"Missing companion '{proxy_name}' alongside host binary: {proxy_path}")

            ext_manifest = pdir / "ext" / "manifest.json"
            if not ext_manifest.is_file():
                raise FileNotFoundError(f"pYTB-adblock missing browser extension manifest: {ext_manifest}")
            json.loads(ext_manifest.read_text(encoding="utf-8"))

            userscript = pdir / "pYTB-adblock.user.js"
            if not userscript.is_file() or userscript.stat().st_size == 0:
                raise FileNotFoundError(f"pYTB-adblock missing userscript: {userscript}")

        verified_names.append(name)

    return verified_names


def stage_release_tree(
    project_root: Path,
    os_name: str,
    arch: str,
    stage_dir: Path,
) -> Path:
    """Stage clean release layout from builder outputs and repository metadata."""
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    release_dir = resolve_release_dir(project_root, os_name, arch)
    host_src_name = f"plugxel-{arch}.exe" if os_name == "windows" else f"plugxel-{arch}"
    host_dst_name = "plugxel.exe" if os_name == "windows" else "plugxel"
    host_src = release_dir / host_src_name
    if not host_src.is_file():
        raise FileNotFoundError(f"Production host binary not found: {host_src}")
    shutil.copy2(host_src, stage_dir / host_dst_name)

    proxy_name = "proxy.exe" if os_name == "windows" else "proxy"
    proxy_src = release_dir / proxy_name
    if not proxy_src.is_file():
        raise FileNotFoundError(f"Companion proxy binary not found: {proxy_src}")
    shutil.copy2(proxy_src, stage_dir / proxy_name)

    plugins_src_root = project_root / "plugins"
    plugins_dst_root = stage_dir / "plugins"
    plugins_dst_root.mkdir(parents=True, exist_ok=True)

    manifest_src = plugins_src_root / "plugin.toml"
    plugins = load_plugin_manifest(manifest_src)
    shutil.copy2(manifest_src, plugins_dst_root / "plugin.toml")

    for entry in plugins:
        name = entry["name"]
        src_pdir = plugins_src_root / name
        dst_pdir = plugins_dst_root / name
        dst_pdir.mkdir(parents=True, exist_ok=True)

        hash_src = src_pdir / f"{name}.hash"
        if not hash_src.is_file():
            raise FileNotFoundError(f"Missing plugin hash file: {hash_src}")
        hash_val = hash_src.read_text(encoding="utf-8").strip()
        if not HASH8_RE.match(hash_val):
            raise ValueError(f"Invalid hash value '{hash_val}' in {hash_src}")

        shutil.copy2(hash_src, dst_pdir / hash_src.name)

        wasm_src = src_pdir / f"{name}.{hash_val}"
        if not wasm_src.is_file():
            raise FileNotFoundError(f"Missing compiled WASM binary: {wasm_src}")
        shutil.copy2(wasm_src, dst_pdir / wasm_src.name)

        integrity_src = src_pdir / f"{name}.integrity"
        if not integrity_src.is_file():
            raise FileNotFoundError(f"Missing integrity sidecar: {integrity_src}")
        shutil.copy2(integrity_src, dst_pdir / integrity_src.name)

        raw_name_src = src_pdir / name
        if raw_name_src.is_file():
            shutil.copy2(raw_name_src, dst_pdir / name)

        ext_src = src_pdir / "ext"
        if ext_src.is_dir():
            shutil.copytree(ext_src, dst_pdir / "ext")

        userscript_src = src_pdir / f"{name}.user.js"
        if userscript_src.is_file():
            shutil.copy2(userscript_src, dst_pdir / userscript_src.name)

    for rel_name in REQUIRED_ROOT_FILES:
        src_file = project_root / rel_name
        if not src_file.is_file():
            raise FileNotFoundError(f"Missing required root release file: {src_file}")
        shutil.copy2(src_file, stage_dir / rel_name)

    return stage_dir


def write_release_zip(stage_dir: Path, output_zip: Path, os_name: str) -> Path:
    """Create release ZIP archive preserving POSIX execute bits on executables."""
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    exec_names = {"plugxel", "proxy"} if os_name == "linux" else {"plugxel.exe", "proxy.exe"}

    with zipfile.ZipFile(output_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for item in sorted(stage_dir.rglob("*")):
            if not item.is_file():
                continue
            arcname = item.relative_to(stage_dir).as_posix()
            zinfo = zipfile.ZipInfo(arcname)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            # preserve unix executable bit for linux binaries across zip hosts
            mode = 0o100755 if (arcname in exec_names) else 0o100644
            zinfo.external_attr = mode << 16
            zf.writestr(zinfo, item.read_bytes())

    sha_path = output_zip.parent / f"{output_zip.name}.sha256"
    sha_hex = sha256_file(output_zip)
    sha_path.write_text(f"{sha_hex}  {output_zip.name}\n", encoding="utf-8")
    return output_zip


def safe_extract_zip(archive_path: Path, dest_dir: Path, os_name: str) -> None:
    """Safely extract archive after checking zip-slip paths and POSIX executable flags."""
    exec_names = {"plugxel", "proxy"} if os_name == "linux" else set()
    seen_execs: set[str] = set()

    with zipfile.ZipFile(archive_path, "r") as zf:
        for info in zf.infolist():
            member = info.filename
            if member.startswith("/") or member.startswith("\\") or ":" in member:
                raise ValueError(f"Unsafe absolute archive member path: {member}")
            parts = Path(member).parts
            if ".." in parts:
                raise ValueError(f"Path traversal member rejected: {member}")

            if member in exec_names:
                perm = (info.external_attr >> 16) & 0o777
                if (perm & 0o111) == 0:
                    raise ValueError(f"Linux binary '{member}' missing executable permission in ZIP (mode={oct(perm)})")
                seen_execs.add(member)

            target = (dest_dir / member).resolve()
            if dest_dir.resolve() not in target.parents and target != dest_dir.resolve():
                raise ValueError(f"Archive extraction escape detected: {member}")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src_f, target.open("wb") as dst_f:
                    shutil.copyfileobj(src_f, dst_f)
                if member in exec_names and detect_host_os() == "linux":
                    os.chmod(target, 0o755)

    missing_execs = exec_names - seen_execs
    if missing_execs:
        raise FileNotFoundError(f"Missing Linux executables from archive: {sorted(missing_execs)}")


def verify_production_binary(bin_path: Path) -> None:
    """Ensure packaged host binary exists, is non-empty, and omits headless/test markers."""
    if not bin_path.is_file() or bin_path.stat().st_size == 0:
        raise FileNotFoundError(f"Host binary missing or empty: {bin_path}")
    raw = bin_path.read_bytes()
    leaked = [marker for marker in FORBIDDEN_PROD_STRINGS if marker.encode("utf-8") in raw]
    if leaked:
        raise ValueError(f"Production binary {bin_path} leaked forbidden test symbols: {leaked}")


def smoke_test_proxy(proxy_path: Path) -> None:
    """Run read-only proxy status command inside isolated temporary data dir."""
    with tempfile.TemporaryDirectory() as tmp_data:
        env = {**os.environ, "PYTB_DATA_DIR": tmp_data}
        proc = subprocess.run(
            [str(proxy_path), "status"],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Companion proxy smoke test failed (exit={proc.returncode}): {proc.stdout}\n{proc.stderr}"
            )


def smoke_test_headless_runtime(headless_bin: Path, extracted_root: Path, os_name: str) -> None:
    """Boot headless runtime against extracted plugins/ and verify pTerm executes host commands cleanly."""
    if not headless_bin.is_file():
        raise FileNotFoundError(f"Headless test binary not found: {headless_bin}")

    import time

    smoke_token = "__PLUGXEL_PTERM_SMOKE_OK__"
    exec_cmd = f"/cmd echo {smoke_token}\n" if os_name == "windows" else f"/sh echo {smoke_token}\n"

    if os_name == "windows":
        sys_drive = os.environ.get("SystemDrive", "C:")
        if not sys_drive.endswith("\\"):
            sys_drive += "\\"
        plugxel_root = Path(sys_drive) / ".plugxel"
    else:
        tmp_home = Path(tempfile.mkdtemp(prefix="plugxel_smoke_home_"))
        plugxel_root = tmp_home / ".plugxel"

    plugins_target = plugxel_root / "plugins"
    data_target = plugxel_root / "data"
    backup_plugins = plugxel_root / "plugins_release_smoke_bak"
    backup_data = plugxel_root / "data_release_smoke_bak"

    try:
        plugxel_root.mkdir(parents=True, exist_ok=True)
        if os_name == "windows":
            if backup_plugins.exists():
                shutil.rmtree(backup_plugins)
            if backup_data.exists():
                shutil.rmtree(backup_data)
            if plugins_target.exists():
                shutil.move(plugins_target, backup_plugins)
            if data_target.exists():
                shutil.move(data_target, backup_data)

        shutil.copytree(extracted_root / "plugins", plugins_target)
        env = {**os.environ, "PLUGXEL_HEADLESS": "1", "PLUG_HEADLESS": "1"}
        if os_name != "windows":
            env["HOME"] = str(plugxel_root.parent)

        proc = subprocess.Popen(
            [str(headless_bin)],
            cwd=str(extracted_root),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            text=True,
            encoding="utf-8",
        )
        assert proc.stdin is not None
        proc.stdin.write(exec_cmd)
        proc.stdin.flush()
        time.sleep(1.2)
        proc.stdin.write("/plug*\n")
        proc.stdin.flush()
        time.sleep(0.8)
        proc.stdin.write("/e\n")
        proc.stdin.flush()
        stdout, stderr = proc.communicate(timeout=25)
        combined = f"{stdout}\n{stderr}"
        if proc.returncode != 0:
            raise RuntimeError(f"Headless runtime exited with code {proc.returncode}:\n{combined}")
        for err_marker in ("[SECURITY]", "Blocked execution", "Could not run pTerm", "[WASM] Failed to load", "before quarantine"):
            if err_marker in combined:
                raise RuntimeError(f"Headless runtime failed clean-room check ('{err_marker}'):\n{combined}")
        if smoke_token not in stdout:
            raise RuntimeError(f"pTerm failed to execute smoke command ({smoke_token} missing):\n{combined}")
    finally:
        if os_name == "windows":
            if plugins_target.exists():
                shutil.rmtree(plugins_target, ignore_errors=True)
            if data_target.exists():
                shutil.rmtree(data_target, ignore_errors=True)
            if backup_plugins.exists():
                shutil.move(backup_plugins, plugins_target)
            if backup_data.exists():
                shutil.move(backup_data, data_target)
        else:
            shutil.rmtree(plugxel_root.parent, ignore_errors=True)


def verify_release_artifact(
    target: Path,
    os_name: str,
    smoke_proxy: bool = True,
    smoke_headless: Path | None = None,
    pterm_hash_file: Path | None = None,
    minisign_pubkey: str | None = None,
    require_minisign: bool = False,
    require_permissions_hash: bool = True,
) -> list[str]:
    """Verify staged directory or ZIP archive for complete release & trust consistency."""
    trusted_hashes = load_trusted_hashes(pterm_hash_file)

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_root = Path(tmpdir)
        if target.is_file() and target.suffix.lower() == ".zip":
            safe_extract_zip(target, tmp_root, os_name)
            inspect_root = tmp_root
        elif target.is_dir():
            inspect_root = target
        else:
            raise FileNotFoundError(f"Release verify target must be a .zip file or directory: {target}")

        host_name = "plugxel.exe" if os_name == "windows" else "plugxel"
        verify_production_binary(inspect_root / host_name)

        for rel_name in REQUIRED_ROOT_FILES:
            p = inspect_root / rel_name
            if not p.is_file() or p.stat().st_size == 0:
                raise FileNotFoundError(f"Missing or empty release root file: {p}")

        pluglists = json.loads((inspect_root / "pluglists.json").read_text(encoding="utf-8"))
        if not isinstance(pluglists.get("plugins"), list) or not pluglists["plugins"]:
            raise ValueError("pluglists.json contains no plugins array")

        verify_minisign_registry(inspect_root, minisign_pubkey, require_minisign=require_minisign)

        verified_plugins = verify_plugin_dir(
            inspect_root / "plugins",
            inspect_root,
            os_name,
            pluglists_data=pluglists,
            trusted_hashes=trusted_hashes,
            require_permissions_hash=require_permissions_hash,
        )

        if smoke_proxy and os_name == detect_host_os():
            proxy_name = "proxy.exe" if os_name == "windows" else "proxy"
            smoke_test_proxy(inspect_root / proxy_name)

        if smoke_headless is not None and os_name == detect_host_os():
            smoke_test_headless_runtime(smoke_headless, inspect_root, os_name)

        return verified_plugins


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Package and verify Plugxel release distributions.")
    parser.add_argument(
        "--os",
        choices=("windows", "linux"),
        default=detect_host_os(),
        help="Target OS layout to stage and verify (default: host OS).",
    )
    parser.add_argument("--arch", default="x64", help="Target architecture (default: x64).")
    parser.add_argument(
        "--project-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Plugxel repository root path.",
    )
    parser.add_argument(
        "--stage-dir",
        type=Path,
        default=None,
        help="Staging directory (default: plug.cross/release/stage-<os>-<arch>).",
    )
    parser.add_argument(
        "--output-zip",
        type=Path,
        default=None,
        help="Output ZIP path (default: plug.cross/release/plugxel-<os>-<arch>.zip).",
    )
    parser.add_argument(
        "--verify",
        type=Path,
        default=None,
        help="Verify an existing ZIP archive or staged directory without re-staging.",
    )
    parser.add_argument(
        "--pterm-hash-file",
        type=Path,
        default=None,
        help="Override trusted plugin pin file (default: <project_root>/plug.app/rt/pterm_hash.txt).",
    )
    parser.add_argument(
        "--minisign-pubkey",
        default=None,
        help="Override Minisign public key (default: read REGISTRY_PUBKEY from check/mod.rs).",
    )
    parser.add_argument(
        "--require-minisign",
        action="store_true",
        help="Fail if minisign CLI is unavailable instead of warning.",
    )
    parser.add_argument(
        "--no-smoke-proxy",
        action="store_true",
        help="Skip live companion proxy status execution during verification.",
    )
    parser.add_argument(
        "--smoke-headless",
        type=Path,
        default=None,
        help="Optional headless test binary to boot inside extracted archive.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    os_name = args.os
    arch = args.arch
    project_root = args.project_root.resolve()
    pterm_hash_file = (
        args.pterm_hash_file.resolve()
        if args.pterm_hash_file
        else project_root / "plug.app" / "rt" / "pterm_hash.txt"
    )
    minisign_pubkey = args.minisign_pubkey or extract_registry_pubkey(project_root)

    if args.verify is not None:
        verified = verify_release_artifact(
            args.verify.resolve(),
            os_name=os_name,
            smoke_proxy=not args.no_smoke_proxy,
            smoke_headless=args.smoke_headless.resolve() if args.smoke_headless else None,
            pterm_hash_file=pterm_hash_file,
            minisign_pubkey=minisign_pubkey,
            require_minisign=args.require_minisign,
        )
        print(f"[OK] Verified release artifact ({os_name}/{arch}): plugins={verified}")
        return 0

    stage_dir = (
        args.stage_dir.resolve()
        if args.stage_dir
        else project_root / "plug.cross" / "release" / f"stage-{os_name}-{arch}"
    )
    output_zip = (
        args.output_zip.resolve()
        if args.output_zip
        else project_root / "plug.cross" / "release" / f"plugxel-{os_name}-{arch}.zip"
    )

    stage_release_tree(project_root, os_name=os_name, arch=arch, stage_dir=stage_dir)
    write_release_zip(stage_dir, output_zip=output_zip, os_name=os_name)
    verified = verify_release_artifact(
        output_zip,
        os_name=os_name,
        smoke_proxy=not args.no_smoke_proxy,
        smoke_headless=args.smoke_headless.resolve() if args.smoke_headless else None,
        pterm_hash_file=pterm_hash_file,
        minisign_pubkey=minisign_pubkey,
        require_minisign=args.require_minisign,
    )
    print(f"[OK] Packaged & verified {output_zip} ({output_zip.stat().st_size} bytes); plugins={verified}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
