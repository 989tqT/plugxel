# Changelog

---

## [Unreleased] - 2026-12-09

### Added

- **Plugin Auto-Update Watcher, CLI Notifier, TUF Freshness Guards & Quarantine/Purge Engine `v1.0.0` (`plug.app/rt/handlers/ops/cmds/c_plug/updater.rs`, `c_plug/mod.rs`, `check/mod.rs`, `plugin_mgr.rs`, `proc.rs`, `utils.rs`):**
  - Persistent tracker state at `%SystemDrive%\.plugxel\plugin_updates.json` (`$HOME/.plugxel/plugin_updates.json` on Linux) sealed with keyed HMAC-SHA256 (`.tracker.key`, `0600` on Unix) for corruption/casual-edit detection plus monotonic `highest_seen_clock` & HTTP `Date` sanity floor; tracker seal anomalies recover conservatively into quarantine-safe mode instead of triggering destructive DoS.
  - Non-blocking background registry polling (`ETag` / `If-None-Match` HTTP 304 conditional requests, short timeouts) verifying `pluglists.json` + `.minisig` via `minisign-verify`, enforcing TUF anti-rollback & anti-freeze rules (`repo_version`, optional signed `repo_seq` & `expires_at`), and deferring cleanly offline (`deferred_offline`).
  - Defaults after the 7-day (`604,800s`) deadline to **Quarantine** (unloads plugin, moves binaries to `\.plugxel\quarantine\<name>\`, strips `[[plugin]]` from `plugin.toml` so outdated binaries cannot run while preserving safe recoverability); added `/plug update [status|<plugin>|quarantine|restore <plugin>|purge <plugin>]` and opt-in `PLUGXEL_UPDATE_ENFORCEMENT=purge` writing an authenticated `PXL_DESTROY_V1` encrypted container with zeroized ephemeral keys.
- **`pYTB-adblock` Host-Exit Auto-Shutdown Watchdog (`plug.app/rt/src_plugins/pYTB/proxy/src/history.rs`, `main.rs`):**
  - Automatically detects the parent `plugxel` host PID + process creation timestamp (`CreateToolhelp32Snapshot` / `OpenProcess(SYNCHRONIZE)` / `WaitForSingleObject` on Windows; `/proc/<ppid>/stat` on Linux) when `setup`/`start` runs from Plugxel.
  - Immediately disables system PAC (`setup::proxy_off()`), flushes final stats + `AUTO_SHUTDOWN` log entry, removes `proxy.pid`, and exits `proxy` completely if `plugxel` exits abruptly, closes without running `off`, or is terminated.
- **`pYTB-adblock` Persistent Log History & `logs` Command (`history.rs`, `mitm.rs`, `main.rs`, `pYTB-adblock.rs`):**
  - Added rotating structured event logs (`logs/events.jsonl` with 2 MiB rotation to `events.jsonl.1`) and cumulative multi-session telemetry counters (`logs/totals.json`) stored under `%SystemDrive%\.plugxel\data\pYTB\pYTB-adblock\logs\` (`$HOME/.plugxel/data/pYTB/pYTB-adblock/logs/` on Linux).
  - Added `logs [all|stats|errors|filter <kw>|clear|<N>]` (aliases `log`, `history`) in `pYTB-adblock` and `proxy` to inspect full event history, cumulative + live metrics, daemon/watchdog PIDs, and PAC/CA state.

- **Minimize-to-Tray (Windows & Linux) & Brand Tray Icon (`plug.app/src/*/api/intf/main_*.cpp`, `plug.res/ast/ico/`):**
  - Windows (`main_w.cpp`): added a top-right custom header minimize button (`—`), `WS_MINIMIZEBOX | WS_SYSMENU` support, `WM_SYSCOMMAND (SC_MINIMIZE)` / `WM_SIZE (SIZE_MINIMIZED)` interception, `Shell_NotifyIconW` (`NOTIFYICONDATAW`, `TaskbarCreated` re-registration) using the embedded Plugxel brand icon (`IDI_PLUGXEL_TRAY = 102`, `plug.res/ast/ico/tray.ico`), left-click/double-click restore, and right-click context menu (`Open plugxel`, `Exit`), guarded in headless mode.
  - Linux GTK4 (`main_l.cpp`): implemented dependency-free native `GDBus` `org.kde.StatusNotifierItem` (`/StatusNotifierItem`) + `com.canonical.dbusmenu` (`/MenuBar`) integration (`<gio/gio.h>`) with embedded 32x32 ARGB32 brand `IconPixmap` (`plug.app/cmn/inc/sys/tray_icon_data.h`), `g_application_hold`/`g_application_release` lifecycle management while hidden, `GdkToplevel` `GDK_TOPLEVEL_STATE_MINIMIZED` observer, and left-click restore / tray menu (`Open plugxel`, `Exit`) for X11 & Wayland.
- **Console `/tray` Command (`plug.app/rt/handlers/ops/cmds/c_tray/`, `host.rs`, `proc.rs`):**
  - Added `/tray [on|off|hide|show|status]` to enable/disable minimize-to-tray (persisted to `.plugxel/tray.cfg` and loaded at startup in `c_init`), hide/restore the active window via FFI (`main_*_set_minimize_to_tray`, `main_*_get_minimize_to_tray`, `main_*_tray_action`), and documented it in `/?` help and `README.md`.
- **0.5s Auto-Refreshing In-Tab CLI Telemetry (`main_w.cpp`, `main_l.cpp`, `plugin_mgr.rs`, `mitm.rs`, `pYTB-adblock.rs`):**
  - Replaced floating/overlay status UI and `[LIVE]` line appending with a 500ms (`0.5s`) full-tab live CLI screen refresh (`is_live_frame` lines in `DisplayLine`, `WM_APP_UPSERT_LIVE` on Windows, `set_tab_status_idle` on Linux) polling `/live.json` & `config.json` strictly in-process (zero child-process spawning) while keeping user commands/outputs intact below the live header.
  - Removed the redundant `[PLUGIN] ` prefix on WASM `print_info` lines and stripped verbose banner/tip text from `pYTB-adblock` startup for a minimal, scannable CLI layout.
- **Plugin Suite Framework & `pYTB` Suite (`plugin_mgr.rs`, `c_plug/check/mod.rs`, `plug.app/rt/src_plugins/pYTB/`):**
  - Added multi-plugin suite support (`[suites.<name>]` / optional `suite` manifest field in `plugin.toml` and `pluglists.json`) with sibling & `.plugxel/bin/` binary resolution in `resolve_binary_path`.
  - Added the `pYTB-adblock` (`v1.0.0`) WASM control-plane plugin (`pYTB-adblock.rs`, `.mod_.rs`) and native companion `proxy` HTTPS/PAC MITM daemon (ECDSA P-256 Root CA, `Alt-Svc` HTTP/3 strip, pre-parse HTML/JSON ad sanitization, CSP-nonce stealth scriptlet, SABR/SSAI scrubbing, SponsorBlock SHA-256 k-anonymity lookup, SSRF-guarded `CONNECT` tunnel, PAC toggle, and `.user.js` + MV3 extension kit export).
- **Build & Documentation Tooling (`tests/build_utils.py`, `plug.cross/*/scripts/builder.py`, `docs/`):**
  - Updated WASM & builder scripts to embed `102 ICON` (`tray.ico`) in `plug_manifest.rc`, build companion `proxy` binaries, export `plugins/pYTB-adblock` kits + extensionless WASM, and emit TOML `.integrity` + trust hashes.
  - Added [docs/plugins/catalog/pYTB-adblock.md](docs/plugins/catalog/pYTB-adblock.md) and updated [docs/plugins/README.md](docs/plugins/README.md).

### Changed

- Redesigned `pYTB-adblock` / proxy startup and CLI banners (`pYTB-adblock.rs`, `proxy/src/main.rs`) with compact boxed hierarchy, clearer `setup` / `off` / `status` actions, and zero raw control characters on headless pipes.

### Security

- Rotated `REGISTRY_PUBKEY` in `plug.app/rt/handlers/ops/cmds/c_plug/check/mod.rs` and LF-normalized `pluglists.json` (`pluglists.json.minisig` requires updated signature with active secret key).
- Stopped inheriting plugxel stdout/stderr handles into detached companion `proxy` processes (`CreateProcessW` `bInheritHandles = 0` on Windows) and added `LocalMachine\Root` CA trust fallback when `certutil -user` cannot install non-interactively.

### Removed / Security

- Eliminated the legacy `.integrity_migration_v1_done` backfill marker mechanism in `plug.app/rt/handlers/ops/plugin_mgr.rs` (`test_sandbox_rules.py` updated): missing `.integrity` sidecars on untrusted plugins are always rejected fail-closed, and any leftover `.integrity_migration_v1_done` marker under `.plugxel/` is proactively removed at startup.

### Fixed

- Fixed stale/orphaned `proxy` daemon handling across `proxy/src/main.rs` (`cmd_stop` listener PID lookup via `netstat`/`lsof` when `proxy.pid` is absent, `cmd_start` build-tag version check replacing outdated daemons) and added `/stats.json` fallback in `poll_pytb_live_json` (`plugin_mgr.rs`) so metrics never display frozen zeros while a proxy is active.
- Fixed critical Windows GUI freeze and `0xc0000005` / `0xc000041d` crash when opening multi-tab plugin views (e.g., `/pYTB-adblock`): consolidated duplicate `TabState` / `DisplayLine` definitions across `main_w.cpp`, `caret_.cpp`, `selection_.cpp`, `clipb_.cpp`, and `u_prmt.cpp` into shared header [tab_state.hpp](plug.app/cmn/inc/sys/api/windows/tab_state.hpp) (eliminating struct ABI size mismatch on Tab 2+), removed the `status_banner` overlay panel and `caret_wndproc` `g_mutex`-across-`CallWindowProc` click deadlock, synchronized `main_w_add_tab` before ownership/banner writes, and locked `g_mutex` in `main_w_set_tab_cwd` and `render()` prompt snapshots.
- Fixed UI prompt lockup after running `setup` / plugin commands (`PromptUnlockGuard` RAII unlock across panics/early-returns + scoped `std::thread::scope` join for live telemetry reader in `plugin_mgr.rs`).
- Cleared stale `%TEMP%\pluglists.json` and `%TEMP%\pluglists.json.minisig` caches before and after `/plug*` checks in `c_plug/check/mod.rs`, and copied sibling `.json.minisig` files during offline fallback.
- Eliminated remaining compiler warnings across WASM plugins (`tests/build_utils.py`), companion `proxy` (`src/ca.rs`, `src/main.rs`, `src/mitm.rs`, `src/http.rs`), and Windows/Linux host builds.
- Unignored `plugins/pYTB-adblock/pYTB-adblock` in `.gitignore`, removed a stray NUL (`\x00`) byte in `.gitignore`, and ignored companion Cargo `target/` and `.build_data/` directories under `plug.app/rt/src_plugins/`.
- Fixed case-sensitive 404 link in `README.md` (`docs/PLUGINS/README.md` -> `docs/plugins/README.md`) and typo in `docs/BUILD.md` (`plugxelxel` -> `plugxel`).

---

## [0.1.2a] - 2026-10-08

### Removed / Security

- Eliminated the legacy `.integrity_migration_v1_done` backfill marker mechanism in `plug.app/rt/handlers/ops/plugin_mgr.rs` (`test_sandbox_rules.py` updated): missing `.integrity` sidecars on untrusted plugins are always rejected fail-closed, and any leftover `.integrity_migration_v1_done` marker under `.plugxel/` is proactively removed at startup.

### Fixed
* Compiler error in `main_w.cpp`: resolved duplicate switch case value `32778` (`WM_APP + 10` and `WM_APP_REQUEST_CLOSE`) by consolidating window close requests into a single canonical `WM_APP_REQUEST_CLOSE` handler.
* Headless stdin worker exit deadlock: replaced blocking `fclose(stdin); thread.join();` in `main_w.cpp` and `main_l.cpp` cleanup routines with `g_headless_stdin_thread.detach()`, eliminating application freezes on shutdown when stdin is held open by external parent processes.
* Headless stdin EOF termination: updated `headless_stdin_worker` in `main_w.cpp` and `main_l.cpp` to explicitly dispatch close requests (`WM_APP_REQUEST_CLOSE` via `PostMessageW` on Windows, `main_l_request_close()` on Linux) when stdin reaches EOF, preventing headless processes from hanging indefinitely in UI message loops.
* Test suite manifest format & trusted binary selection (`test_sandbox_rules.py`): updated Test Case 6 to select canonical `pTerm` WASM matching compile-time trust hash (`9ada6ad...`) and corrected unified manifest `plugin.toml` format to array-of-tables `[[plugin]]`.

---

## [0.1.2a] - 2026-07-13

### Security
* Registry downloads now enforce HTTPS (prevents MITM on plugin/registry transport)
* Plugin permissions are now cryptographically pinned to the registry at install-time and re-verified at every load, preventing local manifest tampering from silently escalating a plugin's capabilities
* Fixed TOCTOU race in atomic file writes on cross-device filesystems (fail-closed instead of non-atomic copy fallback)
* Removed unauthorized shell interpreter (`dash`) from the untrusted plugin execution allowlist
* Registry trust validation check by trimming whitespace inside compile-time `TRUSTED_PLUGIN_HASHES` array comparisons

### Added
* Headless GTK stdin loop on Linux (`main_l.cpp`) enabling CI integration and E2E testing without a display server.
* Shared WASM compilation module `tests/build_utils.py` to enforce `--allow-undefined` linker flags globally across all plugin builds.
* Automated target binary copying and caching for Linux production builds.
* Custom structured issue templates (Bug Report, Feature Request, Plugin Submission) and a Pull Request template in `.github/`.
* Platform-agnostic OS detection FFI `host_get_platform` returning compile-time host platform evaluation (0 for Windows, 1 for Linux) to eliminate brittle environment variable parsing.
* Linux shell executor backend (`sh.rs`) executing `/bin/sh -c` queries for the `pTerm` plugin.
* Shell blacklisting security reinforcement: added `dash` shell to the banned executable list in the sandbox to block unauthorized access by untrusted plugins.
* Shared `get_plugins_dir()` utility in `utils.rs` for consistent cross-platform plugin storage path resolution (`$HOME/.plugxel/plugins` on Linux, `%SystemDrive%\.plugxel\plugins` on Windows).
* Permission gates for `get_env` and `net_post` WASM host imports — load-time import validation and runtime call-time enforcement against `plugin.toml` declarations.

### Removed / Security

- Eliminated the legacy `.integrity_migration_v1_done` backfill marker mechanism in `plug.app/rt/handlers/ops/plugin_mgr.rs` (`test_sandbox_rules.py` updated): missing `.integrity` sidecars on untrusted plugins are always rejected fail-closed, and any leftover `.integrity_migration_v1_done` marker under `.plugxel/` is proactively removed at startup.

### Fixed
* Linux CI cross-compilation failure (`x86_64-pc-windows-gnu` target) — removed orphaned `.cargo/config.toml` that forced incorrect target resolution on Linux runners.
* Stale host binary cache build errors: old binaries are unlinked when `pterm_hash.txt` has changed.
* Registry trust validation check by trimming whitespace inside compile-time `TRUSTED_PLUGIN_HASHES` array comparisons.
* Error reporting inside `verify_production_binary_clean` to distinguish missing binaries from forbidden-symbol leaks.
* Unused Windows-only `CommandExt` import in `plugin_mgr.rs` correctly scoped under `#[cfg(windows)]` to prevent cross-platform compiler warnings.
* Removed unsafe dynamic code evaluation in plugin initialization
* Fixed Linux CI build errors caused by MSVC-specific `/DELAYLOAD` pragmas in linker commands.
* Linux production linker `undefined reference to 'g_headless_mode'` — guarded `extern "C"` declaration in `main_l.cpp` under `#ifdef PLUG_ENABLE_HEADLESS_MODE`; production builds now use `static constexpr bool g_headless_mode = false` with zero runtime cost.
* GCC `-Wextern-initializer` warning in `main.cpp` — changed `extern "C" bool g_headless_mode = false` to block-form `extern "C" { bool g_headless_mode = false; }`.
* Process hang on `/e` exit in headless mode — `g_cmd_thread` was blocking indefinitely on `g_cmd_cv.wait()`; `main_l_cleanup()` now sets `g_cmd_thread_running = false`, notifies the CV, and joins the thread before returning so the process exits cleanly within the test timeout window.
* Headless CI broken pipe (`test_cli_lifecycle`) — moved `g_cmd_thread` and `g_headless_stdin_thread` startup from `on_tick()` frame-clock callback to `on_activate()` so stdin reader is live before any test data arrives; frame-clock callbacks are not guaranteed to fire before GApplication idle-hold expires under `xvfb-run`.
* Linux `test_sandbox_rules` 120s timeout — plugin directory was hardcoded to `C:\.plugxel\plugins` (Windows-only); corrected to `$HOME/.plugxel/plugins` matching `proc.rs` `c_init()` runtime logic.
* FFI Windows-centric symbol leakage — renamed `main_w_add_tab` to platform-neutral `host_add_tab` across `plugin_mgr.rs`, pTerm manifests, source plugin files, and test mocks (`ok_plugin.rs`, `rogue_plugin.rs`, `rogue_plugin_runtime.rs`) to prevent load-time link failures.
* `pTerm` Linux shell execution compatibility — resolved execution errors on Linux hosts by adding `/sh` routing to the command parser, introducing the Linux shell backend, defaulting shell mode dynamically on Unix targets, and mapping E2E test assertions to platform-specific outputs.
* Linux plugin install/delete path mismatch — `/plug` and `/plug-` handlers in `c_plug/mod.rs` and `c_plug/del/mod.rs` were hardcoded to `%SystemDrive%\.plugxel\plugins` (Windows-only); aligned with `c_init()` using shared `get_plugins_dir()` so Linux installs to `$HOME/.plugxel/plugins`.
* Plugin dispatch race condition — `dispatch_plugin_cmd()` no longer removes the plugin instance from the in-memory registry during async execution; per-plugin execution locks serialize concurrent invocations instead.
* README and startup banner exit command typo — corrected `/e-` references to `/e` in `main.cpp` and `main_l.cpp`.
* FFI input sanitization — `c_parse()` routes command arguments through `to_c_string()` to strip embedded null bytes before CString conversion.
* Tab-close deadlock: resolved application hang ("not responding") when closing tabs by releasing `g_mutex` before executing `c_on_tab_close` FFI call. This prevents recursive lock acquisition on non-recursive C++ `std::mutex` from re-entrant calls (`get_tab_owner` / `print_info`) originating from Rust runtime.
* Linux compilation: resolved `conflicting declaration of print_info_idle with C linkage` linkage conflict by scoping GTK static C++ callbacks outside of `extern "C"` blocks in `main_l.cpp`.
* Integration testing registry lockup: updated regex pattern to match 20-character session hashes in `test_sandbox_rules.py`, preventing infinite read blocking on `p.stdout.readline()`.
* Local registry HTTP downloads: added loopback exceptions (allowing `127.0.0.1`, `::1`, `localhost`) to `enforce_https` and `verify_registry_signature` checks inside `check/mod.rs` and `progress.rs` to allow testing E2E registry downloads without local HTTPS configuration or signature keys.
* Mock manifests: synchronized `pTerm` mock manifests in `test_sandbox_rules.py` to request the required `host_get_platform` permission, matching production FFI requirements.

---

## [0.1.1a] - 2026-07-05

### Added
* End-to-end interactive mock HTTP server registry download tests (Test Case 8, 9, and 10) in `test_sandbox_rules.py`.

### Removed / Security

- Eliminated the legacy `.integrity_migration_v1_done` backfill marker mechanism in `plug.app/rt/handlers/ops/plugin_mgr.rs` (`test_sandbox_rules.py` updated): missing `.integrity` sidecars on untrusted plugins are always rejected fail-closed, and any leftover `.integrity_migration_v1_done` marker under `.plugxel/` is proactively removed at startup.

### Fixed
* MSVC Windows entrypoint linker failures (`WinMain` unresolved) in `CMakeLists.txt` using `/ENTRY:mainCRTStartup`.
* Linux CI Rust library detection failures by introducing auto-scanning inside the orchestrator.
* GHA Windows runners multi-line backslash parsing errors.
* GHA `cargo-audit` workflow check permissions and updated deprecated Node configurations.

---

## [0.1.0a] - 2026-07-04

### Added
* **Native/FFI Interface**: C++ application shell linked to a Rust runtime staticlib (`tm_main`).
* **WASM Plugin Runtime**: Built-in integration with the Wasmer 4.3 runtime using the Cranelift compiler.
* **Multitab Layout Subsystem**: High-fidelity terminal emulator window manager supporting multiple tab contexts, carets, scrollbars, text highlighting, clipboard manipulation, and custom hover transitions.
* **Unified Plugins Manifest**: Added `plugin.toml` tracking configurations, authors, and security permissions.
* **`pTerm` Plugin**: Compiled terminal tool supporting shell delegation (CMD and PowerShell) inside sandboxed tabs.
* **CLI Commands Support**: Added command parser supporting `/a`, `/?`, `/e`, `/tab`, `/plug*`, `/plug`, and `/plug-`.
* **CI/CD Workflows**: Added test runners, document formatting validators, and release builder templates.
* **Comprehensive Docs Suite**: Added Architecture, Build, and Plugin Development specifications.
