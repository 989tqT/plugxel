# pYTB-adblock (pYTB Suite)

`pYTB-adblock` (`v1.0.0`) is the first official plugin in the **`pYTB`** YouTube plugin suite. It pairs a Wasmer WASM control-plane module (`plug.app/rt/src_plugins/pYTB/pYTB-adblock.rs`) with a native Rust companion HTTPS/PAC MITM daemon (`plug.app/rt/src_plugins/pYTB/proxy/` -> `proxy.exe` / `proxy`), stealth `MAIN`-world JS instrumentation, SponsorBlock integration, and an exportable Userscript + MV3 WebExtension kit for Chromium-family and Firefox browsers.

---

## 1. Specifications

- **Suite**: `pYTB` (declared in `plugin.toml` under `[suites.pYTB]` and `pluglists.json` under `"suites"."pYTB"`).
- **Plugin ID / Invocation**: `pYTB-adblock` (invoked via `/pYTB-adblock` or direct input inside a `pYTB-adblock`-owned tab).
- **Version**: `1.0.0`.
- **Required Permissions**:
  - `host_exec` — spawns the companion `proxy` executable.
  - `host_add_tab` — spawns a dedicated `pYTB-adblock` UI tab.
  - `host_set_tab_owner` — declares tab ownership management.
  - `host_get_tab_label` — inspects active tab labels.
  - `host_get_platform` — selects `"proxy.exe"` (Windows) vs `"proxy"` (Linux).
  - `fs_scoped` — writes command breadcrumbs to `/data/pYTB_adblock_last_cmd.log` inside the plugin's WASI `/data` preopen.
- **Trust Tier**: Pinned via compile-time `TRUSTED_PLUGIN_HASHES` (`plug.app/rt/pYTB_adblock_hash.txt`).
- **Persistent State Directory**: `%SystemDrive%\.plugxel\data\pYTB\pYTB-adblock\` on Windows or `$HOME/.plugxel/data/pYTB/pYTB-adblock/` on Linux (overridable via `PYTB_DATA_DIR`), storing `config.json`, `proxy.pid`, `host_watch.txt`, `logs/events.jsonl`, `logs/totals.json`, `ca/root.crt`, `ca/root.key`, and exported browser `kit/` files.
- **Auto-Shutdown Watchdog**: When `setup` or `start` runs under Plugxel, `proxy` records the host `plugxel` PID + creation time (`WaitForSingleObject` on Windows, `/proc/<pid>/stat` on Linux) and automatically disables OS PAC + flushes final telemetry + exits completely if Plugxel closes without running `off`.

---

## 2. Layered Blocking Architecture

```text
[Browser: Chrome / Edge / Brave / Opera / Firefox]
   │
   ├─► PAC Scope (http://127.0.0.1:8787/proxy.pac)
   │      Routes only YouTube/ad hosts through local proxy;
   │      all non-YouTube traffic goes DIRECT.
   │
   ▼
[Companion Rust `proxy` Daemon (`plug.app/rt/src_plugins/pYTB/proxy`)]
   │  1. Strips HTTP/3 `Alt-Svc` headers so QUIC/H3 falls back to HTTP/1.1 TLS MITM
   │  2. Rewrites `var ytInitialPlayerResponse` & `var ytInitialData` inside HTML pre-parse
   │  3. Injects CSP-nonce-preserving `<script>` (`window.__pYTB_CONFIG__` + core runtime)
   │  4. Strips ad trees (`adPlacements`, `playerAds`, `adSlots`, promo/mastheads, ...)
   │     across `youtubei/v1/{player,next,browse,search,get_watch}` JSON (respects whitelist)
   │  5. Neutralizes doubleclick/googlesyndication/`/api/stats/ads` decoy telemetry probes
   │  6. Enforces SSRF guards on HTTP `CONNECT` targets
   │
   ▼
[Stealth `MAIN`-World JS + MV3 WebExtension / `.user.js` Kit]
   - `Function.prototype.toString` masking, hook wrappers, & anti-enforcement dialog removal
   - SABR/SSAI honeypot-safe ad segment skipping (live stream safe)
   - SponsorBlock SHA-256 4-hex prefix k-anonymity lookup (`https://sponsor.ajay.app`)
   - Exported browser kit (`plugins/pYTB-adblock/pYTB-adblock.user.js` + `plugins/pYTB-adblock/ext/`)
```

---

## 3. Tab Commands (`/pYTB-adblock`)

Typing `/pYTB-adblock` opens a dedicated `pYTB-adblock` tab. Subsequent commands entered inside that tab do **not** need a `/` prefix:

| Command | Action |
|---|---|
| `setup` / `on` | Installs local Root CA (`Plugxel pYTB Local Root CA`), starts detached `proxy` daemon on `127.0.0.1:8787`, exports kit, and enables YouTube-scoped OS PAC proxy. |
| `off` | Disables OS PAC proxy settings and stops the `proxy` daemon cleanly. |
| `status` / `stats` | Shows daemon state, CA trust verification, PAC state, SponsorBlock/mitigation toggles, channel whitelist, and live counters. |
| `logs [all\|stats\|errors\|filter <kw>\|clear\|<N>]` | Shows full persistent event logs, cumulative & live metrics, host watchdog status, and storage paths under `\.plugxel\data\pYTB\pYTB-adblock\logs\`. |
| `doctor` | Runs `status`, detects installed browsers (Chrome, Edge, Brave, Firefox, Opera), and prints local PAC / CA / Userscript / MV3 URLs and paths. |
| `ca <install\|uninstall\|status>` | Manages the local ECDSA P-256 Root CA in Windows `CurrentUser\Root` (+ Firefox `ImportEnterpriseRoots` HKCU policy) or Linux CA/NSS guidance. |
| `proxy <on\|off>` | Toggles YouTube-scoped OS PAC (`http://127.0.0.1:8787/proxy.pac`). |
| `mode <wire+js\|hybrid\|userscript\|embed>` | Switches adblocking strategy. |
| `sb <on\|off\|cats c1,c2>` | Toggles SponsorBlock or sets active categories (`sponsor,selfpromo,intro,outro,...`). |
| `sabr <on\|off>` / `spoof <on\|off>` / `embed <on\|off>` | Toggles SABR/SSAI scrubbing, decoy ad-telemetry spoofing, or locked-player embed fallback. |
| `whitelist <add\|del> <channel>` | Adds or removes creator channel handles/names/IDs from ad stripping. |
| `config` | Prints live `config.json`. |
| `export [dir]` | Exports `pYTB-adblock.user.js` and the MV3 `ext/` folder to `dir` (default: data `kit/` directory). |
| `start` / `stop` / `restart` | Controls the detached background `proxy` daemon directly. |
| `help` / `?` | Prints the inline command summary banner. |

---

## 4. `proxy` Local HTTP Bridge Endpoints

When running (`127.0.0.1:<proxy_port>`, default `8787`), `proxy` serves local helper endpoints:

- `/proxy.pac` — PAC script routing YouTube/ad hosts to `PROXY 127.0.0.1:<port>; DIRECT` and all other hosts `DIRECT`
- `/ca.crt` — PEM-encoded `Plugxel pYTB Local Root CA` certificate
- `/pYTB-adblock.user.js` — Standalone stealth Userscript configured from live `config.json`
- `/config.json` — Active JSON configuration consumed by the MV3 background service worker
- `/stats.json` / `/health` — JSON counters (`ads_stripped`, `sponsor_skipped`, etc.)
- `/live.json` — Combined live engine state and real-time counters displayed exclusively in the `pYTB-adblock` Plugxel tab HUD
- `/stats/bump` (`POST`) — Telemetry increment endpoint from `MAIN` world (`sendBeacon`) or the MV3 isolated bridge
