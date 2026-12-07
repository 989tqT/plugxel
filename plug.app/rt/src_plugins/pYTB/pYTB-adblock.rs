// plugxel control plane plugin for cross browser youtube adblocking

#[path = ".mod_.rs"]
mod bridge;

static mut TAB_INITIALIZED: bool = false;

fn print_banner() {
    bridge::print_info("+-------------------------------------------------------------------+");
    bridge::print_info("|  pYTB-adblock v1.0.0 :: Wire MITM + Stealth JS + SponsorBlock     |");
    bridge::print_info("+-------------------------------------------------------------------+");
    bridge::print_info("|  Engine Layers:                                                   |");
    bridge::print_info("|   1. Rust HTTPS/PAC Proxy  (Alt-Svc strip, pre-parse JSON/HTML)   |");
    bridge::print_info("|   2. Stealth MAIN Scriptlet (toString mask, decoy-probe shield)   |");
    bridge::print_info("|   3. SABR/SSAI Guard       (honeypot-safe skip, live-safe scrub)  |");
    bridge::print_info("|   4. SponsorBlock          (SHA-256 4-hex k-anonymity API)        |");
    bridge::print_info("+-------------------------------------------------------------------+");
    bridge::print_info("Type commands directly inside this tab (no '/' prefix required):");
    bridge::print_info("  setup                 One-step CA install + start proxy + PAC on");
    bridge::print_info("  off                   Disable system PAC + stop proxy cleanly");
    bridge::print_info("  status | doctor       Inspect daemon, CA trust, PAC & browsers");
    bridge::print_info("  ca <install|uninstall|status>   Manage local Root CA store");
    bridge::print_info("  proxy <on|off>                  Toggle YouTube-scoped PAC proxy");
    bridge::print_info("  mode <wire+js|hybrid|userscript|embed>  Set adblock strategy");
    bridge::print_info("  sb <on|off|cats c1,c2>          Configure SponsorBlock");
    bridge::print_info("  sabr <on|off> | spoof <on|off> | embed <on|off> | badge <on|off>");
    bridge::print_info("  whitelist <add|del> <channel>   Manage channel allowlist");
    bridge::print_info("  export [dir]          Write MV3 ext + .user.js browser kit");
    bridge::print_info("  start | stop | restart | help");
}

fn dispatch_subcommand(raw: &str) {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    if tokens.is_empty() {
        bridge::exec_proxy(&["status"]);
        return;
    }

    bridge::record_scoped_breadcrumb(raw);

    let cmd = tokens[0].to_ascii_lowercase();
    match cmd.as_str() {
        "help" | "?" => print_banner(),
        "open" | "banner" => {
            bridge::open_plugin_tab();
            print_banner();
            bridge::exec_proxy(&["status"]);
        }
        "setup" | "on" => {
            bridge::print_info("[pYTB] Running automated Root CA + MITM + PAC setup...");
            bridge::exec_proxy(&["setup"]);
        }
        "off" => {
            bridge::print_info("[pYTB] Disabling PAC and stopping proxy daemon...");
            bridge::exec_proxy(&["off"]);
        }
        "start" => bridge::exec_proxy(&["start"]),
        "stop" => bridge::exec_proxy(&["stop"]),
        "restart" => bridge::exec_proxy(&["restart"]),
        "status" | "stats" => bridge::exec_proxy(&["status"]),
        "doctor" => bridge::exec_proxy(&["doctor"]),
        "ca" => {
            let sub = tokens.get(1).copied().unwrap_or("status");
            match sub {
                "install" => bridge::exec_proxy(&["ca-install"]),
                "uninstall" | "remove" => bridge::exec_proxy(&["ca-uninstall"]),
                "status" => bridge::exec_proxy(&["ca-status"]),
                _ => bridge::print_error("Usage: ca <install|uninstall|status>"),
            }
        }
        "proxy" | "pac" => {
            let sub = tokens.get(1).copied().unwrap_or("");
            match sub {
                "on" | "enable" => bridge::exec_proxy(&["proxy-on"]),
                "off" | "disable" => bridge::exec_proxy(&["proxy-off"]),
                _ => bridge::print_error("Usage: proxy <on|off>"),
            }
        }
        "mode" => {
            if let Some(&val) = tokens.get(1) {
                if bridge::is_safe_token(val) {
                    bridge::exec_proxy(&["config", "mode", val]);
                } else {
                    bridge::print_error("Invalid mode token.");
                }
            } else {
                bridge::print_error("Usage: mode <wire+js|hybrid|userscript|embed>");
            }
        }
        "sb" | "sponsorblock" => {
            let sub = tokens.get(1).copied().unwrap_or("");
            match sub {
                "on" | "off" => bridge::exec_proxy(&["config", "sb", sub]),
                "cats" => {
                    if let Some(&cats) = tokens.get(2) {
                        if bridge::is_safe_token(cats) {
                            bridge::exec_proxy(&["config", "sb", "cats", cats]);
                        } else {
                            bridge::print_error("Invalid categories list.");
                        }
                    } else {
                        bridge::print_error("Usage: sb cats sponsor,selfpromo,intro,outro");
                    }
                }
                _ => bridge::print_error("Usage: sb <on|off|cats c1,c2>"),
            }
        }
        "sabr" | "spoof" | "embed" | "badge" => {
            let flag = tokens.get(1).copied().unwrap_or("");
            if flag == "on" || flag == "off" {
                bridge::exec_proxy(&["config", cmd.as_str(), flag]);
            } else {
                bridge::print_error(&format!("Usage: {} <on|off>", cmd));
            }
        }
        "whitelist" => {
            let sub = tokens.get(1).copied().unwrap_or("");
            let ch = tokens.get(2).copied().unwrap_or("");
            match sub {
                "add" if bridge::is_safe_token(ch) => {
                    bridge::exec_proxy(&["config", "whitelist-add", ch]);
                }
                "del" | "rm" if bridge::is_safe_token(ch) => {
                    bridge::exec_proxy(&["config", "whitelist-del", ch]);
                }
                _ => bridge::print_error("Usage: whitelist <add|del> <channel_handle_or_id>"),
            }
        }
        "config" => {
            bridge::exec_proxy(&["config", "show"]);
        }
        "export" | "kit" => {
            if let Some(&dir) = tokens.get(1) {
                bridge::exec_proxy(&["export-kit", dir]);
            } else {
                bridge::exec_proxy(&["export-kit"]);
            }
        }
        _ => {
            bridge::print_error(&format!("Unknown pYTB-adblock command: '{}'. Type 'help'.", cmd));
        }
    }
}

#[no_mangle]
pub extern "C" fn run() {
    let args = bridge::get_args();
    let initialized = unsafe { TAB_INITIALIZED };

    if args.is_empty() || !initialized {
        unsafe { TAB_INITIALIZED = true };
        bridge::open_plugin_tab();
        print_banner();
        if args.is_empty() {
            bridge::exec_proxy(&["status"]);
            return;
        }
    }

    dispatch_subcommand(&args);
}
