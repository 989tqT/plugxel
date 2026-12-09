// plugxel control plane plugin for cross browser youtube adblocking

#[path = ".mod_.rs"]
mod bridge;

static mut TAB_INITIALIZED: bool = false;

fn print_banner() {
    bridge::print_info("Commands:");
    bridge::print_info("  setup | off | start | stop | restart");
    bridge::print_info("  status | doctor | config | logs | help");
    bridge::print_info("  logs [all|stats|errors|filter <kw>|clear|<N>]");
    bridge::print_info("  ca <install|uninstall|status> | proxy <on|off>");
    bridge::print_info("  mode <wire+js|hybrid|userscript|embed>");
    bridge::print_info("  sb <on|off|cats c1,c2> | whitelist <add|del> <ch>");
    bridge::print_info("  sabr <on|off> | spoof <on|off> | embed <on|off>");
    bridge::print_info("  export [dir]");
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
        "status" | "stats" | "live" => bridge::exec_proxy(&["status"]),
        "logs" | "log" | "history" => {
            let sub = tokens.get(1).copied().unwrap_or("tail");
            if sub == "filter" {
                if let Some(&q) = tokens.get(2) {
                    if bridge::is_safe_token(q) {
                        bridge::exec_proxy(&["logs", "filter", q]);
                    } else {
                        bridge::print_error("Invalid filter keyword.");
                    }
                } else {
                    bridge::print_error("Usage: logs filter <keyword>");
                }
            } else if bridge::is_safe_token(sub) {
                bridge::exec_proxy(&["logs", sub]);
            } else {
                bridge::print_error("Usage: logs [all|stats|errors|filter <keyword>|clear|<N>]");
            }
        }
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
        "sabr" | "spoof" | "embed" => {
            let flag = tokens.get(1).copied().unwrap_or("");
            if flag == "on" || flag == "off" {
                bridge::exec_proxy(&["config", cmd.as_str(), flag]);
            } else {
                bridge::print_error(&format!("Usage: {} <on|off>", cmd));
            }
        }
        "badge" => {
            bridge::print_info("[pYTB] On-page YouTube badge removed; live telemetry runs in this tab.");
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
        if args.is_empty() {
            return;
        }
    }

    dispatch_subcommand(&args);
}
