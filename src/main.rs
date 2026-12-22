//! check_nwc_health - monitoring plugin for network components.
//! Port of the perl plugin by Gerhard Lausser, ConSol Software GmbH.
mod devices;
mod item;
mod mib;
mod modes;
mod opts;
mod plugin;
mod re;
mod snmp;
mod snmpglue;
mod tc;
mod value;

use opts::{Opts, Outcome};
use plugin::{md5_hex, out, Cx, CRITICAL};
use std::io::{IsTerminal, Read, Write};
use std::os::unix::ffi::OsStringExt;

pub const NAME: &str = "check_nwc_health";
/// Release of the original which this port follows.
const UPSTREAM: &str = "12.18";

fn version() -> String {
    format!("{NAME} $Revision: {UPSTREAM} $ [http://labs.consol.de/nagios/check_nwc_health]\n")
}

fn help() -> String {
    format!("{}{}", version(), include_str!("../data/help.txt"))
}

fn quit(text: &str, code: i32) -> ! {
    out(text);
    let _ = std::io::stdout().flush();
    std::process::exit(code)
}

fn stdin() -> String {
    let mut b = vec![];
    let _ = std::io::stdin().read_to_end(&mut b);
    let s: String = b.iter().map(|b| *b as char).collect();
    s.split_inclusive('\n').next().unwrap_or("").trim_end_matches('\n').to_string()
}

/// Modes which don't need a device
fn tools(o: &Opts) {
    match o.get("mode").unwrap_or("") {
        "encode" => {
            let enc = |c: char| if c.is_ascii_alphanumeric() { c.to_string() } else { format!("%{:02X}", c as u32) };
            quit(&format!("{}\n", stdin().chars().map(enc).collect::<String>()), 0)
        }
        "decode" => {
            let t = if !std::io::stdin().is_terminal() {
                stdin()
            } else if let Some(n) = o.t("name") {
                n.to_string()
            } else {
                quit("i can't find your encoded statement. use --name or pipe it in my stdin\n", 3)
            };
            quit(&format!("{}\n", opts::unpercent(&t)), 0)
        }
        _ => {}
    }
}

fn validate(cx: &mut Cx) {
    let mode = cx.o("mode").unwrap_or_default();
    match modes::MODES.iter().find(|m| m.1 == mode || m.2.contains(&mode.as_str())) {
        Some(m) => cx.mode = m.0.into(),
        None => quit(&format!("UNKNOWN - mode {mode}\n{}", help()), 3),
    }
    if let Some(n) = cx.o("name").filter(|n| n.contains("%22") || n.contains("%27")) {
        cx.opts.set("name", Some(opts::unpercent(&n)));
    }
    cx.set_statefilesdir();
    for (k, v) in cx.opts.hash("warningx").to_vec() {
        cx.set_opt_th(&k, Some(v), None);
    }
    for (k, v) in cx.opts.hash("criticalx").to_vec() {
        cx.set_opt_th(&k, None, Some(v));
    }
    cx.set_alarm();
    let walk = cx.o("snmpwalk");
    if mode.starts_with("walk") || mode.starts_with("bulkwalk") {
        if let (Some(w), Some(_)) = (&walk, cx.opts.t("hostname")) {
            if cx.msgs[CRITICAL] == [format!("file {w} not found")] {
                cx.msgs[CRITICAL].clear();
            }
            cx.opts.set("snmpdump", walk);
            cx.opts.set("snmpwalk", None);
        }
    } else if let Some(w) = walk {
        let h = cx.opts.t("hostname").is_none().then(|| format!("snmpwalk.file{}", md5_hex(&w)));
        cx.opts.set("hostname", h);
    }
}

fn main() {
    let args: Vec<String> =
        std::env::args_os().skip(1).map(|a| a.into_vec().iter().map(|b| *b as char).collect()).collect();
    let o = match Opts::parse(&args) {
        Outcome::Run(o) => o,
        Outcome::Help => quit(&help(), 0),
        Outcome::Version => quit(&format!("{}Rust port {}{}\n", version(), env!("CARGO_PKG_VERSION"), env!("GIT_COMMIT")), 0),
        Outcome::Usage => quit(
            &format!(
                "Usage: {NAME} [ -v|--verbose ] [ -t <timeout> ] --mode <what-to-do> --hostname <network-component> --community <snmp-community>  ...]\n"
            ),
            3,
        ),
        Outcome::Bad(m) => {
            eprintln!("{m}");
            quit(&help(), 3)
        }
    };
    tools(&o);
    let mut cx = Cx::new(o);
    let kind = devices::generic::classify(&mut cx);
    validate(&mut cx);
    if let (Some(k), 0) = (kind, cx.code()) {
        devices::generic::init(&mut cx, k);
    }
    let join = if cx.opts.t("multiline").is_some() { "\n" } else { ", " };
    let mut m = cx.message(join);
    if cx.verbose() >= 1 {
        m += &format!("\n{}\n", cx.info.join("\n"));
    }
    cx.exit(cx.code(), &m)
}
