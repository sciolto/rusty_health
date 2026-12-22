//! Interfaces of the server on which the plugin runs: Windows and Solaris.
//! Linux is in host.rs.
use super::generic::not_implemented;
use super::ifmib;
use crate::class;
use crate::item::{nop, Item, TABLEITEM};
use crate::plugin::{f2, mod_threshold, number_of_bits, out, perf, Cx};
use crate::plugin::OK;
use crate::re;
use crate::value::{str_num, Val};
use serde_json::Value as J;
use std::collections::BTreeMap;
use std::process::{Command, Stdio};

class!(IF, "Interface", nop, solaris_check);

/// Output of a command, one char per byte
fn output(cx: &mut Cx, command: &str, args: &[&str]) -> Option<String> {
    let o = match Command::new(command).args(args).stdin(Stdio::null()).output() {
        Ok(o) => o,
        Err(e) => {
            cx.unknown(format!("cannot run {command}: {e}"));
            return None;
        }
    };
    if !o.status.success() {
        let e = String::from_utf8_lossy(&o.stderr).lines().next().unwrap_or("").trim().to_string();
        cx.unknown(format!("{command} failed: {e}"));
        return None;
    }
    Some(o.stdout.iter().map(|b| *b as char).collect())
}

fn check_all(cx: &mut Cx, mut l: Vec<Item>) {
    Item::new(&TABLEITEM).info(cx, "checking interfaces");
    if l.is_empty() {
        cx.unknown("no interfaces");
    }
    l.iter_mut().for_each(|i| i.check(cx));
}

// ---------------------------------------------------------------- Windows

/// The counters since the start of the system, despite of the names
const WMI: &str = "$ErrorActionPreference = 'Stop'; \
    [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; \
    ConvertTo-Json -Compress -InputObject @(\
    Get-CimInstance Win32_PerfRawData_Tcpip_NetworkInterface | Select-Object Name, CurrentBandwidth, \
    BytesReceivedPersec, PacketsReceivedDiscarded, PacketsReceivedErrors, PacketsReceivedUnicastPersec, \
    PacketsReceivedNonUnicastPersec, BytesSentPersec, PacketsOutboundDiscarded, PacketsOutboundErrors, \
    PacketsSentUnicastPersec, PacketsSentNonUnicastPersec)";

pub fn windows(cx: &mut Cx) {
    if !re::is("device::interfaces::(list|usage|errors|discards|operstatus|complete)", &cx.mode) {
        not_implemented(cx);
    }
    let args = ["-NoProfile", "-NonInteractive", "-Command", WMI];
    let Some(text) = output(cx, "powershell", &args) else { return };
    // the text has one char per byte, the strings in the JSON remain so
    let Ok(J::Array(rows)) = serde_json::from_str::<J>(text.trim()) else {
        cx.unknown("powershell: unexpected output");
        return;
    };
    let mut l = vec![];
    for (n, row) in rows.iter().enumerate() {
        let get = |k: &str| {
            let v = row.as_object().and_then(|o| o.iter().find(|(x, _)| x.eq_ignore_ascii_case(k)));
            v.map_or(Val::Undef, |v| Val::from_json(v.1))
        };
        let name = get("Name").str();
        let mut i = Item::new(&ifmib::IF);
        i.set("ifDescr", name.clone());
        if cx.m("device::interfaces::list") {
            i.set("ifIndex", n);
            l.push(i);
            continue;
        }
        let name = name.rsplit('/').next().unwrap_or("").to_string();
        if !cx.filter_name(&name) {
            continue;
        }
        for (k, w) in [
            ("ifInOctets", "BytesReceivedPersec"),
            ("ifInDiscards", "PacketsReceivedDiscarded"),
            ("ifInErrors", "PacketsReceivedErrors"),
            ("ifInUcastPkts", "PacketsReceivedUnicastPersec"),
            ("ifInMulticastPkts", "PacketsReceivedNonUnicastPersec"),
            ("ifOutOctets", "BytesSentPersec"),
            ("ifOutDiscards", "PacketsOutboundDiscarded"),
            ("ifOutErrors", "PacketsOutboundErrors"),
            ("ifOutUcastPkts", "PacketsSentUnicastPersec"),
            ("ifOutMulticastPkts", "PacketsSentNonUnicastPersec"),
        ] {
            i.set(k, get(w));
        }
        i.set("ifDescr", name.clone());
        i.set("ifIndex", name);
        // there is no simple way to get it
        i.set("ifOperStatus", "up");
        i.set("ifAdminStatus", "up");
        let speed = cx.opts.get("ifspeed").map(|s| str_num(s) * 1048576.0);
        // bits per second, the original takes it for megabits
        i.set("ifSpeed", speed.unwrap_or(get("CurrentBandwidth").num()));
        i.finish(cx);
        l.push(i);
    }
    if !cx.m("device::interfaces::list") {
        return check_all(cx, l);
    }
    if l.is_empty() {
        cx.unknown("no interfaces");
    }
    l.sort_by_key(|i| i.s("ifDescr"));
    l.iter().for_each(|i| out(&format!("{:06} {}\n", i.n("ifIndex"), i.s("ifDescr"))));
}

// ---------------------------------------------------------------- Solaris

type Stats = BTreeMap<String, String>;

/// kstat -p prints module:instance:name:statistic<tab>value
fn kstat(text: &str) -> BTreeMap<(String, String, String), Stats> {
    let mut m: BTreeMap<_, Stats> = BTreeMap::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once('\t') else { continue };
        let p: Vec<&str> = k.splitn(4, ':').collect();
        if let [module, instance, name, stat] = p[..] {
            let k = (module.to_string(), instance.to_string(), name.to_string());
            m.entry(k).or_default().insert(stat.into(), v.trim().into());
        }
    }
    m
}
fn packet_size(s: &Stats) -> f64 {
    let g = |k: &str| s.get(k).map(|v| str_num(v));
    for (packets, bytes) in
        [("opackets64", "obytes64"), ("ipackets64", "rbytes64"), ("opackets", "obytes"), ("ipackets", "rbytes")]
    {
        if let (Some(p), Some(b)) = (g(packets).filter(|p| *p != 0.0), g(bytes)) {
            return (b / p).trunc();
        }
    }
    0.0
}

pub fn solaris(cx: &mut Cx) {
    if !re::is("device::interfaces::(list|usage|errors|discards|complete)", &cx.mode) {
        not_implemented(cx);
    }
    let Some(text) = output(cx, "kstat", &["-p", "-c", "net"]) else { return };
    let all = kstat(&text);
    // loopback interfaces only count packets
    let mut size = 0.0;
    let mut l = vec![];
    for ((module, instance, name), stats) in &all {
        if !name.starts_with(module.as_str()) || !stats.contains_key("ifspeed") && module != "lo" {
            continue;
        }
        if size == 0.0 {
            size = packet_size(stats);
        }
        if cx.filter_name(name) {
            l.push((name, all.get(&(module.clone(), instance.clone(), "mac".into())).unwrap_or(stats)));
        }
    }
    l.sort_by_key(|i| i.0);
    if cx.m("device::interfaces::list") {
        if l.is_empty() {
            cx.unknown("no interfaces");
        }
        l.iter().for_each(|i| out(&format!("{}\n", i.0)));
        return;
    }
    let mut items = vec![];
    for (name, s) in l {
        let g = |k: &str| s.get(k).map(|v| str_num(v));
        let octets = |b: &str, p: &str| {
            g(&format!("{b}64")).or(g(b)).or(g(p).filter(|_| size > 0.0).map(|p| p * size)).unwrap_or(0.0)
        };
        let speed = match cx.opts.get("ifspeed") {
            Some(s) => Some(str_num(s) * 1048576.0),
            None => g("ifspeed").or(name.starts_with("lo").then_some(1e10)),
        };
        let Some(speed) = speed else {
            cx.unknown(format!("There is no /sys/class/net/{name}/speed. Use --ifspeed"));
            continue;
        };
        let mut i = Item::new(&IF);
        i.set("ifDescr", name);
        i.set("ifSnapTime", g("snaptime").unwrap_or(0.0).trunc());
        i.set("ifSpeed", speed);
        i.set("ifInOctets", octets("rbytes", "ipackets"));
        i.set("ifOutOctets", octets("obytes", "opackets"));
        i.set("ifInErrors", g("ierrors").unwrap_or(0.0));
        i.set("ifOutErrors", g("oerrors").unwrap_or(0.0));
        items.push(i);
    }
    check_all(cx, items);
}

fn solaris_check(i: &mut Item, cx: &mut Cx) {
    let mode = cx.mode.clone();
    if cx.m("device::interfaces::complete") {
        for m in ["usage", "errors"] {
            cx.mode = format!("device::interfaces::{m}");
            solaris_check(i, cx);
        }
        cx.mode = mode;
    } else if cx.m("device::interfaces::usage") {
        solaris_usage(i, cx);
    } else {
        // there is no counter for discards
        let what = if cx.m("device::interfaces::errors") { "errors" } else { "discards" };
        let (mut rin, mut rout) = (0.0, 0.0);
        let name = i.s("ifDescr");
        if what == "errors" {
            i.valdiff(cx, &name, &["ifInErrors", "ifOutErrors", "ifSnapTime"]);
            let dt = i.n("delta_ifSnapTime").max(1.0);
            (rin, rout) = (i.n("delta_ifInErrors") / dt, i.n("delta_ifOutErrors") / dt);
        }
        i.info(cx, format!("interface {name} {what} in:{}/s out:{}/s ", f2(rin), f2(rout)));
        cx.set_default_th(1, 10);
        let l = cx.check_default(rin).max(cx.check_default(rout));
        i.add(cx, l);
        cx.perf(perf(format!("{name}_{what}_in"), rin));
        cx.perf(perf(format!("{name}_{what}_out"), rout));
    }
}
fn solaris_usage(i: &mut Item, cx: &mut Cx) {
    let name = i.s("ifDescr");
    i.valdiff(cx, &name, &["ifInOctets", "ifOutOctets", "ifSnapTime"]);
    // two runs in the same second
    let dt = i.n("delta_ifSnapTime").max(1.0);
    if cx.opts.t("units").is_none() {
        cx.opts.set("units", Some("bit".into()));
    }
    let units = cx.o("units").unwrap_or_default();
    let nb = Some(number_of_bits(&units)).filter(|n| *n != 0.0).unwrap_or(1.0);
    let ifspeed = cx.o("ifspeed");
    let mut r = vec![];
    for (d, octets) in [("in", "delta_ifInOctets"), ("out", "delta_ifOutOctets")] {
        let own = ifspeed.clone().or(cx.o(&format!("ifspeed{d}")));
        let speed = own.map_or(i.n("ifSpeed"), |s| str_num(&s));
        let bits = i.n(octets) * 8.0;
        let usage = if speed == 0.0 { 0.0 } else { 100.0 * bits / (dt * speed) };
        r.push((d, usage, bits / dt / nb, speed / nb));
    }
    let t: Vec<String> = r.iter().map(|(d, u, rate, _)| format!("{d}:{}% ({}{units}/s)", f2(*u), f2(*rate))).collect();
    i.info(cx, format!("interface {name} usage is {}", t.join(" ")));
    let mut level = OK;
    for (d, u, ..) in &r {
        let label = format!("{name}_usage_{d}");
        cx.set_th(&label, 80, 90);
        level = level.max(cx.check_th(&label, *u));
        cx.perf(perf(label, *u).pct());
    }
    i.add(cx, level);
    let uom = if re::is("^(B|KB|MB|GB|TB)$", &units) { units.as_str() } else { "" };
    for (d, _, rate, max) in r {
        let th = cx.get_th(&format!("{name}_usage_{d}"));
        let label = format!("{name}_traffic_{d}");
        let part = |t| mod_threshold(t, |v| max / 100.0 * v);
        cx.set_th(&label, part(&th.0), part(&th.1));
        cx.perf(perf(label, rate).uom(uom).places(2).min(0).max(max));
    }
}
