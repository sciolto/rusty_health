//! Find out what kind of device it is, and the modes which every device has.
use super::{arista, brocade, checkpoint, cisco, f5, fortinet, barracuda, dell, foundry, host, hp, huawei, ifmib, juniper, local, paloalto, peers, routing};
use crate::item::Item;
use crate::mib;
use crate::plugin::{self, out, perf, Cx, CRITICAL, OK};
use crate::re;
use crate::snmpglue::Rows;
use crate::value::{looks_like_number, str_num, Val};
use std::collections::{BTreeMap, BTreeSet};

/// Kinds of devices. Vendors which are not ported (yet) can only be asked for
/// the things in standard MIBs.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Arista,
    ArubaCx,
    ArubaOs,
    Barracuda,
    Brocade,
    CheckPoint,
    Cisco,
    F5,
    Fortinet,
    Dell,
    Foundry,
    Hh3c,
    Huawei,
    Juniper,
    HostResources,
    Ucd,
    Linux,
    LinuxLocal,
    WindowsLocal,
    SolarisLocal,
    PaloAlto,
    Procurve,
    Generic,
    /// vendor, modes which have an own implementation in the original
    Other(&'static str, &'static [&'static str]),
}
use Kind::*;

const HARDWARE: &str = "device::hardware";
const BGP: &str = "device::bgp";
const IFS: &str = "device::interfaces";
const ALL: &[&str] = &["device::"];
const HW: &[&str] = &[HARDWARE];

pub fn classify(cx: &mut Cx) -> Option<Kind> {
    if cx.opts.t("hostname").is_none() && cx.opts.t("snmpwalk").is_none() {
        cx.unknown("either specify a hostname or a snmpwalk file");
        return None;
    }
    let servertype = cx.o("servertype");
    match servertype.as_deref() {
        Some("linuxlocal" | "windowslocal" | "solarislocal") => {}
        _ if cx.opts.get("port") == Some("49000") => cx.productname = "upnp".into(),
        _ => cx.check_snmp_and_model(),
    }
    if let Some(s) = servertype {
        cx.productname = if s == "generic_fritzbox" { "FritzBox7390".into() } else { s };
    }
    if cx.code() != 0 {
        return None;
    }
    cx.debug(|| format!("I am a {}\n", cx.productname));
    let k = find(cx);
    cx.debug(|| format!("using {k:?}"));
    Some(k)
}

fn find(cx: &mut Cx) -> Kind {
    let name = cx.productname.clone();
    let so = cx.sysobjectid.clone();
    let n = |p: &str| re::isi(p, &name);
    let ent = |p: &str| so.contains(&format!("1.3.6.1.4.1.{p}."));
    if n("upnp") || n("FRITZ") {
        return Other("UPnP", ALL);
    } else if n("linuxlocal") {
        return LinuxLocal;
    } else if n("windowslocal") {
        return WindowsLocal;
    } else if n("solarislocal") {
        return SolarisLocal;
    } else if n("Bluecat") {
        return Other("Bluecat", HW);
    } else if n("Cisco|fujitsu intelligent blade panel 30/12|IronPort.*AsyncOS|UCOS ")
        || cx.implements("ASYNCOS-MAIL-MIB")
    {
        return Cisco;
    } else if n("Nortel") || cx.implements("SYNOPTICS-ROOT-MIB") {
        return Other("Nortel", HW);
    } else if n(r"AT-GS|AT-\d+GB|Allied Telesyn Ethernet Switch") {
        return Other("Allied Telesyn", &[HARDWARE, "device::hsrp"]);
    } else if n("(Linux cumulus)|(Cumulus Linux)") {
        return Other("Cumulus", HW);
    } else if n("MES") {
        return Other("Eltex", HW);
    } else if n(r"DS_4100|Connectrix DS_4900B|EMC\s*DS.*4700M|EMC\s*DS-24M2") {
        return Brocade;
    } else if n("Brocade.*IronWare") {
        return Foundry;
    } else if n("Brocade|Fibre Channel Switch") {
        return Brocade;
    } else if n("(Pulse Secure.*LLC|Ivanti.*Secure)") {
        return Other("Pulse Secure", HW);
    } else if cx.implements("LCOS-SX-MIB") {
        return Other("Lancom", &[HARDWARE, IFS]);
    } else if n("(Juniper|NetScreen|JunOS)|^(GS|FS)")
        || cx.implements("JUNIPER-MIB")
        || cx.implements("NETSCREEN-PRODUCTS-MIB")
    {
        let junos = n(r"srx|NetScreen|JunOS|Juniper.*MAG-(SM)?\d+");
        if n("^(GS|FS)") && !junos && !cx.implements("JUNIPER-MIB") && !cx.implements("NETSCREEN-PRODUCTS-MIB") {
            // Switches of other vendors. The original checks nothing at all
            // and always says OK.
            return Generic;
        }
        return Juniper;
    } else if n("DrayTek.*Vigor") {
        return Other("DrayTek", HW);
    } else if cx.implements("NETGEAR-MIB") {
        return Other("Netgear", HW);
    } else if cx.implements("PAN-PRODUCTS-MIB") {
        return PaloAlto;
    } else if n("SecureOS") {
        return Other("SecureOS", HW);
    } else if n("Linux.*((el6.f5.x86_64)|(el5.1.0.f5app)) .*") || ent("3375") || ent("12276.1.3.1") {
        return F5;
    } else if n("(H?H3C|HP Comware|HPE Comware)") {
        return Hh3c;
    } else if n("Huawei") || ent("2011.2") {
        return Huawei;
    } else if cx.implements("ARUBAWIRED-CHASSIS-MIB") {
        return ArubaCx;
    } else if cx.implements("DELLEMC-OS10-CHASSIS-MIB") {
        return Dell;
    } else if n("Procurve") || cx.implements("HP-ICF-CHASSIS") && cx.implements("NETSWITCH-MIB") {
        return Procurve;
    } else if n(r"((cpx86_64)|(Check\s*Point)|(IPSO)|(Linux.*\dcp) )") || cx.implements("CHECKPOINT-MIB") {
        return CheckPoint;
    } else if n("Clavister") {
        return Other("Clavister", HW);
    } else if n(r"Blue\s*Coat") {
        return Other("Blue Coat", HW);
    } else if n("Foundry|IronWare") {
        return Foundry;
    } else if name == "generic_hostresources" {
        return HostResources;
    } else if name == "generic_ucd" {
        return Ucd;
    } else if n("Linux Stingray") {
        return HostResources;
    } else if n("Fortinet|Fortimail|Fortigate")
        || cx.implements("FORTINET-FORTIGATE-MIB")
        || cx.implements("FORTINET-FORTIMAIL-MIB")
    {
        return Fortinet;
    } else if cx.implements("WLSX-SYSTEMEXT-MIB") {
        return ArubaOs;
    } else if re::is(r"^\.?1\.3\.6\.1\.4\.1\.13191\.1\.1\.", &so) || cx.implements("ONEACCESS-SYS-MIB") || n("^OneOS") {
        return Other("OneOS", HW);
    } else if name == "ifmib" {
        return Generic;
    } else if cx.implements("SW-MIB") {
        return Brocade;
    } else if cx.implements("VIPTELA-OPER-SYSTEM") || ent("9") {
        return Cisco;
    } else if re::is("Arista.*EOS.*", &name) {
        return Arista;
    } else if ent("272") {
        return Other("Bintec", HW);
    } else if cx.implements("STEELHEAD-MIB") || cx.implements("STEELHEAD-EX-MIB") {
        return Other("Riverbed", &[HARDWARE, "device::uptime"]);
    } else if cx.implements("LCOS-MIB") {
        return Other("Lancom", &[HARDWARE, IFS]);
    } else if cx.implements("PHION-MIB") || re::is("Barracuda", &name) {
        return Barracuda;
    } else if cx.implements("VORMETRIC-MIB") {
        return Other("Vormetric", HW);
    } else if cx.implements("AC-SYSTEM-MIB") {
        return Other("Audiocodes", HW);
    } else if cx.implements("DEVICE-MIB") && re::is("Versa Appliance", &name) {
        return Other("Versa", &[HARDWARE, BGP]);
    } else if cx.implements("SKYHIGHSECURITY-SWG-MIB") && re::is("Skyhigh Secure Web Gateway", &name) {
        return Other("Skyhigh", HW);
    } else if n("JetStream") || cx.implements("TPLINK-SYSINFO-MIB") {
        return Other("TP-Link", HW);
    } else if re::is("SONiC", &name) && cx.implements("Dell-Vendor-MIB") {
        return Other("Edgecore", HW);
    } else if cx.implements("QSCAUDIO-MIB") {
        return Other("QSC", HW);
    } else if n("^Nodegrid") || re::is(r"^\.?1\.3\.6\.1\.4\.1\.42518\.", &so) {
        return Other("ZPE Systems", HW);
    } else if cx.implements("ACS8000-MIB") {
        return Other("Avocent", HW);
    } else if n("^Linux") {
        return Linux;
    }
    match so.trim_start_matches('.') {
        juniper::IVE => Juniper,
        "1.3.6.1.4.1.244.1.11" => Other("Lantronix", HW),
        _ => Generic,
    }
}

pub fn init(cx: &mut Cx, kind: Kind) {
    match kind {
        Arista => arista::init(cx),
        Brocade => brocade::init(cx),
        Cisco => cisco::init(cx),
        F5 => f5::init(cx),
        Fortinet => fortinet::init(cx),
        Foundry => foundry::init(cx),
        CheckPoint => checkpoint::init(cx),
        ArubaCx => hp::aruba_cx(cx),
        Barracuda => barracuda::init(cx),
        Dell => dell::init(cx),
        ArubaOs => hp::aruba_os(cx),
        Procurve => hp::procurve(cx),
        Hh3c => huawei::hh3c(cx),
        Huawei => huawei::init(cx),
        Juniper => juniper::init(cx),
        PaloAlto => paloalto::init(cx),
        HostResources => host::hostresources(cx),
        Ucd => host::ucdmib(cx),
        Linux => host::linux(cx),
        LinuxLocal => host::linuxlocal(cx),
        WindowsLocal => local::windows(cx),
        SolarisLocal => local::solaris(cx),
        Generic => generic(cx),
        Other(vendor, own) => {
            const STANDARD: [&str; 12] = [
                IFS, "device::arp", "device::routes", BGP, "device::ospf", "device::vrrp", "device::uptime",
                "device::walk", "device::bulkwalk", "device::snmpget", "device::supportedmibs", "device::supportedoids",
            ];
            if own.iter().any(|p| cx.m(p)) && !STANDARD[7..].iter().any(|p| cx.m(p))
                || !STANDARD.iter().any(|p| cx.m(p))
            {
                not_ported(cx, vendor);
            }
            generic(cx)
        }
    }
}

/// Fallback for everything a vendor does not handle on its own.
pub fn no_such_mode(cx: &mut Cx) {
    generic(cx)
}

fn generic(cx: &mut Cx) {
    if cx.m("device::interfaces::aggregation::availability") {
        ifmib::aggregation(cx);
    } else if cx.m("device::interfaces::ifstack") {
        ifmib::stack(cx);
    } else if cx.m(IFS) {
        ifmib::run(cx);
    } else if cx.m("device::arp") {
        routing::arp(cx);
    } else if cx.m("device::routes") {
        routing::routes(cx);
    } else if cx.m(BGP) {
        peers::bgp(cx);
    } else if cx.m("device::ospf") {
        peers::ospf(cx);
    } else if cx.m("device::vrrp") {
        peers::vrrp(cx);
    } else {
        base(cx);
    }
}

fn base(cx: &mut Cx) {
    if re::is("device::(bulk)*walk", &cx.mode) {
        walk(cx)
    } else if cx.m("device::uptime") {
        let mut up = host::uptime_message(cx, cx.uptime);
        if cx.opts.get("report") != Some("short") {
            let d = match cx.class {
                "PaloAlto" => Some(paloalto::pretty_sysdesc(cx)),
                c if c.starts_with("Cisco") => cisco::pretty_sysdesc(cx),
                _ => None,
            };
            let d = d.filter(|d| !d.is_empty()).unwrap_or(cx.productname.clone());
            // without a description the message is repeated, like in the original
            up.msg(cx, OK, d);
        }
        cx.exit_now()
    } else if cx.m("device::snmpget") {
        snmpget(cx)
    } else if cx.m("device::supportedmibs") {
        supported_mibs(cx)
    } else if cx.m("device::supportedoids") {
        // the original ends with this message, too
        supported_oids(cx);
        not_implemented(cx)
    } else {
        not_implemented(cx)
    }
}

/// --subsystem, None if everything should be checked
pub fn wanted_subsystems(cx: &Cx, known: &[&str]) -> Option<Vec<String>> {
    let w: Vec<String> = cx.opts.t("subsystem")?.split(',').map(|x| re::trim(x).to_string()).collect();
    let bad: Vec<&str> = w.iter().map(|w| w.as_str()).filter(|w| !known.contains(w)).collect();
    if !bad.is_empty() {
        let s = if bad.len() == 1 { "" } else { "s" };
        let t = format!("unknown subsystem{s} {}, implemented subsystems are: {}", bad.join(", "), known.join(", "));
        cx.exit(3, &t);
    }
    Some(w)
}

pub fn not_ported(cx: &Cx, vendor: &str) -> ! {
    let m = cx.opts.get("mode").unwrap_or("");
    cx.exit(3, &format!("Mode {m} is not yet ported for this type of device ({vendor})"))
}

pub fn not_implemented(cx: &Cx) -> ! {
    let m = cx.opts.get("mode").unwrap_or("");
    cx.exit(3, &format!("Mode {m} is not implemented for this type of device"))
}

/// a value for a posix shell
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

fn walk(cx: &mut Cx) -> ! {
    let bulk = cx.m("bulk");
    let host = cx.o("hostname").unwrap_or_default();
    let name = cx.o("snmpdump").unwrap_or(format!("/tmp/snmpwalk_{}_{host}", crate::NAME));
    let trees: Vec<String> = match cx.o("oids") {
        Some(o) => o.split(',').map(String::from).collect(),
        None => vec!["1.3.6.1.2.1".into(), "1.3.6.1.4.1".into()],
    };
    let proto = cx.opts.get("protocol").unwrap_or("2c").trim_start_matches('v').to_string();
    if cx.opts.get("offline").is_some() {
        walk_now(cx, bulk, &host, &name, &trees, &proto);
    }
    let mut cred: Vec<String> = vec![];
    let v3 = proto == "3";
    if !v3 {
        cred.push(format!("-c {}", quote(cx.opts.get("community").unwrap_or(""))));
    } else {
        let mut add = |f: &str, k: &str| {
            if let Some(v) = cx.opts.t(k) {
                cred.push(format!("{f} {}", quote(v)));
            }
        };
        let (auth, privacy) = (cx.opts.t("authpassword").is_some(), cx.opts.t("privpassword").is_some());
        add("-u", "username");
        if auth {
            add("-a", "authprotocol");
            add("-A", "authpassword");
        }
        if privacy {
            add("-x", "privprotocol");
            add("-X", "privpassword");
        }
        cred.push(
            match (auth, privacy) {
                (true, true) => "-l authPriv",
                (true, false) => "-l authNoPriv",
                _ => "-l noAuthNoPriv",
            }
            .into(),
        );
    }
    let version = if proto == "2" { "2c" } else { &proto };
    cred.insert(0, format!("-v '{version}'"));
    out(&format!("rm -f {name}\n"));
    let cmd = if bulk { "snmpbulkwalk -t 15 -r 20" } else { "snmpwalk" };
    for t in trees {
        out(&format!("{cmd} -ObentU {} {host} {t} >> {name}\n", cred.join(" ")));
    }
    std::process::exit(0)
}

/// Runs snmpwalk and writes the output to a file
fn walk_now(cx: &mut Cx, bulk: bool, host: &str, name: &str, trees: &[String], proto: &str) -> ! {
    use std::process::{exit, Command};
    let pidfile = format!("{name}.pid");
    if let Ok(p) = std::fs::read_to_string(plugin::path(&pidfile)) {
        let p = p.trim();
        if p.is_empty() || std::path::Path::new(&format!("/proc/{p}")).exists() {
            eprintln!("Exiting because another walk is already running");
            exit(3);
        }
    }
    if std::fs::write(plugin::path(&pidfile), std::process::id().to_string()).is_err() {
        eprintln!("pid file could not be written");
        exit(3);
    }
    let partial = format!("{name}.partial");
    let _ = std::fs::remove_file(plugin::path(&partial));
    let cmd = if bulk { "snmpbulkwalk" } else { "snmpwalk" };
    let timeout = cx.opts.get("timeout").map_or(60.0, str_num) as i64;
    let end = plugin::now() + timeout;
    let community = cx.opts.get("community").unwrap_or("").to_string();
    for (n, t) in trees.iter().enumerate() {
        let file = std::fs::OpenOptions::new().create(true).append(true).open(plugin::path(&partial));
        let Ok(file) = file else { break };
        let arg = [format!("-v{proto}"), "-c".into(), community.clone(), host.into(), t.clone()];
        let child = Command::new(cmd).arg("-ObentU").args(arg.iter().map(|a| plugin::path(a))).stdout(file).spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_file(plugin::path(&pidfile));
                cx.exit(3, &format!("cannot run {cmd}: {e}"));
            }
        };
        while let Ok(None) = child.try_wait() {
            if plugin::now() >= end {
                let _ = child.kill();
                let _ = child.wait();
                let _ = std::fs::remove_file(plugin::path(&pidfile));
                out(&format!("UNKNOWN - {} timed out after {timeout} seconds\n", crate::NAME));
                out(&format!("CRITICAL - timeout. There are still {} snmpwalks left\n", trees.len() - n - 1));
                exit(3);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    let _ = std::fs::rename(plugin::path(&partial), plugin::path(name));
    let _ = std::fs::remove_file(plugin::path(&pidfile));
    out(&format!("OK - all requested oids are in {name}\n"));
    exit(0)
}

fn snmpget(cx: &mut Cx) -> ! {
    fn fail(cx: &mut Cx, m: String) -> ! {
        cx.unknown(m);
        cx.exit_now()
    }
    let next = cx.m("snmpgetnext");
    let Some(name) = cx.o("name") else { fail(cx, "Please specify an OID with --name parameter".into()) };
    let name2 = cx.o("name2");
    let mut display = name2.clone().unwrap_or(name.clone());
    let label;
    let value: Val;
    // getnext, the answer must be below the wanted oid
    let ask_next = |cx: &mut Cx, oid: &str, what: &str, failed: String| -> (String, String) {
        if cx.session.is_none() {
            // there is nothing to ask when a walk file is used
            fail(cx, format!("No next OID found after {what}"));
        }
        match cx.raw_next(oid) {
            None => fail(cx, failed),
            Some((o, _)) if !o.starts_with(oid) => {
                fail(cx, format!("OID {what} does not exist (next OID {o} is not related)"))
            }
            Some(r) => r,
        }
    };
    if re::is(r"^\d+(\.\d+)+$", &name) {
        if next {
            let (o, v) = ask_next(cx, &name, &name, format!("SNMP GETNEXT failed for OID {name}"));
            if name2.is_none() {
                display = o.clone();
            }
            if ["noSuchInstance", "noSuchObject", "endOfMibView"].contains(&v.as_str()) {
                fail(cx, format!("OID {o}: {v}"));
            }
            (label, value) = (o, v.into());
        } else {
            if cx.session.is_some() {
                match cx.session.as_mut().unwrap().get(&[name.clone()]) {
                    Ok(l) => {
                        let known = l.into_iter().filter(|(_, v)| v != "noSuchInstance");
                        cx.raw.extend(known.map(|(o, v)| (o, Some(v))));
                    }
                    Err(_) => fail(cx, format!("SNMP GET failed for OID {name}")),
                }
            }
            match cx.raw.get(&name).cloned().flatten() {
                None => fail(cx, format!("No value returned for OID {name}")),
                Some(v) if ["noSuchInstance", "noSuchObject", "endOfMibView"].contains(&v.as_str()) => {
                    fail(cx, format!("OID {name}: {v}"))
                }
                Some(v) => value = v.into(),
            }
            label = name.clone();
        }
    } else if let Some(c) = re::caps(r"^([a-zA-Z0-9\-]+)::([a-zA-Z0-9_]+)(?:\.(\d+(?:\.\d+)*))?$", &name) {
        let (m, o) = (&c[1], &c[2]);
        let index = c.get(3).filter(|i| !i.is_empty());
        let dot = index.map(|i| format!(".{i}")).unwrap_or_default();
        if next {
            let what = format!("{m}::{o}");
            let Some(oid) = mib::oid(m, o) else { fail(cx, format!("Unknown OID {what}")) };
            let q = format!("{oid}{dot}");
            let (o, v) = ask_next(cx, &q, &what, format!("SNMP GETNEXT failed for {what} ({q})"));
            if name2.is_none() {
                display = o.clone();
            }
            (label, value) = (o, v.into());
        } else {
            value = match index {
                Some(i) => cx.obj_i(m, o, i),
                None => cx.obj(m, o),
            };
            if !value.defined() {
                fail(cx, format!("Could not fetch {m}::{o}{dot}"));
            }
            label = o.clone();
        }
    } else {
        fail(cx, format!("Invalid OID format: {name} (expected numeric OID like 1.3.6.1... or symbolic like MIB::object)"));
    }
    let v = value.str();
    if let Some(n3) = cx.o("name3") {
        let what = if cx.regexp() { "pattern" } else { "expected string" };
        if cx.filter_name3(&v) {
            cx.ok(format!("{display} = {v} (matches {what})"));
        } else {
            cx.add(CRITICAL, format!("{display} = {v} (does not match {what}: {n3})"));
        }
    } else if looks_like_number(&v) {
        let label = name2.unwrap_or(label);
        let mut me = Item::new(&crate::item::TABLEITEM);
        me.info(cx, format!("{display} = {v}"));
        cx.set_opt_th(&label, None, None);
        let l = cx.check_th(&label, value.num());
        me.add(cx, l);
        let pct = cx.opts.get("units") == Some("%") || re::isi("(percent|percentage|pct)", &label);
        let p = perf(label, value);
        cx.perf(if pct { p.uom("%") } else { p });
    } else {
        let mut me = Item::new(&crate::item::TABLEITEM);
        me.info(cx, format!("{display} = {v}"));
        if value.truthy() {
            me.ok(cx);
        } else {
            me.unknown(cx);
        }
    }
    cx.exit_now()
}

static DEPOT: &str = include_str!("../../data/mibdepot.txt");

/// Reads everything the agent knows
fn walk_all(cx: &mut Cx) {
    if let Some(s) = cx.session.as_mut() {
        for t in ["1.3.6.1.2.1", "1.3.6.1.4.1", "1"] {
            if let Ok(l) = s.walk(&[t.to_string()], 25) {
                cx.raw.extend(l.into_iter().map(|(o, v)| (o, Some(v))));
            }
        }
    }
}

fn supported_mibs(cx: &mut Cx) -> ! {
    if let Some(n) = cx.o("name") {
        if plugin::path(&n).is_file() {
            cx.unknown("mibdepotfiles written in perl are not supported");
        } else {
            cx.unknown("where is --name mibdepotfile?");
        }
    }
    walk_all(cx);
    let v1 = cx.opts.get("protocol") == Some("1");
    let mut ids: BTreeMap<String, String> =
        mib::names().filter_map(|n| mib::id(n).map(|i| (n.to_string(), i.to_string()))).collect();
    for l in DEPOT.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() >= 4 && v1 == (f[2] == "v1") {
            ids.insert(f[3].into(), f[0].into());
        }
    }
    ids.insert("MIB-2-MIB".into(), "1.3.6.1.2.1".into());
    let so = cx.obj_i("MIB-2-MIB", "sysObjectID", "0").str();
    let so = so.trim_start_matches('.').to_string();
    let mut unknown: BTreeSet<String> = cx.raw.keys().cloned().collect();
    let mut list = vec![];
    for (m, id) in ids {
        if !so.is_empty() && so.starts_with(&id) || cx.has_tree(&id) {
            let p = format!("{id}.");
            unknown.retain(|o| !o.starts_with(&p));
            list.push((m, id));
        }
    }
    let mut top = BTreeSet::new();
    for o in &unknown {
        let f: Vec<&str> = o.split('.').collect();
        for n in [8, 12] {
            if f.len() > n && f[0] == "1" {
                top.insert(f[..n].join("."));
            }
        }
    }
    list.extend(top.into_iter().map(|t| ("<unknown>".to_string(), t)));
    list.sort_by(|a, b| a.0.cmp(&b.0));
    for (m, o) in list {
        out(&format!("implements {m} {o}\n"));
    }
    cx.ok("have fun");
    cx.exit_now()
}

fn supported_oids(cx: &mut Cx) {
    walk_all(cx);
    let mut unknown: BTreeMap<String, String> =
        cx.raw.iter().map(|(o, v)| (o.clone(), v.clone().unwrap_or_default())).collect();
    let mut known: BTreeMap<String, String> = BTreeMap::new();
    // everything is here now, no need to ask for missing objects
    let session = cx.session.take();
    let mut names: Vec<&str> = mib::names().collect();
    names.sort();
    for m in names {
        let Some(mb) = mib::load(m) else { continue };
        let mut syms: Vec<(&String, &String)> = mb.syms.iter().filter(|(s, _)| !s.ends_with("Definition")).collect();
        syms.sort();
        for (sym, oid) in &syms {
            for o in [oid.to_string(), format!("{oid}.0")] {
                if unknown.contains_key(&o) {
                    let v = cx.obj(m, sym).str();
                    known.insert(o.clone(), format!("{m}::{sym} = {v}"));
                    unknown.remove(&o);
                    break;
                }
            }
        }
        for (sym, oid) in &syms {
            if !sym.contains("Table") || !cx.has_tree(oid) {
                continue;
            }
            let rows = cx.table(m, sym, Rows::All, &[]);
            if rows.is_empty() {
                continue;
            }
            known.insert(oid.to_string(), format!("{m}::{sym}"));
            for r in rows {
                let f = r.flat();
                for (c, v) in &r.a {
                    let Some(o) = mb.syms.get(c).map(|o| format!("{o}.{f}")) else { continue };
                    if unknown.remove(&o).is_some() {
                        known.insert(o, format!("{m}::{c}.{f} = {}", v.str()));
                    }
                }
            }
        }
    }
    cx.session = session;
    let mut all: Vec<&String> = known.keys().chain(unknown.keys()).collect();
    all.sort_by_cached_key(|o| crate::snmpglue::oid_key(o));
    for o in all {
        match known.get(o) {
            Some(l) => out(&format!("{l}\n")),
            None => out(&format!("{o} = {}\n", unknown[o])),
        }
    }
}
