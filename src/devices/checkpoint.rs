//! Check Point: Firewall-1, Gaia, VSX and management servers
use super::generic::no_such_mode;
use super::host;
use crate::class;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{out, perf, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;
use crate::value::looks_like_number;

const M: &str = "CHECKPOINT-MIB";

class!(SUB, "Subsystem");
class!(CORE, "MultiProc", nop, core_check);
class!(VOLUME, "Volume", nop, volume_check);
class!(RAIDDISK, "Disk", nop, raiddisk_check);
class!(MULTIDISK, "MultiDisk", nop, multidisk_check);
class!(TEMPERATURE, "Temperature", nop, temperature_check);
class!(FAN, "Fan", nop, fan_check);
class!(VOLTAGE, "Voltage", nop, voltage_check);
class!(POWERSUPPLY, "Powersupply", nop, powersupply_check);
class!(PROBLEM, "Problem", nop, problem_check);
class!(TUNNEL, "Tunnel", tunnel_finish, tunnel_check);
class!(PERMANENT, "PermanentTunnel", tunnel_finish, tunnel_check);
class!(VSX, "Vsx", nop, vsx_check);

pub fn init(cx: &mut Cx) {
    let vsx = cx.obj(M, "vsxVsInstalled").num() != 0.0;
    if !vsx
        && !cx.obj(M, "fwProduct").truthy()
        && !cx.obj(M, "mgProdName").truthy()
        && !re::isi("gaia", &cx.obj(M, "osName").str())
    {
        out(&format!("Model {} is not implemented\n", cx.productname));
        std::process::exit(3);
    }
    if cx.m("device::hardware::health") {
        health(cx);
    } else if cx.m("device::hardware::load") {
        load(cx);
    } else if cx.m("device::hardware::memory") {
        memory(cx);
    } else if cx.m("device::ha::") {
        ha(cx);
    } else if cx.m("device::fw::") {
        firewall(cx, vsx);
    } else if cx.m("device::svn::") {
        let mut me = Item::new(&SUB);
        me.objs(cx, M, "svnStatShortDescr svnStatLongDescr");
        me.info(cx, "checking svn");
        let l = if me.is("svnStatShortDescr", "OK") { OK } else { CRITICAL };
        me.msg(cx, l, format!("status of svn is {}", me.s("svnStatLongDescr")));
    } else if cx.m("device::mngmt::") {
        let mut me = Item::new(&SUB);
        me.objs(cx, M, "mgStatShortDescr mgStatLongDescr");
        me.info(cx, "checking mngmt");
        if !me.defined("mgStatShortDescr") {
            me.msg(cx, UNKNOWN, "management mib is not implemented");
            return;
        }
        let ok = me.is("mgStatShortDescr", "OK") || me.re("mgStatShortDescr", r"certificate is valid\s*$");
        me.msg(cx, if ok { OK } else { CRITICAL }, format!("status of management is {}", me.s("mgStatLongDescr")));
    } else if cx.m("device::vpn::status") && !vsx {
        vpn(cx);
    } else {
        no_such_mode(cx);
    }
}

// ---------------------------------------------------------------- hardware

fn load(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, M, "procUsage svnVersion");
    // Before jumbo take 115 of R81.20 the values of the cores can be wrong
    let cores = if me.is("svnVersion", "R81.20") && jumbo_take(cx).is_none_or(|t| t < 115) {
        let mut l = cx.tab("HOST-RESOURCES-MIB", "hrProcessorTable", &TABLEITEM);
        for (n, i) in l.iter_mut().enumerate() {
            let mut c = Item::new(&CORE);
            c.set("multiProcIndex", n + 1);
            c.set("multiProcUsage", i.get("hrProcessorLoad").clone());
            *i = c;
        }
        l
    } else {
        cx.tab(M, "multiProcTable", &CORE)
    };
    me.info(cx, "checking cpus");
    me.info(cx, format!("cpu usage is {}%", me.f2("procUsage")));
    cx.set_default_th(80, 90);
    let l = cx.check_default(me.n("procUsage"));
    me.add(cx, l);
    cx.perf(perf("cpu_usage", me.get("procUsage").clone()).pct());
    // The original also wants to show procQueue, but asks for it without an
    // instance. Devices do not answer that, only walk files do.
    me.info(cx, "checking cpu cores");
    cores.into_iter().for_each(|mut i| i.check(cx));
}
fn jumbo_take(cx: &mut Cx) -> Option<u32> {
    let name = r"(?i)^Check_Point_R81_20_jumbo_hf_main_Bundle_T(\d+)_FULL\.tgz$";
    let l = cx.tab(M, "updatesInstalledTable", &TABLEITEM);
    let l = l.iter().filter(|i| i.is("updatesInstalledType", "Wrapper"));
    l.filter_map(|i| re::caps(name, &i.s("updatesInstalledName"))?[1].parse().ok()).max()
}
fn core_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("multiProcIndex");
    i.info(cx, format!("cpu core {n} usage is {}%", i.f2("multiProcUsage")));
    i.percent(cx, format!("cpu_core_{n}_usage"), "multiProcUsage", "80", "90");
}

fn memory(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, M, "memTotalReal64 memFreeReal64");
    let (total, free) = (me.n("memTotalReal64"), me.n("memFreeReal64"));
    me.set("memory_usage", if free != 0.0 && total != 0.0 { (total - free) / total * 100.0 } else { 100.0 });
    me.info(cx, format!("memory usage is {}%", me.f2("memory_usage")));
    cx.set_default_th(80, 90);
    let l = cx.check_default(me.n("memory_usage"));
    me.add(cx, l);
    cx.perf(perf("memory_usage", me.get("memory_usage").clone()).pct());
}

fn health(cx: &mut Cx) {
    disks(cx);
    for (name, table, class) in [
        ("temperatures", "tempertureSensorTable", &TEMPERATURE),
        ("fans", "fanSpeedSensorTable", &FAN),
        ("voltages", "voltageSensorTable", &VOLTAGE),
        ("powersupplies", "powerSupplyTable", &POWERSUPPLY),
    ] {
        let l = cx.tab(M, table, class);
        Comp::new(&SUB).with(name, l).run(cx);
    }
    host::clock(cx);
    if cx.code() == OK {
        cx.reduce("environmental hardware working fine");
    }
}
fn disks(cx: &mut Cx) {
    let storages = host::fixed_disks(cx);
    let volumes = cx.tab(M, "raidVolumeTable", &VOLUME);
    let disks = cx.tab(M, "raidDiskTable", &RAIDDISK);
    let multidisks = cx.tab(M, "multiDiskTable", &MULTIDISK);
    let mut me = Item::new(&SUB);
    me.info(cx, "checking disks");
    let l = if multidisks.is_empty() { storages } else { multidisks };
    if l.is_empty() {
        me.set("free", 100.0 - cx.obj(M, "diskPercent").num());
        me.info(cx, format!("disk has {}% free space left", me.f2("free")));
        cx.set_default_th("10:", "5:");
        let l = cx.check_default(me.n("free"));
        me.add(cx, l);
        cx.perf(perf("disk_free", me.get("free").clone()).pct());
    }
    l.into_iter().chain(volumes).chain(disks).for_each(|mut i| i.check(cx));
}
fn multidisk_check(i: &mut Item, cx: &mut Cx) {
    let (name, free) = (i.s("multiDiskName"), "multiDiskFreeTotalPercent");
    i.info(cx, format!("disk {} ({name}) has {}% free space", i.s("multiDiskIndex"), i.f2(free)));
    i.percent(cx, format!("disk_{name}_free"), free, "10:", "5:");
}
fn volume_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("raidVolumeState");
    i.info(cx, format!("volume {} with {} disks is {st}", i.s("raidVolumeID"), i.d("numOfDisksOnRaid")));
    i.add(cx, match st.as_str() {
        "degraded" => WARNING,
        "failed" => CRITICAL,
        _ => OK,
    });
}
fn raiddisk_check(i: &mut Item, cx: &mut Cx) {
    // warning/critical comes from the volume
    let t = format!("disk {} (vol {}) is {}", i.s("raidDiskIndex"), i.s("raidDiskVolumeID"), i.s("raidDiskState"));
    i.info(cx, t);
}

fn sensor_state(i: &mut Item, cx: &mut Cx, st: &str) {
    i.add(cx, match st {
        "normal" => OK,
        "abnormal" => CRITICAL,
        _ => UNKNOWN,
    });
}
fn temperature_check(i: &mut Item, cx: &mut Cx) {
    let g = |k: &str| i.s(&format!("tempertureSensor{k}"));
    let (name, st) = (g("Name"), g("Status"));
    i.info(cx, format!("temperature {name} is {st} ({} {})", i.d("tempertureSensorValue"), g("Unit")));
    sensor_state(i, cx, &st);
    cx.perf(perf(format!("temperature_{name}"), i.get("tempertureSensorValue").clone()));
}
fn fan_check(i: &mut Item, cx: &mut Cx) {
    let g = |k: &str| i.s(&format!("fanSpeedSensor{k}"));
    let (name, st) = (g("Name"), g("Status"));
    i.info(cx, format!("fan {name} is {st} ({} {})", i.d("fanSpeedSensorValue"), g("Unit")));
    sensor_state(i, cx, &st);
    cx.perf(perf(format!("fan{name}_rpm"), i.get("fanSpeedSensorValue").clone()));
}
fn voltage_check(i: &mut Item, cx: &mut Cx) {
    let g = |k: &str| i.s(&format!("voltageSensor{k}"));
    let (name, st) = (g("Name"), g("Status"));
    let number = i.t("voltageSensorValue") && looks_like_number(&g("Value"));
    let v = if number { i.f2("voltageSensorValue") } else { g("Value") };
    i.info(cx, format!("voltage {name} is {st} ({v} {})", g("Unit")));
    sensor_state(i, cx, &st);
    if number {
        cx.perf(perf(format!("voltage{name}"), i.get("voltageSensorValue").clone()));
    }
}
fn powersupply_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("powerSupplyStatus");
    if st == "Dummy" {
        return;
    }
    i.info(cx, format!("power supply {} status is {st}", i.d("powerSupplyIndex")));
    i.add(cx, match st.as_str() {
        // there are power supplies which never say Up
        "Up" | "Present" => OK,
        "Down" => CRITICAL,
        _ => UNKNOWN,
    });
}

// ---------------------------------------------------------------- cluster, firewall, vpn

fn ha(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, M, "haStarted haState haStatShort haStatLong");
    let started = me.is("haStarted", "yes");
    let healthy = me.is("haStatShort", "OK");
    let warn = cx.mitigate(WARNING);
    if cx.m("device::ha::role") {
        if cx.opts.t("role").is_none() {
            cx.opts.set("role", Some("active".into()));
        }
        let role = cx.o("role").unwrap_or_default();
        let state = me.s("haState");
        let state = state.strip_suffix('\n').unwrap_or(&state);
        me.info(cx, "checking ha");
        let not = if started { "" } else { "not " };
        let t = format!("ha {not}started, role is {state}, status is {}", me.s("haStatShort"));
        me.info(cx, t.clone());
        if !started {
            me.msg(cx, warn, "ha was not started");
        } else if !healthy {
            let l = cx.mitigate(CRITICAL);
            me.msg(cx, l, t);
        } else if state != role {
            me.msg(cx, warn, t);
            me.msg(cx, warn, format!("expected role {role}"));
        } else {
            me.ok(cx);
        }
        return;
    }
    if started {
        let l = cx.tab(M, "haProblemTable", &PROBLEM);
        Comp::new(&SUB).with("problems", l).run(cx);
        if !healthy {
            me.msg(cx, CRITICAL, me.s("haStatLong"));
        }
        if cx.code() == OK {
            cx.reduce("ha system has no problems");
        }
    } else {
        me.msg(cx, warn, "ha was not started");
    }
    cx.perf(perf("ha_started", started as i32));
    cx.perf(perf("ha_healthy", healthy as i32));
}
fn problem_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("haProblemStatus");
    i.info(cx, format!("{} has status {st}", i.s("haProblemName")));
    if st != "OK" {
        i.critical(cx);
    }
}

fn firewall(cx: &mut Cx, vsx: bool) {
    let mut me = Item::new(&SUB);
    me.objs(cx, M, "fwModuleState fwPolicyName fwNumConn");
    let policy = me.s("fwPolicyName");
    let connections = cx.m("device::fw::policy::connections");
    let mut systems = vec![];
    if vsx && connections {
        systems = cx.tab(M, "vsxCountersTable", &VSX);
        let status = cx.tab(M, "vsxStatusTable", &TABLEITEM);
        for i in &mut systems {
            let id = i.s("vsxCountersVSId");
            status.iter().filter(|s| s.is("vsxStatusVSId", &id)).for_each(|s| i.copy_from(s));
        }
        me.set("fwNumConn", systems.iter().map(|i| i.n("vsxCountersConnNum")).sum::<f64>());
    }
    me.info(cx, "checking fw module");
    if !me.is("fwModuleState", "Installed") {
        me.msg(cx, CRITICAL, format!("fw module is {policy}"));
    } else if connections {
        // the name of the threshold and the label are not the same in the original
        let m = if vsx { "fwNumConn" } else { "default" };
        cx.set_th(m, 20000, 23000);
        let l = cx.check_th(m, me.n("fwNumConn"));
        me.msg(cx, l, format!("policy {policy} has {} open connections", me.s("fwNumConn")));
        cx.perf(perf("fw_policy_numconn", me.get("fwNumConn").clone()));
        Comp::new(&SUB).with("vsxs", systems).run(cx);
    } else if let Some(name) = cx.opts.t("name").map(String::from) {
        if name == policy {
            me.msg(cx, OK, format!("fw policy is {policy}"));
        } else {
            me.msg(cx, CRITICAL, format!("fw policy is {policy}, expected {name}"));
        }
    } else {
        me.msg(cx, UNKNOWN, "please specify a policy with --name");
    }
}
fn vsx_check(i: &mut Item, cx: &mut Cx) {
    let (name, n) = (i.s("vsxStatusVsName"), i.s("vsxCountersConnNum"));
    let label = format!("vsx_{name}_numconn");
    cx.set_th(&label, 20000, 23000);
    let l = cx.check_th(&label, i.n("vsxCountersConnNum"));
    i.msg(cx, l, format!("vsx {name} has {n} open connections"));
    cx.perf(perf(label, i.get("vsxCountersConnNum").clone()));
}

/// Column names of the two tunnel tables
fn tunnel_key(i: &Item, k: &str) -> String {
    let p = if i.class.name == "PermanentTunnel" { "permanentTunnel" } else { "tunnel" };
    format!("{p}{k}")
}
fn vpn(cx: &mut Cx) {
    let wanted = |i: &Item, cx: &Cx| {
        cx.filter_name(&i.s(&tunnel_key(i, "PeerIpAddr"))) || cx.filter_name(&i.s(&tunnel_key(i, "PeerObjName")))
    };
    let l = cx.tab_f(M, "tunnelTable", &TUNNEL, &wanted);
    let p = cx.tab_f(M, "permanentTunnelTable", &PERMANENT, &wanted);
    if l.is_empty() && p.is_empty() {
        cx.ok("no tunnels configured");
    } else {
        Comp::new(&SUB).with("permanenttunnels", p).with("tunnels", l).run(cx);
    }
}
fn tunnel_finish(i: &mut Item, cx: &mut Cx) {
    let [addr, name, state] = ["PeerIpAddr", "PeerObjName", "State"].map(|k| tunnel_key(i, k));
    if let Some(c) = re::caps(r"^(\d+\.\d+\.\d+\.\d+)", &i.flat()) {
        i.or_set(&addr, c[1].clone());
    }
    i.or_set(&name, i.s(&addr));
    if !i.defined(&state) {
        let v = cx.obj_i(M, &state, &i.s(&addr));
        i.set(&state, v);
    }
}
fn tunnel_check(i: &mut Item, cx: &mut Cx) {
    let (name, st) = (i.s(&tunnel_key(i, "PeerObjName")), i.s(&tunnel_key(i, "State")));
    let what = if i.class.name == "PermanentTunnel" { "permanent tunnel" } else { "tunnel" };
    i.info(cx, format!("{what} to {name} is {st}"));
    i.add(cx, if st == "destroy" || st == "down" { CRITICAL } else { OK });
}
