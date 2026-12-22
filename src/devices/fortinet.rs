//! Fortinet FortiGate and FortiMail
use super::generic::{not_implemented, no_such_mode};
use crate::class;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{d, f2, out, perf, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;

const M: &str = "FORTINET-FORTIGATE-MIB";
const MAIL: &str = "FORTINET-FORTIMAIL-MIB";

class!(SUB, "Subsystem");
class!(SENSOR, "Sensor", sensor_finish, sensor_check);
class!(FAN, "Fan", nop, alarm_check);
class!(TEMPERATURE, "Temperature", nop, alarm_check);
class!(VOLTAGE, "Voltage", nop, alarm_check);
class!(POWERSUPPLY, "Powersupply", nop, alarm_check);
class!(VRRP, "Vrrp", nop, vrrp_check);
class!(TUNNEL, "Tunnel", nop, tunnel_check);

pub fn init(cx: &mut Cx) {
    let mail = cx.implements("FORTINET-FORTIMAIL-MIB");
    if mail || !cx.implements(M) {
        if !mail && !re::isi("FortiMail", &cx.productname) {
            crate::plugin::out(&format!("Model {} is not implemented\n", cx.productname));
            std::process::exit(3);
        }
        return fortimail(cx);
    }
    if cx.m("device::hardware::health") {
        let l = cx.tab(M, "fgHwSensorTable", &SENSOR);
        Comp::new(&SUB).with("sensors", l).run(cx);
        disk(cx);
        if cx.code() == OK {
            cx.ok("environmental hardware working fine");
        }
    } else if cx.m("device::hardware::load") {
        let mut me = Item::new(&SUB);
        me.objs(cx, M, "fgSysCpuUsage");
        me.info(cx, "checking cpus");
        usage(&mut me, cx, "cpu", "fgSysCpuUsage");
    } else if cx.m("device::hardware::memory") {
        let mut me = Item::new(&SUB);
        me.objs(cx, M, "fgSysMemUsage");
        me.info(cx, "checking memory");
        if me.defined("fgSysMemUsage") {
            usage(&mut me, cx, "memory", "fgSysMemUsage");
        } else {
            me.msg(cx, UNKNOWN, "cannot aquire memory usage");
        }
    } else if cx.m("device::ha::") {
        ha(cx);
    } else if cx.m("device::vpn::") {
        vpn(cx);
    } else if cx.m("device::vrrp") {
        vrrp(cx);
    } else {
        no_such_mode(cx);
    }
}

fn usage(me: &mut Item, cx: &mut Cx, what: &str, key: &str) {
    me.info(cx, format!("{what} usage is {}%", me.f2(key)));
    cx.set_default_th(80, 90);
    let l = cx.check_default(me.n(key));
    me.add(cx, l);
    cx.perf(perf(format!("{what}_usage"), me.get(key).clone()).pct());
}

fn disk(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, M, "fgSysDiskUsage fgSysDiskCapacity");
    me.info(cx, "checking disks");
    if !me.t("fgSysDiskCapacity") {
        me.info(cx, "system has no disk");
        return;
    }
    let usage = 100.0 * me.n("fgSysDiskUsage") / me.n("fgSysDiskCapacity");
    me.info(cx, format!("disk is {}% full", f2(usage)));
    cx.set_default_th(80, 90);
    let l = cx.check_default(usage);
    me.add(cx, l);
    cx.perf(perf("disk_usage", usage).pct());
}

/// The table of FortiMail is the same with other names
fn key(i: &Item, k: &str) -> String {
    let p = if i.a.keys().any(|k| k.starts_with("fmlHw")) { "fml" } else { "fg" };
    format!("{p}HwSensorEnt{k}")
}

fn sensor_finish(i: &mut Item, _: &mut Cx) {
    i.or_set(&key(i, "AlarmStatus"), "false");
    if !i.defined(&key(i, "Value")) {
        i.set(&key(i, "Value"), -1);
    }
    if i.is(&key(i, "Value"), "-1") {
        return;
    }
    let name = |p: &str| i.re(&key(i, "Name"), p);
    i.class = if name("Fan") {
        &FAN
    } else if name("PS.*Status|PSU .*|RPS") {
        &POWERSUPPLY
    } else if name(r"(LM75)|(Temp)|(^(TD|TR)\d+)|(DTS\d+)") {
        &TEMPERATURE
    } else if name(r"(VOUT)|(VIN)|(VCC)|(P\d+V\d+)|(_\d+V\d+_)|(DDR)|(VCORE)|(DVDD)") {
        &VOLTAGE
    } else {
        &SENSOR
    };
}
fn sensor_check(i: &mut Item, cx: &mut Cx) {
    let name = i.s(&key(i, "Name"));
    if i.is(&key(i, "Value"), "-1") {
        i.info(cx, format!("{name} is not installed"));
        return;
    }
    i.info(cx, format!("sensor {name} alarm status is {}", i.s(&key(i, "AlarmStatus"))));
    if i.is(&key(i, "AlarmStatus"), "true") {
        i.critical(cx);
    }
    if i.t(&key(i, "Value")) {
        cx.perf(perf(format!("sensor_{name}"), i.get(&key(i, "Value")).clone()));
    }
}
fn alarm_check(i: &mut Item, cx: &mut Cx) {
    let name = i.s(&key(i, "Name"));
    let (prefix, label) = match i.class.name {
        "Fan" => ("Fan ", "rpm"),
        "Temperature" => ("Temp ", "temp"),
        "Voltage" => ("", "volt"),
        _ => ("", ""),
    };
    let prefix = if re::isi(prefix.trim(), &name) { "" } else { prefix };
    i.info(cx, format!("{prefix}{name} alarm status is {}", i.s(&key(i, "AlarmStatus"))));
    if i.is(&key(i, "AlarmStatus"), "true") {
        i.critical(cx);
    }
    if !label.is_empty() {
        cx.perf(perf(format!("{label}_{name}"), i.get(&key(i, "Value")).clone()));
    }
}

fn ha(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, "FORTINET-CORE-MIB", "fnSysSerial");
    me.objs(cx, M, "fgHaSystemMode");
    let nodes = cx.tab(M, "fgHaStatsTable", &TABLEITEM);
    let role = cx.o("role").filter(|r| !r.is_empty() && r != "0").unwrap_or("master".into());
    let (serial, setup) = (me.s("fnSysSerial"), me.s("fgHaSystemMode"));
    if setup == "standalone" {
        let l = cx.mitigate(WARNING);
        me.msg(cx, l, "this is a standalone system");
        return;
    }
    let count = nodes.len();
    for mut n in nodes.into_iter().filter(|n| n.is("fgHaStatsSerial", &serial)) {
        if cx.mode == "device::ha::role" {
            let primary =
                n.s(if n.has("fgHaStatsMasterSerial") { "fgHaStatsMasterSerial" } else { "fgHaStatsPrimarySerial" });
            let mine = if primary == serial { "master" } else { "slave" };
            n.info(cx, format!("this is a {mine} node in a {setup} setup"));
            if role != "master" && role != "slave" {
                n.msg(cx, UNKNOWN, "role must be master or slave");
            } else {
                n.add(cx, if role == mine { OK } else { CRITICAL });
            }
        } else if cx.mode == "device::ha::status" {
            let st = n.s("fgHaStatsSyncStatus");
            n.info(cx, format!("ha sync status is {st}"));
            n.add(cx, if st == "synchronized" { OK } else { CRITICAL });
        }
    }
    cx.set_opt_th("num_nodes", Some("2:".into()), None);
    me.info(cx, format!("cluster has {count} nodes"));
    let l = cx.check_th("num_nodes", count as f64);
    me.add(cx, l);
}

fn vpn(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    if cx.mode == "device::vpn::sessions" {
        me.objs(cx, M, "fgSysSesCount");
        me.info(cx, "checking vpn sessions");
        let n = me.n("fgSysSesCount");
        me.info(cx, format!("{} vpn sessions", d(n)));
        cx.set_default_th(25000, 50000);
        let l = cx.check_default(n);
        me.add(cx, l);
        cx.perf(perf("vpn_session_count", me.get("fgSysSesCount").clone()));
    } else if cx.mode == "device::vpn::status" {
        let l = cx.tab_f(M, "fgVpnTunTable", &TUNNEL, &|i, cx| cx.filter_name(&i.s("fgVpnTunEntRemGwyIp")));
        if l.is_empty() {
            me.msg(cx, UNKNOWN, "no tunnels found");
        } else {
            Comp::new(&SUB).with("tunnels", l).run(cx);
        }
    }
}
fn tunnel_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("fgVpnTunEntStatus");
    i.info(cx, format!("tunnel to {} ({}) is {st}", i.s("fgVpnTunEntRemGwyIp"), i.s("fgVpnTunEntPhase2Name")));
    i.add(cx, if st == "up" { OK } else { CRITICAL });
}

fn normal_role(r: &str) -> String {
    if re::isi("^(master|primary)$", r) {
        "master".into()
    } else if re::isi("^(slave|secondary|backup)$", r) {
        "backup".into()
    } else {
        r.into()
    }
}
fn vrrp(cx: &mut Cx) {
    Item::new(&SUB).info(cx, "checking vrrp interfaces");
    let mut l = cx.tab_f(M, "fgIntfVrrpTable", &VRRP, &|i, cx| cx.filter_name(&i.s("fgIntfVrrpEntIfName")));
    let g = |i: &Item, k: &str| i.s(&format!("fgIntfVrrpEnt{k}"));
    if cx.m("device::vrrp::list") {
        for i in &l {
            let (id, name) = (g(i, "VrId"), g(i, "IfName"));
            out(&format!("name(vrid:if)={id}:{name} grp={} state={} ip={}\n", g(i, "GrpId"), g(i, "State"), g(i, "VrIp")));
        }
    } else if cx.m("device::vrrp::failover") {
        // the original asks the subsystem, not the device, so there is no other try
        not_implemented(cx);
    } else if l.is_empty() {
        cx.unknown("no VRRP interfaces found");
    } else {
        if cx.opts.t("role").is_none() {
            cx.opts.set("role", Some("master".into()));
        }
        l.iter_mut().for_each(|i| i.check(cx));
    }
}
fn vrrp_check(i: &mut Item, cx: &mut Cx) {
    let g = |k: &str| i.s(&format!("fgIntfVrrpEnt{k}"));
    let st = g("State");
    let name = format!("vrrp {} on interface {} ({})", g("VrId"), g("IfName"), g("VrIp"));
    let role = cx.o("role").unwrap_or_default();
    i.info(cx, format!("{name} state is {st}"));
    if role.split(',').any(|r| normal_role(r) == normal_role(&st)) {
        i.ok(cx);
    } else {
        i.msg(cx, CRITICAL, format!("state in {name} is {st} instead of {role}"));
    }
}

// ---------------------------------------------------------------- FortiMail

fn fortimail(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    if cx.m("device::hardware::health") {
        me.objs(cx, MAIL, "fmlSysEventCode fmlRAIDCode fmlRAIDDevName fmlHwSensorCount fmlSysLogDiskUsage fmlSysMailDiskUsage");
        if me.n("fmlHwSensorCount") == 0.0 {
            cx.ok("no sensors found");
        } else {
            let l = cx.tab(MAIL, "fmlHwSensorTable", &SENSOR);
            Comp::new(&SUB).with("sensors", l).run(cx);
        }
        me.info(cx, "checking disks");
        cx.set_default_th(80, 90);
        for (what, key) in [("log", "fmlSysLogDiskUsage"), ("mail", "fmlSysMailDiskUsage")] {
            if me.defined(key) {
                me.info(cx, format!("{what} disk is {}% full", me.f2(key)));
                let l = cx.check_default(me.n(key));
                me.add(cx, l);
                cx.perf(perf(format!("{what}_disk_usage"), me.get(key).clone()).pct());
            }
        }
        if me.defined("fmlSysEventCode") {
            cx.add(WARNING, format!("System event: {}", me.s("fmlSysEventCode")));
        }
        if me.defined("fmlRAIDCode") {
            cx.add(WARNING, format!("RAID event: {} on {}", me.s("fmlRAIDCode"), me.s("fmlRAIDDevName")));
        }
        if cx.code() == OK {
            cx.ok("environmental hardware working fine");
        }
    } else if cx.m("device::hardware::load") {
        me.objs(cx, MAIL, "fmlSysCpuUsage fmlSysLoad");
        me.info(cx, "checking cpus");
        usage(&mut me, cx, "cpu", "fmlSysCpuUsage");
        if me.defined("fmlSysLoad") {
            me.info(cx, format!("cpu load is {}", me.f2("fmlSysLoad")));
            cx.perf(perf("cpu_load", me.get("fmlSysLoad").clone()));
        }
    } else if cx.m("device::hardware::memory") {
        me.objs(cx, MAIL, "fmlSysMemUsage");
        me.info(cx, "checking memory");
        if me.defined("fmlSysMemUsage") {
            usage(&mut me, cx, "memory", "fmlSysMemUsage");
        } else {
            me.msg(cx, UNKNOWN, "cannot aquire memory usage");
        }
    } else if cx.m("device::ha::") {
        me.objs(cx, MAIL, "fmlHAMode fmlHAEffectiveMode fmlHAEventId fmlHAUnitIp fmlHAEventReason");
        let (mode, effective) = (me.s("fmlHAMode"), me.s("fmlHAEffectiveMode"));
        me.info(cx, format!("ha mode is {mode}, effective mode is {effective}"));
        if mode == "off" {
            me.msg(cx, OK, "ha is off");
        } else if mode == effective {
            me.msg(cx, OK, "ha status is ok");
        } else {
            me.msg(cx, CRITICAL, "ha status is not effective");
        }
        if me.defined("fmlHAEventId") {
            let g = |k: &str| me.s(k);
            let t = format!("HA event: {} on {} ({})", g("fmlHAEventId"), g("fmlHAUnitIp"), g("fmlHAEventReason"));
            me.msg(cx, WARNING, t);
        }
    } else {
        no_such_mode(cx);
    }
}
