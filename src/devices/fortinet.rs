//! Fortinet Fortigate
use super::generic::{no_such_mode, not_ported};
use crate::class;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{d, f2, perf, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;

const M: &str = "FORTINET-FORTIGATE-MIB";

class!(SUB, "Subsystem");
class!(SENSOR, "Sensor", sensor_finish, sensor_check);
class!(FAN, "Fan", nop, alarm_check);
class!(TEMPERATURE, "Temperature", nop, alarm_check);
class!(VOLTAGE, "Voltage", nop, alarm_check);
class!(POWERSUPPLY, "Powersupply", nop, alarm_check);
class!(TUNNEL, "Tunnel", nop, tunnel_check);

pub fn init(cx: &mut Cx) {
    let mail = cx.implements("FORTINET-FORTIMAIL-MIB");
    if mail || !cx.implements(M) {
        if !mail && !re::isi("FortiMail", &cx.productname) {
            crate::plugin::out(&format!("Model {} is not implemented\n", cx.productname));
            std::process::exit(3);
        }
        if cx.m("device::hardware") || cx.m("device::ha::") {
            not_ported(cx, "Fortimail");
        }
        return no_such_mode(cx);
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
        not_ported(cx, "Fortinet");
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

fn sensor_finish(i: &mut Item, _: &mut Cx) {
    i.or_set("fgHwSensorEntAlarmStatus", "false");
    if !i.defined("fgHwSensorEntValue") {
        i.set("fgHwSensorEntValue", -1);
    }
    if i.is("fgHwSensorEntValue", "-1") {
        return;
    }
    let name = |p: &str| i.re("fgHwSensorEntName", p);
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
    let name = i.s("fgHwSensorEntName");
    if i.is("fgHwSensorEntValue", "-1") {
        i.info(cx, format!("{name} is not installed"));
        return;
    }
    i.info(cx, format!("sensor {name} alarm status is {}", i.s("fgHwSensorEntAlarmStatus")));
    if i.is("fgHwSensorEntAlarmStatus", "true") {
        i.critical(cx);
    }
    if i.t("fgHwSensorEntValue") {
        cx.perf(perf(format!("sensor_{name}"), i.get("fgHwSensorEntValue").clone()));
    }
}
fn alarm_check(i: &mut Item, cx: &mut Cx) {
    let name = i.s("fgHwSensorEntName");
    let (prefix, label) = match i.class.name {
        "Fan" => ("Fan ", "rpm"),
        "Temperature" => ("Temp ", "temp"),
        "Voltage" => ("", "volt"),
        _ => ("", ""),
    };
    let prefix = if re::isi(prefix.trim(), &name) { "" } else { prefix };
    i.info(cx, format!("{prefix}{name} alarm status is {}", i.s("fgHwSensorEntAlarmStatus")));
    if i.is("fgHwSensorEntAlarmStatus", "true") {
        i.critical(cx);
    }
    if !label.is_empty() {
        cx.perf(perf(format!("{label}_{name}"), i.get("fgHwSensorEntValue").clone()));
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
