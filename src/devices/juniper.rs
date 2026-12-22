//! Juniper: JunOS switches and routers, SRX, NetScreen and MAG/IVE gateways
use super::generic::no_such_mode;
use super::host;
use crate::class;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{perf, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;
use crate::snmpglue::merge;

const M: &str = "JUNIPER-MIB";
const SPU: &str = "JUNIPER-SRX5000-SPU-MONITORING-MIB";
/// sysObjectID of gateways which don't tell in their description what they are
pub const IVE: &str = "1.3.6.1.4.1.12532.252.5.1";

class!(SUB, "Subsystem");
class!(LED, "Led", nop, led_check);
class!(OPERATING, "Operating", nop, operating_check);
class!(ENGINE, "Engine", nop, engine_check);
class!(CPU, "OperatingItem", nop, cpu_check);
class!(SPUCPU, "OperatingItem2", nop, spucpu_check);
class!(BUFFER, "OperatingItem", nop, buffer_check);
class!(SPUMEM, "OperatingItem2", nop, spumem_check);
class!(FAN, "Fan", nop, fan_check);
class!(POWER, "Power", nop, power_check);
class!(SLOT, "Slot", nop, slot_check);
class!(TEMPERATURE, "Temperature", nop, temperature_check);
class!(MEMBER, "Member", nop, member_check);

pub fn init(cx: &mut Cx) {
    let name = cx.productname.clone();
    let n = |p: &str| re::isi(p, &name);
    if cx.m("device::bgp") {
        // The original has a check for JUNOS-BGP4V2-MIB, but it does not know the
        // id of this MIB and never uses it. It runs the generic one, twice.
        no_such_mode(cx);
        no_such_mode(cx);
    } else if n(r"Juniper.*MAG-(SM)?\d+") {
        ive(cx);
    } else if n("srx") {
        junos(cx, true, true);
    } else if n("NetScreen") {
        netscreen(cx);
    } else if cx.implements(M) {
        junos(cx, false, true);
    } else if n("JunOS") {
        junos(cx, false, false);
    } else if cx.implements("NETSCREEN-PRODUCTS-MIB") {
        netscreen(cx);
    } else if cx.obj_i("MIB-2-MIB", "sysObjectID", "0").str().trim_start_matches('.') == IVE {
        ive(cx);
    } else {
        no_such_mode(cx);
    }
}

// ---------------------------------------------------------------- JunOS and SRX

fn junos(cx: &mut Cx, srx: bool, disks: bool) {
    if cx.m("device::hardware::health") {
        environmental(cx, srx);
        if disks {
            // these are always full
            host::hr_environmental_x(cx, "^(/dev/md|junosprocfs)");
            cx.clear_ok();
            if cx.code() == OK {
                cx.ok("environmental hardware working fine");
            }
        }
    } else if cx.m("device::hardware::load") {
        let l = cx.tab_f(M, "jnxOperatingTable", &CPU, &|i, _| {
            if srx { re::isi("engine", &i.s("jnxOperatingDescr")) } else { i.t("jnxOperatingCPU") }
        });
        let spu = cx.tab(SPU, "jnxJsSPUMonitoringObjectsTable", &SPUCPU);
        Comp::new(&SUB).with("monobjects", spu).with("operatins", l).run(cx);
    } else if cx.m("device::hardware::memory") {
        memory(cx, srx);
    } else {
        no_such_mode(cx);
    }
}

fn environmental(cx: &mut Cx, srx: bool) {
    let leds = cx.tab(M, "jnxLEDTable", &LED);
    let mut l = cx.tab(M, "jnxOperatingTable", &OPERATING);
    for t in ["jnxFilledTable", "jnxFruTable", "jnxContentsTable"] {
        let t = cx.tab(M, t, &TABLEITEM);
        merge(&mut l, t);
    }
    if srx {
        for i in &mut l {
            i.class = if i.re("jnxOperatingDescr", "Routing Engine$") { &ENGINE } else { &TABLEITEM };
        }
    }
    // The original also reads JUNIPER-RPS-MIB, but does nothing with it and
    // dies if there is an entry.
    if !srx {
        for (color, count) in [("yellow", "jnxYellowAlarmCount"), ("red", "jnxRedAlarmCount")] {
            let n = cx.obj("JUNIPER-ALARM-MIB", count);
            if n.truthy() {
                cx.add(WARNING, format!("{} {color} alarms found", crate::plugin::d(n.num())));
            }
        }
    }
    Comp::new(&SUB).with("leds", leds).with("operatins", l).run(cx);
}
fn led_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("jnxLEDState");
    i.info(cx, format!("led {} is {st}", i.s("jnxLEDDescr")));
    match st.as_str() {
        "yellow" => i.warning(cx),
        "red" | "amber" => i.critical(cx),
        "green" | "blue" => i.ok(cx),
        _ => {}
    }
}
fn operating_check(i: &mut Item, cx: &mut Cx) {
    if !i.is("jnxFilledState", "filled") {
        return;
    }
    let (descr, st) = (i.s("jnxOperatingDescr"), i.s("jnxOperatingStateOrdered"));
    i.info(cx, format!("{descr} slot state is {st}"));
    match st.as_str() {
        "down" => i.critical(cx),
        "unknown" => i.unknown(cx),
        _ => {}
    }
    if !i.defined("jnxFruState") {
        // the main chassis
        return;
    }
    if !i.is("jnxFruOfflineReason", "none") {
        let l = cx.mitigate(WARNING);
        i.msg(cx, l, format!("offline reason is {}", i.s("jnxFruOfflineReason")));
    }
    if i.t("jnxOperatingTemp") {
        let label = format!("temp_{}", re::all(r"[ \*]+", &descr, "_"));
        cx.perf(perf(label, i.get("jnxOperatingTemp").clone()));
    }
}
fn engine_check(i: &mut Item, cx: &mut Cx) {
    let descr = i.s("jnxOperatingDescr");
    i.info(cx, format!("{descr} temperature is {}", i.f2("jnxOperatingTemp")));
    let label = format!("temp_{descr}");
    cx.set_th(&label, 89, 91);
    let l = cx.check_th(&label, i.n("jnxOperatingTemp"));
    i.add(cx, l);
    cx.perf(perf(label, i.get("jnxOperatingTemp").clone()));
}

fn cpu_check(i: &mut Item, cx: &mut Cx) {
    let descr = i.s("jnxOperatingDescr");
    i.info(cx, format!("{descr} cpu usage is {}%", i.f2("jnxOperatingCPU")));
    i.percent(cx, format!("cpu_{descr}_usage"), "jnxOperatingCPU", "85", "95");
}
fn spucpu_check(i: &mut Item, cx: &mut Cx) {
    let (node, k) = (i.s("jnxJsSPUMonitoringNodeDescr"), "jnxJsSPUMonitoringCPUUsage");
    i.info(cx, format!("packet forwarding {node} cpu usage is {}%", i.f2(k)));
    i.percent(cx, format!("pf_cpu_{node}_usage"), k, "80", "95");
}

fn memory(cx: &mut Cx, srx: bool) {
    let mut me = Item::new(&SUB);
    let kernel = "jnxBoxKernelMemoryUsedPercent";
    me.objs(cx, M, kernel);
    let mut l = cx.tab_f(M, "jnxOperatingTable", &BUFFER, &|i, _| {
        if srx { re::isi("engine", &i.s("jnxOperatingDescr")) } else { i.t("jnxOperatingBuffer") }
    });
    l.iter_mut().for_each(|i| i.set("what", if srx { "routing engine " } else { "" }));
    let spu = cx.tab(SPU, "jnxJsSPUMonitoringObjectsTable", &SPUMEM);
    Comp::new(&SUB).with("objects", spu).with("operatins", l).run(cx);
    if if srx { me.has(kernel) } else { me.t(kernel) } {
        me.info(cx, format!("kernel memory usage is {}%", me.f2(kernel)));
        me.percent(cx, "kernel_memory_usage".into(), kernel, "90", "95");
    }
}
fn buffer_check(i: &mut Item, cx: &mut Cx) {
    let descr = i.s("jnxOperatingDescr");
    i.info(cx, format!("{}{descr} buffer usage is {}%", i.s("what"), i.f2("jnxOperatingBuffer")));
    i.percent(cx, format!("buffer_{descr}_usage"), "jnxOperatingBuffer", "80", "95");
}
fn spumem_check(i: &mut Item, cx: &mut Cx) {
    let (node, k) = (i.s("jnxJsSPUMonitoringNodeDescr"), "jnxJsSPUMonitoringMemoryUsage");
    i.info(cx, format!("packet forwarding {node} memory usage is {}%", i.f2(k)));
    i.percent(cx, format!("pf_mem_{node}_usage"), k, "80", "95");
}

// ---------------------------------------------------------------- NetScreen

fn netscreen(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    if cx.m("device::hardware::load") {
        me.objs(cx, "NETSCREEN-RESOURCE-MIB", "nsResCpuAvg");
        me.info(cx, "checking cpus");
        simple(cx, &mut me, "cpu usage is", "nsResCpuAvg", "cpu_usage", 50, 90);
    } else if cx.m("device::hardware::memory") {
        me.objs(cx, "NETSCREEN-RESOURCE-MIB", "nsResMemAllocate nsResMemLeft");
        let used = me.n("nsResMemAllocate");
        let total = used + me.n("nsResMemLeft");
        me.info(cx, "checking memory");
        if total == 0.0 {
            return me.msg(cx, UNKNOWN, "cannot aquire memory usage");
        }
        me.set("mem_usage", used / total * 100.0);
        simple(cx, &mut me, "memory usage is", "mem_usage", "memory_usage", 80, 90);
    } else if cx.m("device::hardware::health") {
        for (name, table, class) in [
            ("fans", "nsFanTable", &FAN),
            ("power", "nsPowerTable", &POWER),
            ("slots", "nsSlotTable", &SLOT),
            ("temperatures", "nsTemperatureTable", &TEMPERATURE),
        ] {
            let l = cx.tab("NETSCREEN-CHASSIS-MIB", table, class);
            Comp::new(&SUB).with(name, l).run(cx);
        }
    } else if cx.m("device::ha::status") {
        let l = cx.tab("NETSCREEN-NSRP-MIB", "nsrpVsdMemberTable", &MEMBER);
        Comp::new(&SUB).with("members", l).run(cx);
    } else {
        no_such_mode(cx);
    }
}
/// A single percentage of the device
fn simple(cx: &mut Cx, me: &mut Item, text: &str, key: &str, label: &str, warn: i32, crit: i32) {
    me.info(cx, format!("{text} {}%", me.f2(key)));
    cx.set_default_th(warn, crit);
    let l = cx.check_default(me.n(key));
    me.add(cx, l);
    cx.perf(perf(label, me.get(key).clone()).pct());
}
fn good_or_fail(i: &mut Item, cx: &mut Cx, st: &str) {
    match st {
        "good" => i.ok(cx),
        "fail" => i.warning(cx),
        _ => {}
    }
}
fn fan_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("nsFanStatus");
    i.info(cx, format!("fan {} ({}) is {st}", i.s("nsFanId"), i.s("nsFanDesc")));
    good_or_fail(i, cx, &st);
}
fn power_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("nsPowerStatus");
    let descr = if i.t("nsPowerDesc") { format!(" ({})", i.s("nsPowerDesc")) } else { String::new() };
    i.info(cx, format!("power supply {}{descr} is {st}", i.s("nsPowerId")));
    good_or_fail(i, cx, &st);
}
fn slot_check(i: &mut Item, cx: &mut Cx) {
    let (typ, id, st) = (i.s("nsSlotType"), i.s("nsSlotId"), i.s("nsSlotStatus"));
    i.info(cx, format!("{typ} slot {id} ({}) is {st}", i.s("nsSlotSN").trim_start()));
    good_or_fail(i, cx, &st);
}
fn temperature_check(i: &mut Item, cx: &mut Cx) {
    let id = i.s("nsTemperatureId");
    i.info(cx, format!("temperature {id} ({}) is {}C", i.s("nsTemperatureDesc"), i.s("nsTemperatureCur")));
    i.ok(cx);
    cx.perf(perf(format!("temp_{id}"), i.get("nsTemperatureCur").clone()));
}
fn member_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("nsrpVsdMemberStatus");
    i.info(cx, format!("vsd member {}_{} has status {st}", i.s("nsrpVsdMemberGroupId"), i.s("nsrpVsdMemberUnitId")));
    i.add(cx, if re::is("(undefined|init|ineligible|inoperable)", &st) { CRITICAL } else { OK });
}

// ---------------------------------------------------------------- MAG/IVE

fn ive(cx: &mut Cx) {
    const M: &str = "JUNIPER-IVE-MIB";
    let mut me = Item::new(&SUB);
    if cx.m("device::hardware::health") {
        me.objs(cx, M, "diskFullPercent iveTemperature fanDescription psDescription raidDescription");
        me.info(cx, "checking disks");
        me.info(cx, format!("disk is {}% full", me.f2("diskFullPercent")));
        cx.set_default_th(80, 90);
        let l = cx.check_default(me.n("diskFullPercent"));
        me.add(cx, l);
        cx.perf(perf("disk_usage", me.get("diskFullPercent").clone()).pct());
        me.info(cx, format!("temperature is {} deg", me.f2("iveTemperature")));
        if me.t("iveTemperature") {
            cx.perf(perf("temperature", me.get("iveTemperature").clone()).wc("", ""));
        }
        for (k, bad) in [("fanDescription", "failed|threshold"), ("psDescription", "failed"), ("raidDescription", "failed|unknown")] {
            if me.re(k, bad) {
                me.msg(cx, CRITICAL, me.s(k));
            }
        }
        if cx.code() == OK {
            cx.ok("environmental hardware working fine");
        }
    } else if cx.m("device::hardware::load") {
        me.objs(cx, M, "iveCpuUtil");
        me.info(cx, "checking cpus");
        simple(cx, &mut me, "cpu usage is", "iveCpuUtil", "cpu_usage", 50, 90);
    } else if cx.m("device::hardware::memory") {
        me.objs(cx, M, "iveMemoryUtil iveSwapUtil");
        let (mem, swap) = (me.f2("iveMemoryUtil"), me.f2("iveSwapUtil"));
        me.info(cx, "checking memory");
        me.info(cx, format!("memory usage is {mem}%, swap usage is {swap}%"));
        for (what, key, warn, crit) in [("memory", "iveMemoryUtil", 90, 95), ("swap", "iveSwapUtil", 5, 10)] {
            cx.set_default_th(warn, crit);
            let l = cx.check_default(me.n(key));
            me.msg(cx, l, format!("{what} usage is {}%", me.f2(key)));
            cx.perf(perf(format!("{what}_usage"), me.get(key).clone()).pct());
        }
    } else if cx.m("device::users") {
        let users = [
            ("sslconns", "iveSSLConnections"),
            ("web_users", "signedInWebUsers"),
            ("mail_users", "signedInMailUsers"),
            ("meeting_users", "meetingUserCount"),
            ("concurrent_users", "iveConcurrentUsers"),
            ("cluster_concurrent_users", "clusterConcurrentUsers"),
        ];
        for (_, k) in users {
            me.objs(cx, M, k);
            if !me.defined(k) {
                me.set(k, 0);
            }
        }
        let t = format!(
            "Users: sslconns={} cluster={}, node={}, web={}, mail={}, meeting={}",
            me.d("iveSSLConnections"), me.d("clusterConcurrentUsers"), me.d("iveConcurrentUsers"),
            me.d("signedInWebUsers"), me.d("signedInMailUsers"), me.d("meetingUserCount"),
        );
        me.info(cx, "checking memory");
        me.info(cx, t);
        me.ok(cx);
        for (label, k) in users {
            cx.perf(perf(label, me.get(k).clone()));
        }
    } else {
        no_such_mode(cx);
    }
}
