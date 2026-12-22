//! HOST-RESOURCES-MIB, UCD-SNMP-MIB, LM-SENSORS-MIB and generic linux servers.
use super::generic::no_such_mode;
use crate::class;
use crate::item::{nop, Comp, Item, TABLEITEM};
use crate::plugin::{d, f2, human, perf, timeticks, Cx};
use crate::plugin::{CRITICAL, OK, UNKNOWN, WARNING};
use crate::re;
use crate::value::Val;

class!(CPU, "Cpu", nop, cpu_check);
class!(DEVICE, "Device", device_finish, device_check);
class!(STORAGE, "Storage", storage_finish, storage_check);
class!(RAM, "Ram", nop, ram_check);
class!(LOAD, "Load", nop, load_check);
class!(PROCESS, "Process", nop, process_check);
class!(DISK, "Disk", nop, disk_check);
class!(LMFAN, "Fan", nop, lmfan_check);
class!(LMTEMP, "Temperature", lmtemp_finish, lmtemp_check);
class!(CLOCK, "ClockSubsystem");
class!(SUB, "Subsystem");

// ---------------------------------------------------------------- HOST-RESOURCES-MIB

pub fn hr_cpu(cx: &mut Cx) {
    let mut l = cx.tab("HOST-RESOURCES-MIB", "hrProcessorTable", &CPU);
    for (n, i) in l.iter_mut().enumerate() {
        i.set("hrProcessorIndex", n);
    }
    Comp::new(&SUB).with("cpus", l).run(cx);
}
fn cpu_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("hrProcessorIndex");
    i.info(cx, format!("cpu {n} is {}%", i.f2("hrProcessorLoad")));
    cx.set_default_th(80, 90);
    let l = cx.check_default(i.n("hrProcessorLoad"));
    i.add(cx, l);
    cx.perf(perf(format!("cpu_{n}_usage"), i.get("hrProcessorLoad").clone()).pct());
}

fn device_finish(i: &mut Item, _: &mut Cx) {
    let t = i.s("hrDeviceType");
    let mut id = i.flat();
    if t == "hrDeviceNetwork" {
        if let Some(c) = re::caps("network interface (.*)", &i.s("hrDeviceDescr")) {
            id = c[1].clone();
        }
    }
    i.iname = Some(format!("{}_{id}", t.to_uppercase()));
    if !i.t("hrDeviceStatus") && (i.re("hrDeviceDescr", "Guessing") || t == "hrDeviceDiskStorage") {
        i.set("hrDeviceStatus", "running");
    }
}
fn device_check(i: &mut Item, cx: &mut Cx) {
    const PSEUDO: &[&str] = &[
        "sysfs", "sunrpc", "devtmpfs", "securityfs", "cgroup", "pstore", "configfs", "selinuxfs", "mqueue", "hugetlbfs",
        "systemd-1", "debugfs", "binfmt_misc", "overlay", "shm", "rootfs", "fusectl", "bpf", "logtmpfs", "tracefs",
    ];
    let (t, descr, st) = (i.s("hrDeviceType"), i.s("hrDeviceDescr"), i.s("hrDeviceStatus"));
    i.info(cx, format!("{t} ({descr}) has status {st}"));
    let ignore = match t.as_str() {
        "hrDeviceDiskStorage" => PSEUDO.contains(&descr.as_str()) || descr.contains("CDROM") || descr.contains(":/"),
        "hrDeviceNetwork" => descr == "sit0" || descr == "ip_vti0",
        _ => false,
    };
    let l = if st.contains("warning") || st.contains("testing") {
        WARNING
    } else if st.contains("down") && !ignore {
        CRITICAL
    } else if st.contains("unknown") {
        UNKNOWN
    } else {
        OK
    };
    i.add(cx, l);
}

fn storage_finish(i: &mut Item, _: &mut Cx) {
    let descr = i.s("hrStorageDescr");
    i.set("name", descr.clone());
    if let Some(c) = re::caps(r"(.*?),*\s+mounted on:\s+(.*)", &descr) {
        let dev = if c[1].starts_with("dev") { "devfs" } else { &c[1] };
        i.set("name", format!("{dev}_{}", c[2]));
        i.set("device", dev);
    }
    let special = descr == "/dev"
        || descr.starts_with("devfs")
        || descr.contains("cdrom")
        || descr.ends_with("iso")
        || i.n("hrStorageSize") == 0.0;
    i.set("special", special as i32);
    let bind = r"^(/var/lib/kubelet/pods/.*/volumes/.*|/var/lib/kubelet/pods/.*/volume-subpaths/.*|/run/k3s/containerd/.*/sandboxes/.*)$";
    i.set("bindmount", re::is(bind, &descr) as i32);
}
fn storage_check(i: &mut Item, cx: &mut Cx) {
    let size = i.n("hrStorageSize");
    let free = if size == 0.0 { 100.0 } else { 100.0 - 100.0 * i.n("hrStorageUsed") / size };
    let t = format!("storage {} ({}) has {}% free space left", i.s("hrStorageIndex"), i.s("hrStorageDescr"), f2(free));
    i.info(cx, t);
    let m = format!("{}_free_pct", i.s("name"));
    if i.t("special") {
        cx.set_th(&m, "0:", "0:");
    } else {
        cx.set_th(&m, "10:", "5:");
    }
    let l = cx.check_th(&m, free);
    i.add(cx, l);
    cx.perf(perf(m, free).pct());
}

/// ignore: devices which are always full
pub fn hr_disks(cx: &mut Cx, ignore: &str) {
    cx.maxrep = 1;
    let mut l =
        cx.tab_f("HOST-RESOURCES-MIB", "hrStorageTable", &STORAGE, &|i, _| i.is("hrStorageType", "hrStorageFixedDisk"));
    l.retain(|i| !i.t("bindmount"));
    if !ignore.is_empty() {
        l.iter_mut().for_each(|i| i.blacklisted = i.has("device") && i.re("device", ignore));
    }
    Comp::new(&SUB).with("storages", l).run(cx);
}
/// Items for devices which show other values, too
pub fn fixed_disks(cx: &mut Cx) -> Vec<Item> {
    cx.tab_f("HOST-RESOURCES-MIB", "hrStorageTable", &STORAGE, &|i, _| i.is("hrStorageType", "hrStorageFixedDisk"))
}

pub fn clock(cx: &mut Cx) {
    let mut me = Item::new(&CLOCK);
    me.objs(cx, "HOST-RESOURCES-MIB", "hrSystemDate");
    if me.is_blacklisted(cx) || !me.t("hrSystemDate") {
        return;
    }
    let diff = me.n("hrSystemDate") - crate::plugin::now() as f64;
    me.info(cx, format!("monitoring clock and device clock differ by {}s", d(diff)));
    cx.set_th("clock_deviation", 60, 120);
    let l = cx.check_th("clock_deviation", diff.abs());
    me.add(cx, l);
    cx.perf(perf("clock_deviation", diff));
}

pub fn hr_environmental(cx: &mut Cx) {
    hr_environmental_x(cx, "");
}
pub fn hr_environmental_x(cx: &mut Cx, ignore: &str) {
    hr_disks(cx, ignore);
    cx.maxrep = 1;
    let l = cx.tab("HOST-RESOURCES-MIB", "hrDeviceTable", &DEVICE);
    cx.maxrep = 25;
    Comp::new(&SUB).with("devices", l).run(cx);
    cx.reduce_short("environmental hardware working fine");
}

pub fn hr_mem(cx: &mut Cx) {
    let l = cx.tab_f("HOST-RESOURCES-MIB", "hrStorageTable", &RAM, &|i, _| i.is("hrStorageType", "hrStorageRam"));
    let mut names: Vec<String> = l.iter().map(|i| i.s("hrStorageDescr")).collect();
    names.sort();
    if !re::is(r"RAM_.*RAM \(Buffers\)_.*RAM \(Cache\).*", &names.join("_")) {
        return Comp::new(&SUB).with("storagesram", l).run(cx);
    }
    let g = |n: &str, k: &str| l.iter().rfind(|i| i.is("hrStorageDescr", n)).map_or(0.0, |i| i.n(k));
    let total = g("RAM", "hrStorageSize");
    let used = g("RAM", "hrStorageUsed") - g("RAM (Buffers)", "hrStorageUsed") - g("RAM (Cache)", "hrStorageUsed");
    let usage = if total == 0.0 { 0.0 } else { 100.0 * used / total };
    let mut me = Item::new(&SUB);
    me.info(cx, format!("memory usage is {}%", f2(usage)));
    cx.set_th("memory_usage", 90, 95);
    let lv = cx.check_th("memory_usage", usage);
    me.add(cx, lv);
    cx.perf(perf("memory_usage", usage).pct());
}
fn ram_check(i: &mut Item, cx: &mut Cx) {
    let size = i.n("hrStorageSize");
    let used = if size == 0.0 { 100.0 } else { 100.0 * i.n("hrStorageUsed") / size };
    let descr = i.s("hrStorageDescr");
    i.info(cx, format!("memory {} ({descr}) usage is {}%", i.s("hrStorageIndex"), f2(used)));
    let m = format!("memory_{descr}_usage");
    cx.set_th(&m, 90, 95);
    let l = cx.check_th(&m, used);
    i.add(cx, l);
    cx.perf(perf(m, used).pct());
}

pub fn uptime_message(cx: &mut Cx, up: f64) -> Item {
    let mut me = Item::new(&SUB);
    me.info(cx, format!("device is up since {}", human(up)));
    cx.set_default_th("15:", "5:");
    let l = cx.check_default(up / 60.0);
    me.add(cx, l);
    cx.perf(perf("uptime", up / 60.0).places(0));
    me
}
pub fn hr_uptime(cx: &mut Cx) {
    let up = timeticks(&cx.obj("HOST-RESOURCES-MIB", "hrSystemUptime").str());
    uptime_message(cx, up);
}

// ---------------------------------------------------------------- LM-SENSORS-MIB

pub fn lm_sensors(cx: &mut Cx) {
    let fans = cx.tab("LM-SENSORS-MIB", "lmFanSensorsTable", &LMFAN);
    let temps = cx.tab("LM-SENSORS-MIB", "lmTempSensorsTable", &LMTEMP);
    Comp::new(&SUB).with("fans", fans).with("temperatures", temps).run(cx);
}
fn lmfan_check(i: &mut Item, cx: &mut Cx) {
    i.info(cx, format!("fan {} is {}", i.s("lmFanSensorsDevice"), i.s("lmFanSensorsValue")));
    i.ok(cx);
}
fn lmtemp_finish(i: &mut Item, _: &mut Cx) {
    i.set("lmTempSensorsValue", i.n("lmTempSensorsValue") / 1000.0);
}
fn lmtemp_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("lmTempSensorsDevice");
    i.info(cx, format!("temp {n} is {}C", i.f2("lmTempSensorsValue")));
    i.ok(cx);
    cx.perf(perf(format!("temp_{n}"), i.get("lmTempSensorsValue").clone()));
}

// ---------------------------------------------------------------- UCD-SNMP-MIB

pub fn ucd_cpu(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    let all = ["ssCpuRawUser", "ssCpuRawSystem", "ssCpuRawIdle", "ssCpuRawNice", "ssCpuRawWait", "ssCpuRawKernel", "ssCpuRawInterrupt"];
    me.objs(cx, "UCD-SNMP-MIB", "ssCpuUser ssCpuSystem ssCpuIdle");
    me.objs(cx, "UCD-SNMP-MIB", &all.join(" "));
    let have: Vec<&str> = all.into_iter().filter(|k| me.defined(k)).collect();
    me.valdiff(cx, "cpu", &have);
    let total: f64 = have.iter().map(|k| me.n(&format!("delta_{k}"))).sum();
    let share = |me: &Item, k: &str| if total == 0.0 { 0.0 } else { me.n(&format!("delta_ssCpuRaw{k}")) / total * 100.0 };
    me.info(cx, "checking cpus");
    for k in ["cpu", "User", "System", "Nice", "Wait", "Kernel", "Interrupt"] {
        let v = if k == "cpu" {
            if total == 0.0 { 0.0 } else { 100.0 - share(&me, "Idle") }
        } else if me.defined(&format!("delta_ssCpuRaw{k}")) {
            share(&me, k)
        } else {
            continue;
        };
        let n = k.to_lowercase();
        let m = format!("{n}_usage");
        me.info(cx, format!("{n}{}: {}%", if k == "cpu" { " (total)" } else { "" }, f2(v)));
        let (w, c) = if k == "Wait" { (10, 25) } else { (80, 90) };
        cx.set_th(&m, w, c);
        let l = cx.check_th(&m, v);
        me.add(cx, l);
        cx.perf(perf(m, v).pct());
    }
}

pub fn ucd_load(cx: &mut Cx) {
    let l = cx.tab("UCD-SNMP-MIB", "laTable", &LOAD);
    let mut me = Item::new(&SUB);
    me.info(cx, "checking loads");
    for mut i in l {
        i.check(cx);
    }
}
fn load_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("laNames").to_lowercase();
    cx.set_th(&n, i.get("laConfig").clone(), i.get("laConfig").clone());
    let e = if i.is("laErrorFlag", "error") {
        format!(" (based on thresholds configured in the device: {})", i.s("laErrMessage"))
    } else {
        String::new()
    };
    i.info(cx, format!("{n} is {}{e}", i.f2("laLoad")));
    let l = cx.check_th(&n, i.n("laLoad"));
    i.add(cx, l);
    cx.perf(perf(n, i.get("laLoad").clone()));
}

pub fn ucd_mem(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, "UCD-SNMP-MIB", "memTotalReal memAvailReal memBuffer memCached");
    me.info(cx, "checking memory");
    let total = me.n("memTotalReal");
    if total == 0.0 {
        me.msg(cx, UNKNOWN, "cannot aquire memory usage");
        return;
    }
    let usage = 100.0 - (me.n("memAvailReal") + me.n("memBuffer") + me.n("memCached")) * 100.0 / total;
    me.info(cx, format!("memory usage is {}%", f2(usage)));
    cx.set_th("memory_usage", 80, 90);
    let l = cx.check_th("memory_usage", usage);
    me.add(cx, l);
    cx.perf(perf("memory_usage", usage).pct());
}
pub fn ucd_swap(cx: &mut Cx) {
    let mut me = Item::new(&SUB);
    me.objs(cx, "UCD-SNMP-MIB", "memTotalSwap memAvailSwap memMinimumSwap memSwapError memSwapErrorMsg");
    let total = me.n("memTotalSwap");
    if total == 0.0 {
        return; // this system does not use swap
    }
    let usage = 100.0 - me.n("memAvailSwap") * 100.0 / total;
    me.info(cx, format!("swap usage is {}%", f2(usage)));
    let t = d(100.0 - me.n("memMinimumSwap") * 100.0 / total);
    cx.set_th("swap_usage", t.as_str(), t.as_str());
    let l = cx.check_th("swap_usage", usage);
    me.add(cx, l);
    cx.perf(perf("swap_usage", usage).pct());
    if me.is("memSwapError", "error") {
        let t = format!("SwapError: {}", me.s("memSwapErrorMsg"));
        me.msg(cx, CRITICAL, t);
    }
}

pub fn ucd_processes(cx: &mut Cx) {
    let mut l = cx.tab_f("UCD-SNMP-MIB", "prTable", &PROCESS, &|i, cx| match cx.opts.t("name") {
        None => true,
        Some(n) if cx.regexp() => re::isi(n, &i.s("prNames")),
        Some(n) => n.split(',').any(|n| i.is("prNames", n)),
    });
    let mut me = Item::new(&SUB);
    me.info(cx, "checking processes");
    if l.is_empty() {
        cx.unknown("no processes");
    }
    l.iter_mut().for_each(|i| i.check(cx));
}
fn process_check(i: &mut Item, cx: &mut Cx) {
    let n = i.s("prNames");
    let bad = i.is("prErrorFlag", "error");
    let e = if bad { format!(" ({})", i.s("prErrMessage")) } else { String::new() };
    i.info(cx, format!("{n}: {}{e}", i.d("prCount")));
    let min = if !i.t("prMin") && !i.t("prMax") { "1".to_string() } else { i.d("prMin") };
    let max = if i.t("prMax") && i.n("prMax") >= i.n("prMin") { i.s("prMax") } else { String::new() };
    let t = format!("{min}:{max}");
    cx.set_th(&n, t.as_str(), t.as_str());
    let l = if bad { CRITICAL } else { cx.check_th(&n, i.n("prCount")) };
    i.add(cx, l);
    cx.perf(perf(n, i.get("prCount").clone()));
}

pub fn ucd_disks(cx: &mut Cx) {
    const PATHS: &str = r"^(/host/reboot-cause|/etc/hosts|/etc/hostname|/etc/resolv.conf|/dev/.*|/run/.*|/proc/.*|/sys/.*|)$";
    const DEVS: &str = r"^(tmpfs|sysfs|proc|udev|devpts|rpc_pipefs|nfsd|devfs|/run/k3s/containerd/.*/sandboxes/.*|/var/lib/kubelet/pods/.*/volumes/.*|)$";
    let l = cx.tab_f("UCD-SNMP-MIB", "dskTable", &DISK, &|i, cx| {
        i.t("dskTotal")
            && match cx.opts.t("name") {
                Some(n) if cx.regexp() => re::isi(n, &i.s("dskPath")),
                Some(n) => n.split(',').any(|n| i.is("dskPath", n)),
                None => !i.re("dskDevice", DEVS) && !i.re("dskPath", PATHS) || i.is("dskPath", "/var/tmp"),
            }
    });
    let mut me = Item::new(&SUB);
    me.info(cx, "checking disks");
    if l.is_empty() {
        cx.unknown("no disks");
    }
    for mut i in l {
        i.check(cx);
        if cx.verbose() >= 2 {
            i.dump();
        }
    }
}
fn thousands(n: f64) -> String {
    let s = d(n);
    let mut o = String::new();
    for (p, c) in s.chars().enumerate() {
        if p > 0 && (s.len() - p) % 3 == 0 {
            o.push(',');
        }
        o.push(c);
    }
    o
}
fn disk_check(i: &mut Item, cx: &mut Cx) {
    let big = |k: &str| {
        let (h, l) = (format!("{k}High"), format!("{k}Low"));
        if i.defined(&h) && i.defined(&l) && i.n(&h) > 0.0 {
            Val::N(i.n(&h) * 4294967296.0 + i.n(&l))
        } else {
            i.get(k).clone()
        }
    };
    let (avail, total, used) = (big("dskAvail").num(), big("dskTotal").num(), big("dskUsed"));
    let free = 100.0 * avail / total;
    let (mut warn, mut crit) = ("10:".to_string(), "5:".to_string());
    let (mut wu, mut cu) = ((total * 0.9).trunc(), (total * 0.95).trunc());
    if i.n("dskMinPercent") >= 0.0 {
        warn = format!("{}:", i.d("dskMinPercent"));
        wu = (total * (1.0 - i.n("dskMinPercent") / 100.0)).trunc();
        (crit, cu) = (warn.clone(), wu);
    } else if i.n("dskMinimum") >= 0.0 {
        warn = format!("{:.6}:", i.n("dskMinimum") / total);
        wu = total - i.n("dskMinimum");
        (crit, cu) = (warn.clone(), wu);
    }
    let p = i.s("dskPath");
    let m = format!("{p}_free_pct");
    cx.set_th(&m, warn.as_str(), crit.as_str());
    let bad = i.is("dskErrorFlag", "error");
    let e = if bad { format!(" - {}", i.s("dskErrorMsg")) } else { String::new() };
    i.info(cx, format!("{p} has {} MB left ({}%){e}", thousands((avail / 1024.0).trunc()), f2(free)));
    let l = if bad { CRITICAL } else { cx.check_th(&m, free) };
    i.add(cx, l);
    let t = cx.get_th(&m);
    cx.perf(perf(m, free).pct());
    let given = |t: Option<String>, own: &str, v: f64| {
        let t = t.unwrap_or_default();
        match re::caps(r"^(\d+):$", &t).filter(|_| t != own) {
            Some(c) => (total * (1.0 - crate::value::str_num(&c[1]) / 100.0)).trunc(),
            None => v,
        }
    };
    let (wu, cu) = (given(t.0, &warn, wu), given(t.1, &crit, cu));
    cx.perf(perf(format!("{p}_used_kb"), used).uom("kb").min(0).max(total).wc(wu, cu));
}

// ---------------------------------------------------------------- dispatchers

pub fn linux(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        if cx.implements("LM-SENSORS-MIB") {
            lm_sensors(cx);
        }
        hr_environmental(cx);
        if cx.code() == OK {
            cx.ok("environmental hardware working fine");
        }
    } else if cx.m("device::hardware::load") {
        ucd_cpu(cx);
        ucd_load(cx);
    } else if cx.m("device::disk::usage") {
        ucd_disks(cx);
    } else if cx.m("device::hardware::memory") {
        ucd_mem(cx);
        ucd_swap(cx);
    } else if cx.m("device::process::status") {
        ucd_processes(cx);
    } else if cx.m("device::uptime") && cx.implements("HOST-RESOURCES-MIB") {
        hr_uptime(cx);
    } else {
        no_such_mode(cx);
    }
}

pub fn ucdmib(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        ucd_disks(cx);
        lm_sensors(cx);
        cx.reduce_short("lmsensors are fine");
    } else if cx.m("device::hardware::load") {
        ucd_cpu(cx);
        ucd_load(cx);
    } else if cx.m("device::hardware::memory") {
        ucd_mem(cx);
        ucd_swap(cx);
    } else if cx.m("device::process::status") {
        ucd_processes(cx);
    } else if cx.m("device::uptime") && cx.implements("HOST-RESOURCES-MIB") {
        hr_uptime(cx);
    } else {
        no_such_mode(cx);
    }
}

pub fn hostresources(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        hr_environmental(cx);
        lm_sensors(cx);
        cx.reduce_short("lmsensors are fine");
        if cx.code() == OK {
            cx.reduce("hardware working fine");
        }
    } else if cx.m("device::hardware::load") {
        hr_cpu(cx);
    } else if cx.m("device::hardware::memory") {
        hr_mem(cx);
    } else {
        no_such_mode(cx);
    }
}

// ---------------------------------------------------------------- interfaces of this very machine

pub fn linuxlocal(cx: &mut Cx) {
    use super::ifmib;
    if !cx.m("device::interfaces") {
        return;
    }
    let mut names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    let mut me = Item::new(&TABLEITEM);
    me.info(cx, "checking interfaces");
    if cx.m("device::interfaces::list") {
        if names.is_empty() {
            cx.unknown("no interfaces");
        }
        for n in names {
            crate::plugin::out(&format!("{:06} {n}\n", 0));
        }
        return;
    }
    let read = |n: &str, f: &str| -> Val {
        std::fs::read_to_string(format!("/sys/class/net/{n}/{f}")).ok().map(|s| s.trim().to_string()).into()
    };
    let max = names.iter().map(|n| read(n, "speed").num()).fold(0.0, f64::max);
    let mut l = vec![];
    names.retain(|n| cx.filter_name(n));
    for n in &names {
        let mut i = Item::new(&ifmib::IF);
        i.set("ifDescr", n);
        i.set("ifIndex", n);
        for (k, f) in [
            ("ifInOctets", "rx_bytes"),
            ("ifInDiscards", "rx_dropped"),
            ("ifInErrors", "rx_errors"),
            ("ifOutOctets", "tx_bytes"),
            ("ifOutDiscards", "tx_dropped"),
            ("ifOutErrors", "tx_errors"),
        ] {
            i.set(k, read(n, &format!("statistics/{f}")));
        }
        i.set("ifInUcastPkts", 0);
        i.set("ifOutUcastPkts", 0);
        let mut st = read(n, "operstate").str();
        if st.is_empty() || st == "unknown" {
            st = if read(n, "carrier").truthy() { "up" } else { "down" }.into();
        }
        i.set("ifOperStatus", st.clone());
        i.set("ifAdminStatus", st);
        let speed = cx.opts.get("ifspeed").map(crate::value::str_num).or(Some(read(n, "speed")).filter(|v| v.defined()).map(|v| v.num()));
        let traffic = cx.m("device::interfaces::usage") || cx.m("device::interfaces::complete");
        let missing = speed.is_none() && traffic;
        if let Some(s) = speed {
            i.set("ifSpeed", s * 1048576.0);
        }
        i.finish(cx);
        if missing && cx.opts.get("mitigation") == Some("ok") {
            i.set("ifSpeed", max);
        } else if missing {
            i.set("nospeed", 1);
        }
        l.push(i);
    }
    if l.is_empty() {
        cx.unknown("no interfaces");
    }
    for mut i in l {
        if i.t("nospeed") {
            cx.unknown(format!("There is no /sys/class/net/{}/speed. Use --ifspeed", i.s("ifDescr")));
        } else {
            i.check(cx);
        }
    }
}
