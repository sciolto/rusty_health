//! Dell EMC switches with OS10
use super::generic::no_such_mode;
use super::{host, peers};
use crate::class;
use crate::item::{nop, Comp, Item};
use crate::plugin::{perf, Cx};
use crate::plugin::CRITICAL;
use crate::snmpglue::definition;
use crate::tc;

const M: &str = "DELLEMC-OS10-CHASSIS-MIB";
const BGP: &str = "DELLEMC-OS10-BGP4V2-MIB";

class!(SUB, "Subsystem");
class!(CHASSIS, "Chassis", nop, chassis_check);
class!(CARD, "Card", nop, card_check);
class!(POWERSUPPLY, "Powersupply", nop, powersupply_check);
class!(FANTRAY, "Fantray", nop, fantray_check);
class!(FAN, "Fan", nop, fan_check);
class!(PEER, "Peer", peer_finish, nop);

const KEYS: peers::PeerKeys = peers::PeerKeys {
    addr: "os10bgp4V2PeerRemoteAddr",
    remote_as: "os10bgp4V2PeerRemoteAs",
    state: "os10bgp4V2PeerState",
    admin: "os10bgp4V2PeerAdminStatus",
    // they are in other tables, which the original does not read
    since: "",
    error: "",
    local: None,
    down: "halted",
};

pub fn init(cx: &mut Cx) {
    if cx.m("device::hardware::health") {
        if cx.implements("HOST-RESOURCES-MIB") {
            host::hr_environmental(cx);
        }
        let mut c = Comp::new(&SUB);
        for (name, table, class) in [
            ("chassis", "os10ChassisTable", &CHASSIS),
            ("cards", "os10CardTable", &CARD),
            ("powersupplies", "os10PowerSupplyTable", &POWERSUPPLY),
            ("fantrays", "os10FanTrayTable", &FANTRAY),
            ("fans", "os10FanTable", &FAN),
        ] {
            let l = cx.tab(M, table, class);
            c = c.with(name, l);
        }
        c.run(cx);
    } else if cx.m("device::hardware::load") {
        host::ucd_cpu(cx);
    } else if cx.m("device::hardware::memory") {
        host::ucd_mem(cx);
    } else if cx.m("device::bgp") && cx.implements(BGP) {
        let l = cx.tab_f(BGP, "os10bgp4V2PeerTable", &PEER, &|i, cx| {
            cx.opts.t("name").is_none() || cx.filter_name(&tc::compact_v6(&i.s(KEYS.addr)))
        });
        if l.is_empty() && cx.m("prefix::count") {
            cx.add(CRITICAL, "no peers found");
        }
        peers::check_peers(cx, l, &KEYS);
    } else {
        no_such_mode(cx);
    }
}

fn chassis_check(i: &mut Item, cx: &mut Cx) {
    let (fans, supplies) = (i.d("os10ChassisNumFanTrays"), i.d("os10ChassisNumPowerSupplies"));
    let n = i.flat();
    i.info(cx, format!("{} chassis {n} with {fans} fan trays and {supplies} power supplies", i.s("os10ChassisType")));
    i.ok(cx);
    cx.perf(perf(format!("chassis_{n}_temp"), i.get("os10ChassisTemp").clone()));
}
fn card_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("os10CardStatus");
    i.info(cx, format!("card {} status is {st}", i.flat()));
    if st != "ready" {
        i.annotate(cx, &format!("os10CardServiceTag={}", i.s("os10CardServiceTag")));
        i.critical(cx);
    }
}
fn powersupply_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("os10PowerSupplyOperStatus");
    i.info(cx, format!("{} power supply {} status is {st}", i.s("os10PowerSupplyType"), i.flat()));
    if st != "up" {
        i.critical(cx);
    }
}
fn fantray_check(i: &mut Item, cx: &mut Cx) {
    let st = i.s("os10FanTrayOperStatus");
    i.info(cx, format!("{} fantray {} status is {st}", i.s("os10FanTrayDevice"), i.flat()));
    if st != "up" {
        i.critical(cx);
    }
}
fn fan_check(i: &mut Item, cx: &mut Cx) {
    let (st, entity, n) = (i.s("os10FanOperStatus"), i.s("os10FanEntity"), i.flat());
    i.info(cx, format!("{entity} fan {n} status is {st}"));
    // cheap power supplies have no fan of their own, but there is a row for it
    if st == "up" || st == "unknown" && entity.starts_with("psu") {
        return;
    }
    let slot = i.s("os10FanEntitySlot");
    i.annotate(cx, &format!("fan {n} is at {entity} slot {slot} id {}", i.s("os10FanId")));
    i.critical(cx);
}

fn peer_finish(i: &mut Item, _: &mut Cx) {
    let typ = definition("INET-ADDRESS-MIB", "InetAddressType", &i.i(1)).str();
    let addr = tc::inet_address_maker(&typ, i.idx.get(2..).unwrap_or(&[]));
    i.set(KEYS.addr, addr);
    i.set("bgpPeerFaulty", 0);
}
