//! Routes and ARP: IP-FORWARD-MIB, IP-MIB
use crate::class;
use crate::item::{nop, Item};
use crate::plugin::{out, perf, Cx};
use crate::snmpglue::definition;
use crate::tc;
use std::collections::BTreeSet;

class!(CIDR, "ipCidrRoute", cidr_finish, nop);
class!(INET, "inetCidrRoute", inet_finish, nop);
class!(ROUTE, "Route");
class!(ARP, "Entry", arp_finish, nop);
class!(SUB, "RoutingSubsystem");

fn netmask(bits: f64) -> String {
    let b = (32.0 - bits).clamp(0.0, 32.0) as u32;
    let m = if b >= 32 { 0 } else { u32::MAX << b };
    std::net::Ipv4Addr::from(m).to_string()
}

fn cidr_finish(i: &mut Item, _: &mut Cx) {
    if i.defined("ipCidrRouteDest") {
        return;
    }
    // some agents only show ipCidrRouteStatus, the rest is in the index
    let g = |a: usize| (a..a + 4).map(|n| i.i(n)).collect::<Vec<_>>().join(".");
    let (dest, mask, hop) = (g(0), g(4), g(9));
    i.set("ipCidrRouteDest", dest);
    i.set("ipCidrRouteMask", mask);
    i.set("ipCidrRouteNextHop", hop);
    i.set("ipCidrRouteType", "other");
    i.set("ipCidrRouteProto", "other");
}

fn inet_finish(i: &mut Item, _: &mut Cx) {
    let ix = i.idx.clone();
    let num = |p: usize| ix.get(p).and_then(|n| n.parse::<usize>().ok()).unwrap_or(0);
    let at = |p: usize| ix.get(p.min(ix.len())..).unwrap_or(&[]);
    let typ = |p: usize| definition("INET-ADDRESS-MIB", "InetAddressType", ix.get(p).map_or("", |s| s)).str();
    let t = typ(0);
    i.set("inetCidrRouteDest", tc::inet_address_maker(&t, at(1)));
    let mut p = 1 + num(1) + 1;
    let len = ix.get(p).cloned().unwrap_or_default();
    p += 1;
    p += num(p) + 1;
    i.set("inetCidrRouteNextHop", tc::inet_address_maker(&typ(p), at(p + 1)));
    if t == "ipv4" {
        i.set("inetCidrRouteMask", netmask(crate::value::str_num(&len)));
    }
    i.set("inetCidrRoutePfxLen", len);
    i.set("inetCidrRouteDestType", t);
}

/// Filter by --name destination[/bits] and --name2 next hop
fn wanted(i: &Item, cx: &Cx, pre: &str, mask: &str) -> bool {
    let g = |k: &str| i.s(&format!("{pre}{k}"));
    if !i.defined(&format!("{pre}Dest")) || !cx.filter_name2(&g("NextHop")) {
        return false;
    }
    match cx.opts.t("name").and_then(|n| n.split_once('/')) {
        Some((dest, bits)) => {
            let m = if mask == "Mask" { netmask(crate::value::str_num(bits)) } else { bits.to_string() };
            cx.filter_with(Some(dest), &g("Dest")) && cx.filter_with(Some(&m), &g(mask))
        }
        None => cx.filter_name(&g("Dest")),
    }
}

pub fn routes(cx: &mut Cx) {
    let mut l: Vec<[String; 5]> = vec![];
    let row = |i: &Item, p: &str, mask: &str| {
        [format!("{p}Dest"), format!("{p}{mask}"), format!("{p}NextHop"), format!("{p}Proto"), format!("{p}Type")]
            .map(|k| i.s(&k))
    };
    let modern = cx.implements("IP-FORWARD-MIB");
    if modern {
        let a = cx.tab_f("IP-FORWARD-MIB", "ipCidrRouteTable", &CIDR, &|i, cx| wanted(i, cx, "ipCidrRoute", "Mask"));
        l.extend(a.iter().map(|i| row(i, "ipCidrRoute", "Mask")));
        let b =
            cx.tab_f("IP-FORWARD-MIB", "inetCidrRouteTable", &INET, &|i, cx| wanted(i, cx, "inetCidrRoute", "PfxLen"));
        l.extend(b.iter().map(|i| row(i, "inetCidrRoute", "PfxLen")));
        // some devices have the same routes in both tables
        let mut seen = BTreeSet::new();
        l.retain(|r| seen.insert(format!("{}-{}", r[0], r[2])));
    } else {
        let a = cx.tab_f("IP-MIB", "ipRouteTable", &ROUTE, &|i, cx| wanted(i, cx, "ipRoute", "Mask"));
        l.extend(a.iter().map(|i| row(i, "ipRoute", "Mask")));
    }
    let mut me = Item::new(&SUB);
    me.info(cx, "checking routes");
    if cx.m("device::routes::list") {
        for r in l {
            out(&format!("{:>16} {:>16} {:>16} {:>11} {:>7}\n", r[0], r[1], r[2], r[3], r[4]));
        }
        cx.ok("have fun");
    } else if cx.m("device::routes::count") {
        let mut t = format!("found {} routes", l.len());
        match (cx.o("name"), cx.o("name2")) {
            (None, Some(h)) => t += &format!(" via next hop {h}"),
            (Some(d), None) => t += &format!(" to dest {d}"),
            (Some(d), Some(h)) => t += &format!(" to dest {d} via hop {h}"),
            _ => {}
        }
        me.info(cx, t);
        cx.set_default_th("1:", "1:");
        let lv = cx.check_default(l.len() as f64);
        me.add(cx, lv);
        cx.perf(perf("routes", l.len()));
    } else if modern {
        crate::devices::generic::not_implemented(cx)
    }
}

fn arp_finish(i: &mut Item, _: &mut Cx) {
    let m = tc::unhex_mac(&i.s("ipNetToMediaPhysAddress"));
    i.set("ipNetToMediaPhysAddress", m);
}

pub fn arp(cx: &mut Cx) {
    let l = cx.tab("IP-MIB", "ipNetToMediaTable", &ARP);
    if !cx.m("device::arp::list") {
        return;
    }
    let mut me = Item::new(&SUB);
    cx.ok(format!("found {} entries in the ARP cache", l.len()));
    let kv = |i: &Item| (i.s("ipNetToMediaNetAddress"), i.s("ipNetToMediaPhysAddress"));
    if cx.opts.get("report") == Some("json") {
        let j: Vec<serde_json::Value> = l
            .iter()
            .map(|i| {
                let (k, v) = kv(i);
                let mut m = serde_json::Map::new();
                m.insert(k, v.into());
                m.into()
            })
            .collect();
        me.info(cx, serde_json::Value::from(j).to_string());
    } else {
        for i in &l {
            let (k, v) = kv(i);
            me.info(cx, format!("{k:<20} {v}"));
        }
        cx.ok("have fun");
    }
}
