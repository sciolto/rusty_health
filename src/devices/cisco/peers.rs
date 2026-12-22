//! CISCO-BGP4-MIB and CISCO-EIGRP-MIB
use crate::class;
use crate::devices::peers::{check_peers, last_error, since, watch, PeerKeys};
use crate::item::{nop, Item, TABLEITEM};
use crate::plugin::{human, out, perf, Cx};
use crate::plugin::{CRITICAL, WARNING};
use crate::snmpglue::definition;
use crate::tc;

class!(SUB, "PeerSubsystem");
class!(PEER2, "Peer2", peer2_finish, nop);
class!(EIGRP, "Peer", nop, eigrp_check);

const KEYS: PeerKeys = PeerKeys {
    addr: "cbgpPeer2RemoteAddr",
    remote_as: "cbgpPeer2RemoteAs",
    state: "cbgpPeer2State",
    admin: "cbgpPeer2AdminStatus",
    since: "cbgpPeer2FsmEstablishedTime",
    error: "cbgpPeer2LastError",
    local: Some("cbgpPeer2LocalAddr"),
    down: "stop",
};

pub fn bgp(cx: &mut Cx) {
    let rows = [
        "cbgpPeer2AdminStatus", "cbgpPeer2FsmEstablishedTime", "cbgpPeer2LastError", "cbgpPeer2LocalAddr",
        "cbgpPeer2RemoteAddr", "cbgpPeer2RemoteAs", "cbgpPeer2State", "cbgpPeer2Type",
    ];
    let l = cx.tab_x("CISCO-BGP4-MIB", "cbgpPeer2Table", &PEER2, &rows, &[], &|i, cx| {
        cx.opts.t("name").is_none() || cx.filter_name(&tc::compact_v6(&i.s("cbgpPeer2RemoteAddr")))
    });
    check_peers(cx, l, &KEYS);
}
fn peer2_finish(i: &mut Item, cx: &mut Cx) {
    let typ = definition("INET-ADDRESS-MIB", "InetAddressType", &i.i(0));
    let remote = tc::inet_address_maker(&typ.str(), i.idx.get(1..).unwrap_or(&[]));
    if i.t("cbgpPeer2LocalAddr") {
        let a = [i.get("cbgpPeer2LocalAddr").clone(), typ.clone()];
        i.set("cbgpPeer2LocalAddr", tc::call("INET-ADDRESS-MIB", "InetAddress", &a));
    }
    let good = i.t("cbgpPeer2LocalAddr");
    i.protect(cx, &format!("localaddr_{remote}"), "cbgpPeer2LocalAddr", good);
    i.or_set("cbgpPeer2LocalAddr", "=empty=");
    i.set("cbgpPeer2Type", typ);
    i.set("cbgpPeer2RemoteAddr", remote);
    i.set("cbgpPeer2LastError", last_error(&i.s("cbgpPeer2LastError")));
    i.set("cbgpPeer2FsmEstablishedTime", since(i.n("cbgpPeer2FsmEstablishedTime")));
    i.set("bgpPeerFaulty", 0);
}

pub fn eigrp(cx: &mut Cx) {
    const M: &str = "CISCO-EIGRP-MIB";
    let vpns = cx.tab(M, "cEigrpVpnTable", &TABLEITEM);
    let mut l = cx.tab_f(M, "cEigrpPeerTable", &EIGRP, &|i, cx| cx.filter_name(&i.s("cEigrpPeerAddr")));
    let stats = cx.tab_f(M, "cEigrpTraffStatsTable", &TABLEITEM, &|i, cx| cx.filter_name2(&i.s("cEigrpAsRouterId")));
    if cx.opts.t("name2").is_some() && stats.is_empty() {
        l.clear();
    }
    for i in &mut l {
        let (vpn, asn) = (i.i(0), i.i(1));
        vpns.iter().filter(|v| v.i(0) == vpn).for_each(|v| i.copy_from(v));
        stats.iter().filter(|s| s.i(0) == vpn && s.i(1) == asn).for_each(|s| i.copy_from(s));
    }
    let n = l.len();
    if cx.m("device::eigrp::peer::list") {
        l.iter().for_each(|i| out(&eigrp_text(i)));
        cx.ok("have fun");
    } else if cx.m("peer::status") {
        if l.is_empty() {
            cx.add(CRITICAL, "no peer(s) found");
        }
        l.iter_mut().for_each(|i| i.check(cx));
    } else if cx.m("peer::count") {
        Item::new(&SUB).info(cx, format!("found {n} peers"));
        cx.set_default_th("1:", "1:");
        let lv = cx.check_default(n as f64);
        cx.add(lv, format!("found {n} peers"));
        cx.perf(perf("peers", n));
    } else if cx.m("peer::watch") {
        let names = l.iter().map(|i| i.s("cEigrpPeerAddr")).collect();
        watch(cx, names, "eigrppeerlist", "eigrp peers", "num_peers", Some(WARNING));
    }
}
fn eigrp_text(i: &Item) -> String {
    format!(
        "{} (vpn {}, as {}, routerid {}) up since {}\n",
        i.s("cEigrpPeerAddr"),
        i.s("cEigrpVpnName"),
        i.i(1),
        i.s("cEigrpAsRouterId"),
        human(i.n("cEigrpUpTime"))
    )
}
fn eigrp_check(i: &mut Item, cx: &mut Cx) {
    i.info(cx, eigrp_text(i));
    i.ok(cx);
}
