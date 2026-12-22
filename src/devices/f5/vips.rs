//! Virtual servers of F5 BIG-IP
use super::super::generic::not_implemented;
use super::super::peers::watch;
use crate::class;
use crate::item::{Item, TABLEITEM};
use crate::plugin::{out, perf, Cx};
use crate::plugin::{CRITICAL, OK, WARNING};
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::Duration;

class!(SUB, "VipSubsystem");

const NAME: &str = "ltmVirtualServName";
const TIMEOUT: Duration = Duration::from_secs(2);

pub fn init(cx: &mut Cx) {
    let l = cx.tab("F5-BIGIP-LOCAL-MIB", "ltmVirtualServTable", &TABLEITEM);
    if cx.m("vip::list") {
        l.iter().for_each(|i| out(&format!("{}\n", i.s(NAME))));
        cx.ok("have fun");
    } else if cx.m("vip::connect") {
        // addresses in walk files are mangled (like in the original), don't bother strangers
        if cx.opts.t("snmpwalk").is_some() {
            cx.exit(3, "connect-vips does not work with walk files");
        }
        connect(cx, l);
    } else if cx.m("vip::watch") {
        watch(cx, l.iter().map(|i| i.s(NAME)).collect(), "ltmviplist", "vips", "num_vips", Some(WARNING));
    } else {
        not_implemented(cx);
    }
}

/// A refused connection is an answer, too.
fn reachable(a: SocketAddr) -> bool {
    match TcpStream::connect_timeout(&a, TIMEOUT) {
        Ok(_) => true,
        Err(e) => e.kind() == ErrorKind::ConnectionRefused,
    }
}

fn connect(cx: &mut Cx, l: Vec<Item>) {
    let mut me = Item::new(&SUB);
    let addr = |i: &Item| -> Option<SocketAddr> {
        let ip: IpAddr = i.s("ltmVirtualServAddr").parse().ok()?;
        Some(SocketAddr::new(ip, i.s("ltmVirtualServPort").parse().ok()?))
    };
    let mut up: Vec<bool> = vec![];
    // not too many threads and sockets at the same time
    for part in l.chunks(64) {
        let t: Vec<_> = part.iter().map(|i| addr(i).map(|a| std::thread::spawn(move || reachable(a)))).collect();
        up.extend(t.into_iter().map(|t| t.is_some_and(|t| t.join().unwrap_or(false))));
    }
    for (i, up) in l.iter().zip(&up) {
        let t = format!("{}:{}", i.s(NAME), i.d("ltmVirtualServPort"));
        if *up {
            me.msg(cx, OK, format!("{t} reachable"));
        } else {
            let host = resolve(&i.s("ltmVirtualServAddr")).map_or(String::new(), |h| format!(" ({h})"));
            me.msg(cx, CRITICAL, format!("{t}{host} unreachable"));
        }
    }
    cx.reduce(&format!("all {} vips are up", l.len()));
    let bad = up.iter().filter(|u| !**u).count();
    cx.perf(perf("reachable_vips", l.len() - bad).min(0).max(l.len()));
    cx.perf(perf("unreachable_vips", bad).min(0).max(l.len()));
}

#[repr(C)]
struct SockaddrIn {
    family: u16,
    port: u16,
    addr: [u8; 4],
    zero: [u8; 8],
}
extern "C" {
    fn getnameinfo(sa: *const SockaddrIn, len: u32, host: *mut u8, hostlen: u32, serv: *mut u8, servlen: u32, flags: i32) -> i32;
}

/// Name of an IPv4 address. The answer must come within two seconds.
pub fn resolve(ip: &str) -> Option<String> {
    let ip: std::net::Ipv4Addr = ip.parse().ok()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        const AF_INET: u16 = 2;
        const NI_NAMEREQD: i32 = 8;
        let sa = SockaddrIn { family: AF_INET, port: 0, addr: ip.octets(), zero: [0; 8] };
        let mut b = [0u8; 1025];
        let size = std::mem::size_of::<SockaddrIn>() as u32;
        // SAFETY: sa is a struct sockaddr_in of this size and b has room for hostlen bytes
        let r = unsafe { getnameinfo(&sa, size, b.as_mut_ptr(), b.len() as u32, std::ptr::null_mut(), 0, NI_NAMEREQD) };
        let end = b.iter().position(|c| *c == 0).unwrap_or(0);
        let _ = tx.send((r == 0 && end > 0).then(|| String::from_utf8_lossy(&b[..end]).into_owned()));
    });
    rx.recv_timeout(TIMEOUT).ok()?
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refused_is_reachable() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a = l.local_addr().unwrap();
        assert!(reachable(a));
        drop(l);
        assert!(reachable(a));
        assert_eq!(resolve("no address"), None);
    }
}
