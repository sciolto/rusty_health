//! Blocking SNMP v1/v2c/v3 client.
use super::ber::{self, Reader, Res};
use super::usm::{Auth, Priv};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

pub const GET: u8 = 0xa0;
pub const GETNEXT: u8 = 0xa1;
const RESPONSE: u8 = 0xa2;
pub const GETBULK: u8 = 0xa5;
const REPORT: u8 = 0xa8;

pub type VarBinds = Vec<(String, String)>;

#[derive(Default, Clone)]
pub struct Params {
    pub host: String,
    pub port: u16,
    pub domain: String,
    pub version: String,
    pub community: String,
    pub username: String,
    pub auth: Option<(String, String)>,
    pub privacy: Option<(String, String)>,
    pub context_engine: Option<String>,
    pub context_name: String,
    pub timeout: u64,
}

enum Wire {
    Udp(UdpSocket),
    Tcp(TcpStream),
}

struct V3 {
    user: Vec<u8>,
    auth: Option<(Auth, String)>,
    privacy: Option<(Priv, String)>,
    engine: Vec<u8>,
    boots: u32,
    time: u32,
    synced: Instant,
    auth_key: Vec<u8>,
    priv_key: Vec<u8>,
    ctx_engine: Option<Vec<u8>>,
    ctx_name: Vec<u8>,
}

pub struct Session {
    wire: Wire,
    host: String,
    pub version: u8,
    community: Vec<u8>,
    pub timeout: Duration,
    req: i32,
    salt: u64,
    v3: Option<V3>,
}

const STATS: &[(&str, &str)] = &[
    ("1.3.6.1.6.3.15.1.1.1", "usmStatsUnsupportedSecLevels"),
    ("1.3.6.1.6.3.15.1.1.2", "usmStatsNotInTimeWindows"),
    ("1.3.6.1.6.3.15.1.1.3", "usmStatsUnknownUserNames"),
    ("1.3.6.1.6.3.15.1.1.4", "usmStatsUnknownEngineIDs"),
    ("1.3.6.1.6.3.15.1.1.5", "usmStatsWrongDigests"),
    ("1.3.6.1.6.3.15.1.1.6", "usmStatsDecryptionErrors"),
];
const ERRORS: &[&str] = &[
    "noError", "tooBig", "noSuchName", "badValue", "readOnly", "genErr", "noAccess", "wrongType", "wrongLength",
    "wrongEncoding", "wrongValue", "noCreation", "inconsistentValue", "resourceUnavailable", "commitFailed",
    "undoFailed", "authorizationError", "notWritable", "inconsistentName",
];

struct Reply {
    kind: u8,
    status: i64,
    index: i64,
    binds: VarBinds,
}

impl Session {
    pub fn open(p: &Params) -> Res<Session> {
        if !crate::re::isi(r"^(udp|tcp)(/?(ip)?v?[46])?$", &p.domain) {
            return Err(format!("Unknown transport domain \"{}\"", p.domain));
        }
        let v6 = p.domain.contains('6');
        let host = p.host.trim_matches(['[', ']']);
        let addr = (host, p.port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut l| l.find(|a| a.is_ipv6() == v6))
            .ok_or_else(|| format!("Unable to resolve the UDP/IPv{} address \"{}\"", if v6 { 6 } else { 4 }, p.host))?;
        let timeout = Duration::from_secs(p.timeout.max(1));
        let io = |e: std::io::Error| format!("Failed to open socket: {e}");
        let wire = if p.domain.to_lowercase().starts_with("tcp") {
            Wire::Tcp(TcpStream::connect_timeout(&addr, timeout).map_err(io)?)
        } else {
            let s = UdpSocket::bind(if v6 { "[::]:0" } else { "0.0.0.0:0" }).map_err(io)?;
            s.connect(addr).map_err(io)?;
            Wire::Udp(s)
        };
        let version = match crate::re::all(r"^(snmp)?v", &p.version.to_lowercase(), "").as_str() {
            "1" => 0,
            "2" | "2c" => 1,
            "3" => 3,
            v => return Err(format!("The SNMP version \"{v}\" is not supported")),
        };
        // unpredictable start values for request ids and salts
        let seed = {
            use std::hash::{BuildHasher, Hasher};
            std::collections::hash_map::RandomState::new().build_hasher().finish()
        };
        let mut s = Session {
            wire,
            host: p.host.clone(),
            version,
            community: crate::tc::bytes(&p.community),
            timeout,
            req: (seed & 0x3fff_ffff) as i32,
            salt: seed,
            v3: None,
        };
        if version == 3 {
            if p.username.is_empty() {
                return Err("The securityName is required for SNMPv3".into());
            }
            let long_enough = |what: &str, pw: &str| {
                if pw.len() < 8 { Err(format!("The {what} must be at least 8 characters long")) } else { Ok(()) }
            };
            let auth = match &p.auth {
                Some((pr, pw)) => {
                    long_enough("authPassword", pw)?;
                    Some((Auth::parse(if pr.is_empty() { "md5" } else { pr })?, pw.clone()))
                }
                None => None,
            };
            let privacy = match &p.privacy {
                Some((pr, pw)) => {
                    if auth.is_none() {
                        return Err("The privPassword requires an authPassword".into());
                    }
                    long_enough("privPassword", pw)?;
                    Some((Priv::parse(if pr.is_empty() { "des" } else { pr })?, pw.clone()))
                }
                None => None,
            };
            s.v3 = Some(V3 {
                user: crate::tc::bytes(&p.username),
                auth,
                privacy,
                engine: vec![],
                boots: 0,
                time: 0,
                synced: Instant::now(),
                auth_key: vec![],
                priv_key: vec![],
                ctx_engine: p.context_engine.as_ref().map(|e| crate::tc::unhex(e.trim_start_matches("0x"))),
                ctx_name: crate::tc::bytes(&p.context_name),
            });
            s.discover()?;
        }
        Ok(s)
    }

    fn discover(&mut self) -> Res<()> {
        // an unauthenticated empty request makes the agent tell its engine id
        self.exchange(GET, 0, 0, &[], false).map_err(|e| format!("{e} during discovery"))?;
        let v = self.v3.as_mut().unwrap();
        if v.engine.is_empty() {
            return Err("The agent did not send an engine id during discovery".into());
        }
        if let Some((a, pw)) = &v.auth {
            v.auth_key = a.localized(pw, &v.engine);
            if let Some((p, pw)) = &v.privacy {
                v.priv_key = p.key(*a, pw, &v.engine);
            }
        }
        Ok(())
    }

    fn pdu(&self, kind: u8, a: i64, b: i64, oids: &[String]) -> Res<Vec<u8>> {
        let mut vb = vec![];
        for o in oids {
            vb.extend(ber::tlv(ber::SEQ, &[ber::oid(o)?, ber::tlv(ber::NULL, &[])].concat()));
        }
        Ok(ber::tlv(kind, &[ber::int(self.req as i64), ber::int(a), ber::int(b), ber::tlv(ber::SEQ, &vb)].concat()))
    }

    fn message(&mut self, pdu: Vec<u8>, secure: bool) -> Vec<u8> {
        let Some(v) = &self.v3 else {
            return ber::tlv(ber::SEQ, &[ber::int(self.version as i64), ber::tlv(ber::OCTETS, &self.community), pdu].concat());
        };
        let auth = v.auth.as_ref().filter(|_| secure);
        let privacy = v.privacy.as_ref().filter(|_| secure);
        let flags = 4 | auth.is_some() as u8 | (privacy.is_some() as u8) << 1;
        let time = v.time.wrapping_add(v.synced.elapsed().as_secs() as u32);
        let ctx = v.ctx_engine.as_ref().unwrap_or(&v.engine);
        let mut scoped = ber::tlv(ber::SEQ, &[ber::tlv(ber::OCTETS, ctx), ber::tlv(ber::OCTETS, &v.ctx_name), pdu].concat());
        let mut salt = vec![];
        if let Some((p, _)) = privacy {
            self.salt = self.salt.wrapping_add(1);
            let s = self.salt.to_be_bytes();
            scoped = ber::tlv(ber::OCTETS, &p.encrypt(&v.priv_key, v.boots, time, &s, &scoped));
            salt = s.to_vec();
        }
        let global = ber::tlv(
            ber::SEQ,
            &[ber::int(self.req as i64), ber::int(65507), ber::tlv(ber::OCTETS, &[flags]), ber::int(3)].concat(),
        );
        let build = |mac: &[u8]| {
            let (boots, time) = if auth.is_some() { (v.boots, time) } else { (0, 0) };
            let sec = [
                ber::tlv(ber::OCTETS, &v.engine),
                ber::int(boots as i64),
                ber::int(time as i64),
                ber::tlv(ber::OCTETS, if v.engine.is_empty() { &[] } else { &v.user }),
                ber::tlv(ber::OCTETS, mac),
                ber::tlv(ber::OCTETS, &salt),
            ]
            .concat();
            ber::tlv(ber::SEQ, &[ber::int(3), global.clone(), ber::tlv(ber::OCTETS, &ber::tlv(ber::SEQ, &sec)), scoped.clone()].concat())
        };
        match auth {
            Some((a, _)) => {
                let mac = a.mac(&v.auth_key, &build(&vec![0; a.mac_len()]));
                build(&mac)
            }
            None => build(&[]),
        }
    }

    /// Returns None for messages which do not belong to our request.
    fn decode(&mut self, raw: &[u8], secure: bool) -> Res<Option<Reply>> {
        let mut m = Reader::new(Reader::new(raw).expect(ber::SEQ)?);
        if m.int()? != self.version as i64 {
            return Ok(None);
        }
        let plain;
        let (kind, b) = if self.v3.is_some() {
            let mut g = Reader::new(m.expect(ber::SEQ)?);
            if g.int()? != self.req as i64 {
                return Ok(None);
            }
            g.int()?;
            let flags = *g.expect(ber::OCTETS)?.first().unwrap_or(&0);
            let secp = m.expect(ber::OCTETS)?;
            let mut s = Reader::new(Reader::new(secp).expect(ber::SEQ)?);
            let engine = s.expect(ber::OCTETS)?.to_vec();
            let (boots, time) = (s.int()? as u32, s.int()? as u32);
            s.expect(ber::OCTETS)?;
            let mac = s.expect(ber::OCTETS)?;
            let salt = s.expect(ber::OCTETS)?;
            let v = self.v3.as_mut().unwrap();
            if flags & 1 != 0 {
                let Some((a, _)) = &v.auth else { return Ok(None) };
                let mut blank = raw.to_vec();
                let off = mac.as_ptr() as usize - raw.as_ptr() as usize;
                blank[off..off + mac.len()].fill(0);
                if v.auth_key.is_empty() || a.mac(&v.auth_key, &blank) != mac {
                    return Err("Authentication failure".into());
                }
            }
            if v.engine.is_empty() {
                v.engine = engine;
            }
            if flags & 1 != 0 || v.auth_key.is_empty() {
                (v.boots, v.time, v.synced) = (boots, time, Instant::now());
            }
            let scoped = if flags & 2 != 0 {
                let Some((p, _)) = &v.privacy else { return Ok(None) };
                plain = p.decrypt(&v.priv_key, boots, time, salt, m.expect(ber::OCTETS)?)?;
                Reader::new(&plain).expect(ber::SEQ).map_err(|_| "An error occurred during decryption".to_string())?
            } else {
                m.expect(ber::SEQ)?
            };
            let mut sc = Reader::new(scoped);
            sc.expect(ber::OCTETS)?;
            sc.expect(ber::OCTETS)?;
            let (kind, b) = sc.any()?;
            let need = v.auth.is_some() as u8 | (v.privacy.is_some() as u8) << 1;
            if secure && kind != REPORT && flags & 3 != need {
                return Err("Received a response with a wrong security level".into());
            }
            (kind, b)
        } else {
            m.expect(ber::OCTETS)?;
            m.any()?
        };
        if kind != RESPONSE && kind != REPORT {
            return Ok(None);
        }
        let mut p = Reader::new(b);
        let id = p.int()?;
        if kind == RESPONSE && id != self.req as i64 {
            return Ok(None);
        }
        let (status, index) = (p.int()?, p.int()?);
        let mut l = Reader::new(p.expect(ber::SEQ)?);
        let mut binds = vec![];
        while !l.empty() {
            let mut vb = Reader::new(l.expect(ber::SEQ)?);
            let o = ber::oid_str(vb.expect(ber::OID)?);
            let (t, v) = vb.any()?;
            binds.push((o, ber::value(t, v)));
        }
        Ok(Some(Reply { kind, status, index, binds }))
    }

    fn send(&mut self, msg: &[u8]) -> std::io::Result<()> {
        match &mut self.wire {
            Wire::Udp(s) => s.send(msg).map(|_| ()),
            Wire::Tcp(s) => s.write_all(msg),
        }
    }

    fn receive(&mut self, deadline: Instant) -> std::io::Result<Vec<u8>> {
        let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
        match &mut self.wire {
            Wire::Udp(s) => {
                s.set_read_timeout(Some(left))?;
                let mut b = vec![0; 65536];
                let n = s.recv(&mut b)?;
                Ok(b[..n].to_vec())
            }
            Wire::Tcp(s) => {
                s.set_read_timeout(Some(left))?;
                let mut b = vec![0; 2];
                s.read_exact(&mut b)?;
                let mut len = b[1] as usize;
                if len >= 0x80 {
                    let mut l = vec![0; (len & 0x7f).min(3)];
                    s.read_exact(&mut l)?;
                    len = l.iter().fold(0, |a, x| (a << 8) | *x as usize);
                    b.extend(l);
                }
                let h = b.len();
                b.resize(h + len, 0);
                s.read_exact(&mut b[h..])?;
                Ok(b)
            }
        }
    }

    fn exchange(&mut self, kind: u8, a: i64, b: i64, oids: &[String], secure: bool) -> Res<Reply> {
        for _ in 0..2 {
            self.req = self.req.wrapping_add(1) & 0x7fff_ffff;
            let pdu = self.pdu(kind, a, b, oids)?;
            let msg = self.message(pdu, secure);
            let deadline = Instant::now() + self.timeout;
            // send errors (e.g. port unreachable) are treated like a lost packet
            let _ = self.send(&msg);
            while Instant::now() < deadline {
                match self.receive(deadline) {
                    Ok(raw) => {
                        if let Some(r) = self.decode(&raw, secure)? {
                            return Ok(r);
                        }
                    }
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
                    Err(_) if matches!(self.wire, Wire::Tcp(_)) => break,
                    Err(_) => {
                        // the agent may be restarting, ask again after a while
                        let rest = deadline.saturating_duration_since(Instant::now());
                        std::thread::sleep(rest.min(Duration::from_secs(1)));
                        let _ = self.send(&msg);
                    }
                }
            }
        }
        Err(format!("No response from remote host \"{}\"", self.host))
    }

    pub fn request(&mut self, kind: u8, a: i64, b: i64, oids: &[String]) -> Res<VarBinds> {
        for attempt in 0..3 {
            let r = self.exchange(kind, a, b, oids, true)?;
            if r.kind == REPORT {
                let o = r.binds.first().map(|b| b.0.clone()).unwrap_or_default();
                let name = STATS.iter().find(|s| o.starts_with(s.0)).map_or(o.as_str(), |s| s.1);
                // the report carried the current engine time, so just repeat
                if name == "usmStatsNotInTimeWindows" && attempt < 2 {
                    continue;
                }
                return Err(format!("Received {name}.0 Report-PDU with value {}", r.binds.first().map_or("", |b| &b.1)));
            }
            if r.status != 0 {
                let n = ERRORS.get(r.status as usize).copied().unwrap_or("unknown");
                return Err(format!("Received {n}({}) error-status at error-index {}", r.status, r.index));
            }
            return Ok(r.binds);
        }
        Err("Time synchronization failed".into())
    }

    /// GET of many oids. Splits the request if the agent can't answer it at once.
    pub fn get(&mut self, oids: &[String]) -> Res<VarBinds> {
        let mut out = vec![];
        for c in oids.chunks(40) {
            match self.request(GET, 0, 0, c) {
                Ok(v) => out.extend(v),
                Err(e) if c.len() > 1 && !e.starts_with("No response") => {
                    let (l, r) = c.split_at(c.len() / 2);
                    out.extend(self.get(l)?);
                    out.extend(self.get(r)?);
                }
                // v1: the whole request fails if there is no such object
                Err(e) if e.contains("noSuchName") => {}
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    }

    /// Walk several columns in parallel.
    pub fn walk(&mut self, columns: &[String], maxrep: i64) -> Res<VarBinds> {
        let mut out = vec![];
        for c in columns.chunks(12) {
            self.walk_chunk(c, maxrep, &mut out)?;
        }
        Ok(out)
    }

    fn walk_chunk(&mut self, columns: &[String], maxrep: i64, out: &mut VarBinds) -> Res<()> {
        let mut active: Vec<(String, String)> = columns.iter().map(|c| (format!("{c}."), c.clone())).collect();
        let mut rep = maxrep.max(1);
        while !active.is_empty() {
            let ask: Vec<String> = active.iter().map(|a| a.1.clone()).collect();
            let r = if self.version == 0 || rep <= 1 {
                self.request(GETNEXT, 0, 0, &ask)
            } else {
                self.request(GETBULK, 0, rep, &ask)
            };
            let binds = match r {
                Ok(b) => b,
                Err(e) if e.contains("noSuchName") && active.len() > 1 => {
                    // v1 end of mib: find out which column it was
                    for a in std::mem::take(&mut active) {
                        self.walk_from(&a.0, a.1, out)?;
                    }
                    return Ok(());
                }
                Err(e) if e.contains("noSuchName") => return Ok(()),
                Err(e) if rep > 1 && (e.contains("tooBig") || e.contains("genErr") || e.starts_with("No response")) => {
                    rep /= 2;
                    continue;
                }
                Err(e) => return Err(e),
            };
            if binds.is_empty() {
                return Ok(());
            }
            let n = active.len();
            let mut done = vec![false; n];
            for (i, (o, v)) in binds.into_iter().enumerate() {
                let k = i % n;
                if done[k] {
                    continue;
                }
                if v == "endOfMibView" || !o.starts_with(&active[k].0) || !later(&o, &active[k].1) {
                    done[k] = true;
                } else {
                    active[k].1 = o.clone();
                    out.push((o, v));
                }
            }
            let mut d = done.into_iter();
            active.retain(|_| !d.next().unwrap());
        }
        Ok(())
    }

    fn walk_from(&mut self, prefix: &str, mut last: String, out: &mut VarBinds) -> Res<()> {
        loop {
            match self.request(GETNEXT, 0, 0, &[last.clone()]) {
                Ok(b) => match b.into_iter().next() {
                    Some((o, v)) if o.starts_with(prefix) && later(&o, &last) => {
                        last = o.clone();
                        out.push((o, v));
                    }
                    _ => return Ok(()),
                },
                Err(e) if e.contains("noSuchName") => return Ok(()),
                Err(e) => return Err(e),
            }
        }
    }
}

/// Numerical oid order, protects against agents which run in circles.
fn later(a: &str, b: &str) -> bool {
    let n = |s: &str| s.split('.').map(|x| x.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    n(a) > n(b)
}
