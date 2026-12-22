//! The small part of ASN.1 BER which SNMP needs.
pub type Res<T> = Result<T, String>;

pub const INTEGER: u8 = 0x02;
pub const OCTETS: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OID: u8 = 0x06;
pub const SEQ: u8 = 0x30;

pub fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    let n = body.len();
    if n < 128 {
        v.push(n as u8);
    } else {
        let b: Vec<u8> = n.to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        v.push(0x80 | b.len() as u8);
        v.extend(b);
    }
    v.extend_from_slice(body);
    v
}

pub fn int(i: i64) -> Vec<u8> {
    let mut b = i.to_be_bytes().to_vec();
    while b.len() > 1 && ((b[0] == 0 && b[1] < 0x80) || (b[0] == 0xff && b[1] >= 0x80)) {
        b.remove(0);
    }
    tlv(INTEGER, &b)
}

pub fn oid(o: &str) -> Res<Vec<u8>> {
    let mut p: Vec<u64> = o
        .trim_matches('.')
        .split('.')
        .map(|x| x.parse().map_err(|_| format!("The OID \"{o}\" is not valid")))
        .collect::<Res<_>>()?;
    if p.len() == 1 {
        p.push(0);
    }
    if p[0] > 2 || p[1] > u32::MAX as u64 {
        return Err(format!("The OID \"{o}\" is not valid"));
    }
    let mut b = vec![];
    for n in std::iter::once(p[0] * 40 + p[1]).chain(p[2..].iter().copied()) {
        let mut t = vec![(n & 0x7f) as u8];
        let mut n = n >> 7;
        while n > 0 {
            t.push((n & 0x7f) as u8 | 0x80);
            n >>= 7;
        }
        b.extend(t.iter().rev());
    }
    Ok(tlv(OID, &b))
}

pub struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader { b }
    }
    pub fn empty(&self) -> bool {
        self.b.is_empty()
    }
    pub fn any(&mut self) -> Res<(u8, &'a [u8])> {
        let bad = || "Received a malformed SNMP message".to_string();
        let (tag, l) = (*self.b.first().ok_or_else(bad)?, *self.b.get(1).ok_or_else(bad)? as usize);
        let (mut len, mut p) = (l, 2);
        if l >= 0x80 {
            let n = l & 0x7f;
            if n == 0 || n > 4 || self.b.len() < 2 + n {
                return Err(bad());
            }
            len = self.b[2..2 + n].iter().fold(0, |a, b| (a << 8) | *b as usize);
            p += n;
        }
        let end = p.checked_add(len).filter(|e| *e <= self.b.len()).ok_or_else(bad)?;
        let r = &self.b[p..end];
        self.b = &self.b[end..];
        Ok((tag, r))
    }
    pub fn expect(&mut self, tag: u8) -> Res<&'a [u8]> {
        let (t, b) = self.any()?;
        if t == tag { Ok(b) } else { Err(format!("Expected ASN.1 type 0x{tag:02x} but found 0x{t:02x}")) }
    }
    pub fn int(&mut self) -> Res<i64> {
        Ok(signed(self.expect(INTEGER)?) as i64)
    }
}

pub fn signed(b: &[u8]) -> i128 {
    let init = if b.first().is_some_and(|x| x & 0x80 != 0) { -1 } else { 0 };
    b.iter().take(15).fold(init, |a, x| (a << 8) | *x as i128)
}
pub fn unsigned(b: &[u8]) -> u128 {
    b.iter().take(16).fold(0, |a, x| (a << 8) | *x as u128)
}

pub fn oid_str(b: &[u8]) -> String {
    let mut parts: Vec<u64> = vec![];
    let mut n: u64 = 0;
    for x in b {
        n = (n << 7) | (*x & 0x7f) as u64;
        if x & 0x80 == 0 {
            if parts.is_empty() {
                let f = (n / 40).min(2);
                parts.push(f);
                n -= f * 40;
            }
            parts.push(n);
            n = 0;
        }
    }
    parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(".")
}

/// Value of a varbind as text. Octet strings are kept as one char per byte.
pub fn value(tag: u8, b: &[u8]) -> String {
    match tag {
        INTEGER => signed(b).to_string(),
        OID => oid_str(b),
        NULL => String::new(),
        0x40 if b.len() == 4 => b.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("."),
        0x41 | 0x42 | 0x43 | 0x46 | 0x47 => unsigned(b).to_string(),
        0x80 => "noSuchObject".into(),
        0x81 => "noSuchInstance".into(),
        0x82 => "endOfMibView".into(),
        _ => b.iter().map(|x| *x as char).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        for o in ["1.3.6.1.4.1.9.9.4294967295", "2.100.3", "1.3"] {
            let e = oid(o).unwrap();
            assert_eq!(oid_str(Reader::new(&e).expect(OID).unwrap()), o);
        }
        for i in [0, -1, 127, 128, -129, 2147483647, -2147483648] {
            assert_eq!(Reader::new(&int(i)).int().unwrap(), i);
        }
        let long = tlv(OCTETS, &[7; 300]);
        assert_eq!(Reader::new(&long).expect(OCTETS).unwrap().len(), 300);
        assert_eq!(value(0x46, &[0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), "18446744073709551615");
    }
    #[test]
    fn malformed_input_is_an_error() {
        for b in [&[][..], &[0x30], &[0x30, 0x05, 1], &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff], &[0x30, 0x80]] {
            assert!(Reader::new(b).any().is_err());
        }
        assert!(oid("1.3.x").is_err());
    }
}
