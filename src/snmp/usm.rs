//! SNMPv3 user based security: key derivation, authentication, privacy.
use super::ber::Res;
use aes::{Aes128, Aes192, Aes256};
use cbc::cipher::{block_padding::NoPadding, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use cfb_mode::cipher::AsyncStreamCipher;
use hmac::{Hmac, Mac};
use sha2::Digest;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Auth {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Priv {
    Des,
    Des3,
    Aes128,
    Aes192,
    Aes256,
}

macro_rules! per_hash {
    ($a:expr, $h:ident => $e:expr) => {
        match $a {
            Auth::Md5 => { type $h = md5::Md5; $e }
            Auth::Sha1 => { type $h = sha1::Sha1; $e }
            Auth::Sha224 => { type $h = sha2::Sha224; $e }
            Auth::Sha256 => { type $h = sha2::Sha256; $e }
            Auth::Sha384 => { type $h = sha2::Sha384; $e }
            Auth::Sha512 => { type $h = sha2::Sha512; $e }
        }
    };
}

impl Auth {
    pub fn parse(p: &str) -> Res<Auth> {
        let is = |r| crate::re::isi(r, p);
        Ok(if is(r"^(?:hmac[-_]?)?md5(?:[-_]?96)?$") {
            Auth::Md5
        } else if is(r"sha[-_ ]?224") {
            Auth::Sha224
        } else if is(r"sha[-_ ]?256") {
            Auth::Sha256
        } else if is(r"sha[-_ ]?384") {
            Auth::Sha384
        } else if is(r"sha[-_ ]?512") {
            Auth::Sha512
        } else if is(r"^(?:hmac[-_]?)?sha1?(?:[-_]?96)?$") {
            Auth::Sha1
        } else {
            return Err(format!("The authProtocol \"{}\" is unknown", p.to_lowercase()));
        })
    }
    pub fn mac_len(self) -> usize {
        match self {
            Auth::Md5 | Auth::Sha1 => 12,
            Auth::Sha224 => 16,
            Auth::Sha256 => 24,
            Auth::Sha384 => 32,
            Auth::Sha512 => 48,
        }
    }
    fn hash(self, parts: &[&[u8]]) -> Vec<u8> {
        per_hash!(self, H => { let mut h = H::new(); for p in parts { h.update(p); } h.finalize().to_vec() })
    }
    /// RFC 3414 A.2: password to key, not yet localized.
    fn password_key(self, pw: &[u8]) -> Vec<u8> {
        let chunk: Vec<u8> = pw.iter().copied().cycle().take(64 * pw.len()).collect();
        let mut left = 1_048_576usize;
        per_hash!(self, H => {
            let mut h = H::new();
            while left > 0 {
                let n = left.min(chunk.len());
                h.update(&chunk[..n]);
                left -= n;
            }
            h.finalize().to_vec()
        })
    }
    pub fn localized(self, pw: &str, engine: &[u8]) -> Vec<u8> {
        self.localize(&self.password_key(&crate::tc::bytes(pw)), engine)
    }
    fn localize(self, ku: &[u8], engine: &[u8]) -> Vec<u8> {
        self.hash(&[ku, engine, ku])
    }
    pub fn mac(self, key: &[u8], msg: &[u8]) -> Vec<u8> {
        let full = per_hash!(self, H => {
            let mut m = Hmac::<H>::new_from_slice(key).expect("hmac takes any key length");
            m.update(msg);
            m.finalize().into_bytes().to_vec()
        });
        full[..self.mac_len()].to_vec()
    }
}

impl Priv {
    pub fn parse(p: &str) -> Res<Priv> {
        let is = |r| crate::re::isi(r, p);
        Ok(if is(r"^(?:cbc[-_]?)?des$") {
            Priv::Des
        } else if is(r"^3des(?:ede)?$") || is("triple") {
            Priv::Des3
        } else if is(r"aes[-_ ]?192") {
            Priv::Aes192
        } else if is(r"aes[-_ ]?256") {
            Priv::Aes256
        } else if is(r"^aes(?:[-_ ]?128)?$") || is(r"^aescfb128$") {
            Priv::Aes128
        } else {
            return Err(format!("The privProtocol \"{}\" is unknown", p.to_lowercase()));
        })
    }
    fn key_len(self) -> usize {
        match self {
            Priv::Des | Priv::Aes128 => 16,
            Priv::Aes192 => 24,
            Priv::Des3 | Priv::Aes256 => 32,
        }
    }
    /// Localized privacy key. Too short keys are extended the Reeder way,
    /// which is what Net::SNMP and Cisco devices do.
    pub fn key(self, auth: Auth, pw: &str, engine: &[u8]) -> Vec<u8> {
        let mut k = auth.localized(pw, engine);
        let mut last = k.clone();
        while k.len() < self.key_len() {
            last = auth.localize(&auth.password_key(&last), engine);
            k.extend_from_slice(&last);
        }
        k[..self.key_len()].to_vec()
    }
    fn iv(self, key: &[u8], boots: u32, time: u32, salt: &[u8]) -> Vec<u8> {
        match self {
            Priv::Des => key[8..16].iter().zip(salt).map(|(a, b)| a ^ b).collect(),
            Priv::Des3 => key[24..32].iter().zip(salt).map(|(a, b)| a ^ b).collect(),
            _ => [&boots.to_be_bytes()[..], &time.to_be_bytes(), salt].concat(),
        }
    }
    pub fn encrypt(self, key: &[u8], boots: u32, time: u32, salt: &[u8; 8], data: &[u8]) -> Vec<u8> {
        let iv = self.iv(key, boots, time, salt);
        let mut d = data.to_vec();
        if matches!(self, Priv::Des | Priv::Des3) {
            d.resize(d.len().div_ceil(8) * 8, 0);
        }
        let n = d.len();
        macro_rules! cfb { ($c:ty) => { cfb_mode::Encryptor::<$c>::new_from_slices(key, &iv).unwrap().encrypt(&mut d) }; }
        match self {
            Priv::Des => {
                cbc::Encryptor::<des::Des>::new_from_slices(&key[..8], &iv).unwrap().encrypt_padded_mut::<NoPadding>(&mut d, n).unwrap();
            }
            Priv::Des3 => {
                cbc::Encryptor::<des::TdesEde3>::new_from_slices(&key[..24], &iv).unwrap().encrypt_padded_mut::<NoPadding>(&mut d, n).unwrap();
            }
            Priv::Aes128 => cfb!(Aes128),
            Priv::Aes192 => cfb!(Aes192),
            Priv::Aes256 => cfb!(Aes256),
        }
        d
    }
    pub fn decrypt(self, key: &[u8], boots: u32, time: u32, salt: &[u8], data: &[u8]) -> Res<Vec<u8>> {
        if salt.len() != 8 {
            return Err("The msgPrivacyParameters length is invalid".into());
        }
        let bad = |_| "The encryptedPDU length is invalid".to_string();
        let iv = self.iv(key, boots, time, salt);
        let mut d = data.to_vec();
        macro_rules! cfb { ($c:ty) => { cfb_mode::Decryptor::<$c>::new_from_slices(key, &iv).unwrap().decrypt(&mut d) }; }
        match self {
            Priv::Des => {
                cbc::Decryptor::<des::Des>::new_from_slices(&key[..8], &iv).unwrap().decrypt_padded_mut::<NoPadding>(&mut d).map_err(bad)?;
            }
            Priv::Des3 => {
                cbc::Decryptor::<des::TdesEde3>::new_from_slices(&key[..24], &iv).unwrap().decrypt_padded_mut::<NoPadding>(&mut d).map_err(bad)?;
            }
            Priv::Aes128 => cfb!(Aes128),
            Priv::Aes192 => cfb!(Aes192),
            Priv::Aes256 => cfb!(Aes256),
        }
        Ok(d)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tc::{hexstr, unhex};
    #[test]
    fn rfc3414_keys() {
        let e = unhex("000000000000000000000002");
        assert_eq!(hexstr(&Auth::Md5.localized("maplesyrup", &e)), "526f5eed9fcce26f8964c2930787d82b");
        assert_eq!(hexstr(&Auth::Sha1.localized("maplesyrup", &e)), "6695febc9288e36282235fc7151f128497b38f3f");
    }
    #[test]
    fn privacy_roundtrip() {
        let e = unhex("8000000001020304");
        for p in [Priv::Des, Priv::Des3, Priv::Aes128, Priv::Aes192, Priv::Aes256] {
            let k = p.key(Auth::Sha1, "secretsecret", &e);
            let c = p.encrypt(&k, 1, 2, &[1, 2, 3, 4, 5, 6, 7, 8], b"hello snmp world");
            assert_ne!(&c[..], b"hello snmp world");
            assert_eq!(p.decrypt(&k, 1, 2, &[1, 2, 3, 4, 5, 6, 7, 8], &c).unwrap(), b"hello snmp world");
        }
        assert!(Priv::Des.decrypt(&[0; 16], 0, 0, &[0; 8], &[0; 7]).is_err());
        assert!(Priv::Aes128.decrypt(&[0; 16], 0, 0, &[0; 3], &[0; 7]).is_err());
    }
}
