//! Обёртки над RustCrypto. Ничего из криптографии ядра не используется.
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::NoPadding};
use aes::{Aes128, Aes192, Aes256};
use hmac::{Hmac, Mac};
use num_bigint::BigUint;
use sha1::{Digest, Sha1};
use sha2::Sha256;

pub const BLOCK: usize = 16;

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    // Без случайных чисел ядра продолжать нельзя.
    getrandom::getrandom(&mut b).expect("getrandom");
    b
}

/// Хеш, выбранный при согласовании: им же строится HMAC.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hash {
    Sha1,
    Sha256,
}

impl Hash {
    pub fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Hash::Sha1 => parts.iter().fold(Sha1::new(), |h, p| h.chain_update(p)).finalize().to_vec(),
            Hash::Sha256 => parts.iter().fold(Sha256::new(), |h, p| h.chain_update(p)).finalize().to_vec(),
        }
    }
    pub fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        fn run<M: Mac + hmac::digest::KeyInit>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut m = <M as Mac>::new_from_slice(key).expect("HMAC принимает ключ любой длины");
            parts.iter().for_each(|p| m.update(p));
            m.finalize().into_bytes().to_vec()
        }
        match self {
            Hash::Sha1 => run::<Hmac<Sha1>>(key, parts),
            Hash::Sha256 => run::<Hmac<Sha256>>(key, parts),
        }
    }
    pub fn len(self) -> usize {
        match self {
            Hash::Sha1 => 20,
            Hash::Sha256 => 32,
        }
    }
    /// Длина метки ESP: HMAC-SHA1-96 и HMAC-SHA2-256-128.
    pub fn icv(self) -> usize {
        match self {
            Hash::Sha1 => 12,
            Hash::Sha256 => 16,
        }
    }
    /// Растягивает ключ так, как это делает IKEv1: K1 = prf(k, seed), K2 = prf(k, K1 | seed) …
    pub fn expand(self, key: &[u8], seed: &[u8], len: usize) -> Vec<u8> {
        let (mut out, mut last) = (Vec::new(), Vec::new());
        while out.len() < len {
            last = self.hmac(key, &[&last, seed]);
            out.extend_from_slice(&last);
        }
        out.truncate(len);
        out
    }
}

/// Сравнение без раннего выхода.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// AES-CBC на месте. Длина данных кратна блоку, ключ 16, 24 или 32 байта.
pub fn cbc(encrypt: bool, key: &[u8], iv: &[u8], data: &mut [u8]) -> bool {
    macro_rules! go {
        ($aes:ty) => {
            if encrypt {
                let len = data.len();
                cbc::Encryptor::<$aes>::new_from_slices(key, iv)
                    .is_ok_and(|c| c.encrypt_padded_mut::<NoPadding>(data, len).is_ok())
            } else {
                cbc::Decryptor::<$aes>::new_from_slices(key, iv)
                    .is_ok_and(|c| c.decrypt_padded_mut::<NoPadding>(data).is_ok())
            }
        };
    }
    if data.len() % BLOCK != 0 {
        return false;
    }
    match key.len() {
        16 => go!(Aes128),
        24 => go!(Aes192),
        32 => go!(Aes256),
        _ => false,
    }
}

/// Диффи — Хеллман, группа 14.
pub struct Dh {
    secret: BigUint,
    pub public: Vec<u8>,
}

/// MODP2048 (RFC 3526); байты взяты из strongSwan, key_exchange.c.
const MODP2048: &[u8; 256] = include_bytes!("modp2048.bin");

fn fixed(n: BigUint) -> Vec<u8> {
    let b = n.to_bytes_be();
    let mut out = vec![0; 256 - b.len()];
    out.extend(b);
    out
}

impl Dh {
    pub fn new() -> Dh {
        let secret = BigUint::from_bytes_be(&random::<48>());
        let p = BigUint::from_bytes_be(MODP2048);
        let public = fixed(BigUint::from(2u8).modpow(&secret, &p));
        Dh { secret, public }
    }
    pub fn shared(&self, peer: &[u8]) -> Option<Vec<u8>> {
        let p = BigUint::from_bytes_be(MODP2048);
        let peer = BigUint::from_bytes_be(peer);
        // Вырожденные значения дали бы предсказуемый секрет.
        let one = BigUint::from(1u8);
        (peer > one && peer < &p - &one).then(|| fixed(peer.modpow(&self.secret, &p)))
    }
}
