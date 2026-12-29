//! ESP в транспортном режиме (RFC 4303), всегда внутри UDP 4500: переносит L2TP (UDP 1701).
use crate::crypto::{self, BLOCK, Hash};

#[derive(Clone)]
pub struct Sa {
    pub spi: [u8; 4],
    pub enc: Vec<u8>,
    pub auth: Vec<u8>,
    pub hash: Hash,
}

pub struct Outbound {
    pub sa: Sa,
    seq: u32,
}

pub struct Inbound {
    pub sa: Sa,
    top: u32,
    window: u64,
}

impl Outbound {
    pub fn new(sa: Sa) -> Outbound {
        Outbound { sa, seq: 0 }
    }
    /// Пакет L2TP → ESP. None, когда кончились номера: SA нужно менять.
    pub fn seal(&mut self, l2tp: &[u8]) -> Option<Vec<u8>> {
        self.seq = self.seq.checked_add(1)?;
        // Заголовок UDP внутри ESP. Контрольная сумма 0 в IPv4 допустима, а целостность даёт ESP.
        let mut plain = Vec::with_capacity(l2tp.len() + 40);
        for field in [1701, 1701, (l2tp.len() + 8) as u16, 0] {
            plain.extend_from_slice(&field.to_be_bytes());
        }
        plain.extend_from_slice(l2tp);
        let pad = (BLOCK - (plain.len() + 2) % BLOCK) % BLOCK;
        plain.extend((1..=pad as u8).chain([pad as u8, 17]));
        let iv = crypto::random::<BLOCK>();
        if !crypto::cbc(true, &self.sa.enc, &iv, &mut plain) {
            return None;
        }
        let mut out = Vec::with_capacity(plain.len() + 40);
        out.extend_from_slice(&self.sa.spi);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&iv);
        out.extend_from_slice(&plain);
        let tag = self.sa.hash.hmac(&self.sa.auth, &[&out]);
        out.extend_from_slice(&tag[..self.sa.hash.icv()]);
        Some(out)
    }
}

impl Inbound {
    pub fn new(sa: Sa) -> Inbound {
        Inbound { sa, top: 0, window: 0 }
    }
    /// ESP → пакет L2TP. Всё чужое, повторное и изменённое отбрасывается.
    pub fn open(&mut self, packet: &[u8]) -> Option<Vec<u8>> {
        let icv = self.sa.hash.icv();
        if packet.len() < 8 + BLOCK * 2 + icv || packet[..4] != self.sa.spi {
            return None;
        }
        let (body, tag) = packet.split_at(packet.len() - icv);
        if !crypto::same(&self.sa.hash.hmac(&self.sa.auth, &[body])[..icv], tag) {
            return None;
        }
        // Окно двигаем только после проверки метки.
        let seq = u32::from_be_bytes(body[4..8].try_into().ok()?);
        if seq == 0 {
            return None;
        }
        if seq > self.top {
            let shift = seq - self.top;
            self.window = if shift < 64 { self.window << shift } else { 0 };
            self.top = seq;
        }
        let back = self.top - seq;
        if back >= 64 || self.window & (1 << back) != 0 {
            return None;
        }
        self.window |= 1 << back;
        let mut plain = body[8 + BLOCK..].to_vec();
        if !crypto::cbc(false, &self.sa.enc, &body[8..8 + BLOCK], &mut plain) {
            return None;
        }
        let (&next, &pad) = (plain.last()?, plain.get(plain.len() - 2)?);
        let udp = plain.get(..plain.len().checked_sub(usize::from(pad) + 2)?)?;
        // Только L2TP: правила SA не пропускают ничего другого.
        if next != 17 || udp.len() < 8 || udp[2..4] != 1701u16.to_be_bytes() {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
        udp.get(8..len).map(<[u8]>::to_vec)
    }
}
