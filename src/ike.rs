//! IKEv1, инициатор: Main Mode с общим ключом, Quick Mode (транспортный режим поверх UDP),
//! проверка связи (DPD) и удаление SA. RFC 2408, 2409, 3706, 3947.
use crate::crypto::{self, BLOCK, Dh, Hash};
use crate::esp::Sa;
use md5::{Digest, Md5};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const SA_P: u8 = 1;
const PROPOSAL: u8 = 2;
const TRANSFORM: u8 = 3;
const KE: u8 = 4;
const ID: u8 = 5;
const HASH_P: u8 = 8;
const NONCE: u8 = 10;
const NOTIFY: u8 = 11;
const DELETE: u8 = 12;
const VENDOR: u8 = 13;
const NAT_D: u8 = 20;
const NAT_OA: u8 = 21;

const MAIN: u8 = 2;
const INFO: u8 = 5;
const QUICK: u8 = 32;

const R_U_THERE: u16 = 36136;
const R_U_THERE_ACK: u16 = 36137;

pub const BAD_KEY: &str = "IPsec: неверный общий ключ.";
const BAD_PROPOSAL: &str = "Сервер не принял наборы шифров IKE или ESP.";

#[derive(Clone, Copy)]
pub struct Ports {
    pub ike: u16,
    pub natt: u16,
}

pub const PORTS: Ports = Ports { ike: 500, natt: 4500 };

/// Что пришло от сервера после установления SA.
pub enum Event {
    None,
    Alive,
    /// Сервер удалил SA или начал переговоры сам: туннель нужно поднимать заново.
    Restart(&'static str),
}

pub struct Ike {
    server: Ipv4Addr,
    local: Ipv4Addr,
    ports: Ports,
    cookies: [u8; 16],
    hash: Hash,
    skeyid_d: Vec<u8>,
    skeyid_a: Vec<u8>,
    key: Vec<u8>,
    /// Последний блок шифротекста первой фазы: из него получаются IV остальных обменов.
    last_block: Vec<u8>,
    /// Ответ третьего сообщения Quick Mode: повторяем, если сервер повторил второе.
    last_quick: Vec<u8>,
    dpd_seq: u32,
}

/// Пара SA второй фазы.
pub struct Child {
    pub inbound: Sa,
    pub outbound: Sa,
}

pub fn payloads(mut first: u8, mut data: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    while first != 0 {
        let len = usize::from(u16::from_be_bytes([*data.get(2)?, *data.get(3)?]));
        if len < 4 || len > data.len() {
            return None;
        }
        out.push((first, &data[4..len]));
        first = data[0];
        data = &data[len..];
    }
    Some(out)
}

fn chain(items: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, (_, body)) in items.iter().enumerate() {
        out.push(items.get(i + 1).map_or(0, |n| n.0));
        out.push(0);
        out.extend_from_slice(&(body.len() as u16 + 4).to_be_bytes());
        out.extend_from_slice(body);
    }
    out
}

fn find<'a>(list: &[(u8, &'a [u8])], kind: u8) -> Option<&'a [u8]> {
    list.iter().find(|p| p.0 == kind).map(|p| p.1)
}

fn tv(out: &mut Vec<u8>, kind: u16, value: u16) {
    out.extend_from_slice(&(kind | 0x8000).to_be_bytes());
    out.extend_from_slice(&value.to_be_bytes());
}

/// Значения атрибутов-TV из тела Transform.
fn attribute(transform: &[u8], wanted: u16) -> Option<u16> {
    let mut a = transform.get(4..)?;
    while a.len() >= 4 {
        let kind = u16::from_be_bytes([a[0], a[1]]);
        let value = u16::from_be_bytes([a[2], a[3]]);
        if kind == wanted | 0x8000 {
            return Some(value);
        }
        let skip = if kind & 0x8000 != 0 { 4 } else { 4 + usize::from(value) };
        a = a.get(skip..)?;
    }
    None
}

/// SA с одним Proposal и несколькими Transform.
fn sa_body(protocol: u8, spi: &[u8], transforms: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let items: Vec<(u8, Vec<u8>)> = transforms
        .iter()
        .enumerate()
        .map(|(i, (id, attrs))| {
            let mut t = vec![i as u8 + 1, *id, 0, 0];
            t.extend_from_slice(attrs);
            (TRANSFORM, t)
        })
        .collect();
    let mut proposal = vec![1, protocol, spi.len() as u8, items.len() as u8];
    proposal.extend_from_slice(spi);
    proposal.extend(chain(&items));
    let mut sa = vec![0, 0, 0, 1, 0, 0, 0, 1];
    sa.extend(chain(&[(PROPOSAL, proposal)]));
    sa
}

/// Выбранный сервером Transform и SPI из ответной SA.
fn chosen(sa: &[u8]) -> Option<(&[u8], &[u8])> {
    let proposal = find(&payloads(PROPOSAL, sa.get(8..)?)?, PROPOSAL)?;
    let spi_len = usize::from(*proposal.get(2)?);
    let spi = proposal.get(4..4 + spi_len)?;
    let transform = find(&payloads(TRANSFORM, proposal.get(4 + spi_len..)?)?, TRANSFORM)?;
    Some((transform, spi))
}

fn header(cookies: &[u8; 16], next: u8, exchange: u8, flags: u8, id: u32, body: &[u8]) -> Vec<u8> {
    let mut m = cookies.to_vec();
    m.extend_from_slice(&[next, 0x10, exchange, flags]);
    m.extend_from_slice(&id.to_be_bytes());
    m.extend_from_slice(&(28 + body.len() as u32).to_be_bytes());
    m.extend_from_slice(body);
    m
}

fn nat_hash(hash: Hash, cookies: &[u8; 16], ip: Ipv4Addr, port: u16) -> Vec<u8> {
    hash.digest(&[cookies, &ip.octets(), &port.to_be_bytes()])
}

fn vendor(text: &str) -> Vec<u8> {
    Md5::digest(text.as_bytes()).to_vec()
}

/// Тип Notify из его тела.
fn notify_type(body: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes([*body.get(6)?, *body.get(7)?]))
}

struct Wire<'a> {
    socket: &'a UdpSocket,
    to: SocketAddr,
    /// На порту 4500 перед IKE идут четыре нулевых байта.
    marker: bool,
}

impl Wire<'_> {
    fn send(&self, message: &[u8]) -> Result<(), String> {
        let mut p = if self.marker { vec![0; 4] } else { Vec::new() };
        p.extend_from_slice(message);
        self.socket.send_to(&p, self.to).map(drop).map_err(|e| format!("Сеть недоступна: {e}."))
    }

    /// Шлёт `message`, пока `accept` не узнает ответ. Повторы через 1, 2, 4 и 8 секунд.
    fn exchange<T>(
        &self,
        message: &[u8],
        alive: &dyn Fn() -> Result<(), String>,
        step: Duration,
        mut accept: impl FnMut(&[u8]) -> Result<Option<T>, String>,
    ) -> Result<Option<T>, String> {
        let mut buf = [0u8; 4096];
        for wait in [1u32, 2, 4, 8] {
            self.send(message)?;
            let end = Instant::now() + step * wait;
            while Instant::now() < end {
                alive()?;
                let Ok((n, from)) = self.socket.recv_from(&mut buf) else { continue };
                if from != self.to {
                    continue;
                }
                let data = if self.marker {
                    match buf[..n].strip_prefix(&[0; 4]) {
                        Some(d) => d,
                        None => continue,
                    }
                } else {
                    &buf[..n]
                };
                if data.len() < 28 || data[..8] != message[..8] {
                    continue;
                }
                let len = u32::from_be_bytes(data[24..28].try_into().unwrap_or_default()) as usize;
                if len < 28 || len > data.len() {
                    continue;
                }
                if let Some(answer) = accept(&data[..len])? {
                    return Ok(Some(answer));
                }
            }
        }
        Ok(None)
    }
}

/// Отказ, присланный открытым текстом.
fn refusal(data: &[u8]) -> Option<&'static str> {
    if data[18] != INFO || data[19] & 1 != 0 {
        return None;
    }
    let list = payloads(data[16], &data[28..])?;
    match notify_type(find(&list, NOTIFY)?)? {
        14 => Some(BAD_PROPOSAL),
        16 | 23 => Some(BAD_KEY),
        _ => None,
    }
}

impl Ike {
    /// Первая фаза. `socket` не подключён и имеет таймаут чтения.
    pub fn main_mode(
        socket: &UdpSocket,
        server: Ipv4Addr,
        local: Ipv4Addr,
        ports: Ports,
        psk: &[u8],
        alive: &dyn Fn() -> Result<(), String>,
        step: Duration,
    ) -> Result<Ike, String> {
        let mut cookies = [0u8; 16];
        cookies[..8].copy_from_slice(&crypto::random::<8>());
        let port = socket.local_addr().map_err(|e| e.to_string())?.port();

        // 1–2: выбор шифров. AES-256/128, SHA2-256/SHA1, MODP2048, PSK.
        let mut transforms = Vec::new();
        for (bits, hash) in [(256, 4), (128, 4), (256, 2), (128, 2)] {
            let mut a = Vec::new();
            for (kind, value) in [(1, 7), (14, bits), (2, hash), (3, 1), (4, 14), (11, 1), (12, 28800)] {
                tv(&mut a, kind, value);
            }
            transforms.push((1u8, a));
        }
        let sa_i = sa_body(1, &[], &transforms);
        let body = chain(&[
            (SA_P, sa_i.clone()),
            (VENDOR, vendor("RFC 3947")),
            (VENDOR, vec![0xaf, 0xca, 0xd7, 0x13, 0x68, 0xa1, 0xf1, 0xc9, 0x6b, 0x86, 0x96, 0xfc, 0x77, 0x57, 0x01, 0x00]),
        ]);
        let msg1 = header(&cookies, SA_P, MAIN, 0, 0, &body);
        let wire = Wire { socket, to: (server, ports.ike).into(), marker: false };
        let msg2 = wire
            .exchange(&msg1, alive, step, |d| {
                if let Some(why) = refusal(d) {
                    return Err(why.into());
                }
                Ok((d[18] == MAIN && d[19] == 0).then(|| d.to_vec()))
            })?
            .ok_or("IPsec не установлен: сервер не отвечает на UDP 500.")?;
        cookies.copy_from_slice(&msg2[..16]);
        let list = payloads(msg2[16], &msg2[28..]).ok_or("IPsec: повреждённый ответ сервера.")?;
        let (t, _) = find(&list, SA_P).and_then(chosen).ok_or(BAD_PROPOSAL)?;
        let hash = match attribute(t, 2) {
            Some(4) => Hash::Sha256,
            Some(2) => Hash::Sha1,
            _ => return Err(BAD_PROPOSAL.into()),
        };
        let key_len = match (attribute(t, 1), attribute(t, 14), attribute(t, 4)) {
            (Some(7), Some(bits @ (128 | 256)), Some(14)) => usize::from(bits / 8),
            _ => return Err(BAD_PROPOSAL.into()),
        };
        if !list.iter().any(|p| p.0 == VENDOR && p.1 == vendor("RFC 3947")) {
            return Err("Сервер не поддерживает NAT-T (RFC 3947).".into());
        }

        // 3–4: ключи и NAT-D. Свой адрес намеренно «искажаем»: сервер решит, что мы за NAT,
        // и пустит ESP внутри UDP 4500 — обычным сокетом, без XFRM.
        let dh = Dh::new();
        let ni = crypto::random::<32>().to_vec();
        let body = chain(&[
            (KE, dh.public.clone()),
            (NONCE, ni.clone()),
            (NAT_D, nat_hash(hash, &cookies, server, ports.ike)),
            (NAT_D, nat_hash(hash, &cookies, Ipv4Addr::UNSPECIFIED, port)),
        ]);
        let msg3 = header(&cookies, KE, MAIN, 0, 0, &body);
        let msg4 = wire
            .exchange(&msg3, alive, step, |d| {
                if let Some(why) = refusal(d) {
                    return Err(why.into());
                }
                Ok((d[18] == MAIN && d[16] == KE && d[19] == 0).then(|| d.to_vec()))
            })?
            .ok_or("IPsec не установлен: сервер прервал обмен ключами.")?;
        let list = payloads(msg4[16], &msg4[28..]).ok_or("IPsec: повреждённый ответ сервера.")?;
        let peer = find(&list, KE).ok_or("IPsec: нет ключа сервера.")?;
        let nr = find(&list, NONCE).ok_or("IPsec: нет nonce сервера.")?.to_vec();
        let gxy = dh.shared(peer).ok_or("IPsec: недопустимый ключ сервера.")?;

        let (cky_i, cky_r) = cookies.split_at(8);
        let skeyid = hash.hmac(psk, &[&ni, &nr]);
        let skeyid_d = hash.hmac(&skeyid, &[&gxy, cky_i, cky_r, &[0]]);
        let skeyid_a = hash.hmac(&skeyid, &[&skeyid_d, &gxy, cky_i, cky_r, &[1]]);
        let skeyid_e = hash.hmac(&skeyid, &[&skeyid_a, &gxy, cky_i, cky_r, &[2]]);
        let key = if skeyid_e.len() >= key_len {
            skeyid_e[..key_len].to_vec()
        } else {
            // K1 = prf(SKEYID_e, 0), K2 = prf(SKEYID_e, K1) …
            let mut k = hash.hmac(&skeyid_e, &[&[0]]);
            let mut last = k.clone();
            while k.len() < key_len {
                last = hash.hmac(&skeyid_e, &[&last]);
                k.extend_from_slice(&last);
            }
            k.truncate(key_len);
            k
        };
        let mut iv = hash.digest(&[&dh.public, peer]);
        iv.truncate(BLOCK);

        // 5–6: подтверждение ключа, уже на порту 4500 и зашифрованно.
        let mut id_i = vec![1, 0, 0, 0];
        id_i.extend(local.octets());
        let hash_i = hash.hmac(&skeyid, &[&dh.public, peer, cky_i, cky_r, &sa_i, &id_i]);
        let mut plain = chain(&[(ID, id_i), (HASH_P, hash_i)]);
        plain.resize(plain.len().div_ceil(BLOCK) * BLOCK, 0);
        crypto::cbc(true, &key, &iv, &mut plain);
        iv = plain[plain.len() - BLOCK..].to_vec();
        let msg5 = header(&cookies, ID, MAIN, 1, 0, &plain);
        let wire = Wire { socket, to: (server, ports.natt).into(), marker: true };
        let (last_block, ok) = wire
            .exchange(&msg5, alive, step, |d| {
                if let Some(why) = refusal(d) {
                    return Err(why.into());
                }
                if d[19] & 1 == 0 {
                    return Ok(None);
                }
                // Зашифрованный Info вместо шестого сообщения — отказ.
                if d[18] == INFO {
                    return Err(BAD_KEY.into());
                }
                let mut plain = d[28..].to_vec();
                if d[18] != MAIN || plain.len() < BLOCK || !crypto::cbc(false, &key, &iv, &mut plain) {
                    return Ok(None);
                }
                let ok = payloads(d[16], &plain).is_some_and(|list| {
                    let (Some(id_r), Some(got)) = (find(&list, ID), find(&list, HASH_P)) else { return false };
                    let want = hash.hmac(&skeyid, &[peer, &dh.public, cky_r, cky_i, &sa_i, id_r]);
                    crypto::same(&want, got)
                });
                Ok(Some((d[d.len() - BLOCK..].to_vec(), ok)))
            })?
            .ok_or("IPsec не установлен: нет ответа на проверку ключа (неверный PSK или закрыт UDP 4500).")?;
        if !ok {
            return Err(BAD_KEY.into());
        }
        Ok(Ike { server, local, ports, cookies, hash, skeyid_d, skeyid_a, key, last_block, last_quick: Vec::new(), dpd_seq: u32::from_be_bytes(crypto::random::<4>()) >> 1 })
    }

    fn iv(&self, id: u32) -> Vec<u8> {
        let mut iv = self.hash.digest(&[&self.last_block, &id.to_be_bytes()]);
        iv.truncate(BLOCK);
        iv
    }

    /// Шифрует цепочку, первым элементом которой идёт HASH.
    fn seal(&self, exchange: u8, id: u32, iv: &[u8], items: &[(u8, Vec<u8>)]) -> Vec<u8> {
        let mut plain = chain(items);
        plain.resize(plain.len().div_ceil(BLOCK) * BLOCK, 0);
        crypto::cbc(true, &self.key, iv, &mut plain);
        header(&self.cookies, items[0].0, exchange, 1, id, &plain)
    }

    /// Расшифровывает и отделяет HASH от остатка без выравнивания.
    fn unseal(&self, message: &[u8], iv: &[u8]) -> Option<(Vec<u8>, u8, Vec<u8>)> {
        let mut plain = message[28..].to_vec();
        if message[19] & 1 == 0 || message[16] != HASH_P || plain.len() < BLOCK || !crypto::cbc(false, &self.key, iv, &mut plain) {
            return None;
        }
        let list = payloads(HASH_P, &plain)?;
        let used: usize = list.iter().map(|p| p.1.len() + 4).sum();
        let start = list.first()?.1.len() + 4;
        Some((list[0].1.to_vec(), plain[0], plain[start..used].to_vec()))
    }

    fn wire<'a>(&self, socket: &'a UdpSocket) -> Wire<'a> {
        Wire { socket, to: (self.server, self.ports.natt).into(), marker: true }
    }

    /// Вторая фаза: новая пара SA для L2TP. Без PFS. Используется и при смене ключей.
    pub fn quick_mode(&mut self, socket: &UdpSocket, alive: &dyn Fn() -> Result<(), String>, step: Duration) -> Result<Child, String> {
        let id = u32::from_be_bytes(crypto::random::<4>()).max(1);
        let spi = loop {
            // SPI 0–255 зарезервированы.
            let s = crypto::random::<4>();
            if u32::from_be_bytes(s) > 255 {
                break s;
            }
        };
        let mut transforms = Vec::new();
        for (bits, auth) in [(256, 5), (128, 5), (256, 2), (128, 2)] {
            let mut a = Vec::new();
            // life, длительность, UDP-транспортный режим, алгоритм метки, длина ключа
            for (kind, value) in [(1, 1), (2, 3600), (4, 4), (5, auth), (6, bits)] {
                tv(&mut a, kind, value);
            }
            transforms.push((12u8, a));
        }
        let ni = crypto::random::<32>().to_vec();
        let id_payload = |ip: Ipv4Addr| {
            let mut b = vec![1, 17, 0x06, 0xa5];
            b.extend(ip.octets());
            b
        };
        let address = |ip: Ipv4Addr| {
            let mut b = vec![1, 0, 0, 0];
            b.extend(ip.octets());
            b
        };
        let rest = vec![
            (SA_P, sa_body(3, &spi, &transforms)),
            (NONCE, ni.clone()),
            (ID, id_payload(self.local)),
            (ID, id_payload(self.server)),
            (NAT_OA, address(self.local)),
            (NAT_OA, address(self.server)),
        ];
        let hash1 = self.hash.hmac(&self.skeyid_a, &[&id.to_be_bytes(), &chain(&rest)]);
        let mut items = vec![(HASH_P, hash1)];
        items.extend(rest);
        let msg1 = self.seal(QUICK, id, &self.iv(id), &items);
        let reply_iv = msg1[msg1.len() - BLOCK..].to_vec();
        let msg2 = self
            .wire(socket)
            .exchange(&msg1, alive, step, |d| {
                if d[18] == INFO && d[19] & 1 != 0 {
                    let info_id = u32::from_be_bytes(d[20..24].try_into().unwrap_or_default());
                    if let Some((_, first, rest)) = self.unseal(d, &self.iv(info_id)) {
                        let list = payloads(first, &rest).unwrap_or_default();
                        if matches!(find(&list, NOTIFY).and_then(notify_type), Some(14 | 18)) {
                            return Err(BAD_PROPOSAL.into());
                        }
                    }
                }
                Ok((d[18] == QUICK && d[20..24] == id.to_be_bytes()).then(|| d.to_vec()))
            })?
            .ok_or("IPsec не установлен: сервер не ответил на Quick Mode.")?;
        let bad = "IPsec: повреждённый ответ Quick Mode.";
        let (hash2, first, rest) = self.unseal(&msg2, &reply_iv).ok_or(bad)?;
        if !crypto::same(&self.hash.hmac(&self.skeyid_a, &[&id.to_be_bytes(), &ni, &rest]), &hash2) {
            return Err(bad.into());
        }
        let list = payloads(first, &rest).ok_or(bad)?;
        let (t, peer_spi) = find(&list, SA_P).and_then(chosen).ok_or(BAD_PROPOSAL)?;
        let nr = find(&list, NONCE).ok_or(bad)?;
        let hash = match attribute(t, 5) {
            Some(5) => Hash::Sha256,
            Some(2) => Hash::Sha1,
            _ => return Err(BAD_PROPOSAL.into()),
        };
        let key_len = match attribute(t, 6) {
            Some(bits @ (128 | 256)) => usize::from(bits / 8),
            _ => return Err(BAD_PROPOSAL.into()),
        };
        let peer_spi: [u8; 4] = peer_spi.try_into().map_err(|_| bad)?;

        let hash3 = self.hash.hmac(&self.skeyid_a, &[&[0], &id.to_be_bytes(), &ni, nr]);
        let msg3 = self.seal(QUICK, id, &msg2[msg2.len() - BLOCK..], &[(HASH_P, hash3)]);
        self.wire(socket).send(&msg3)?;
        self.last_quick = msg3;

        let sa = |spi: [u8; 4]| {
            let mut seed = vec![3];
            seed.extend(spi);
            seed.extend_from_slice(&ni);
            seed.extend_from_slice(nr);
            let mut material = self.hash.expand(&self.skeyid_d, &seed, key_len + hash.len());
            let auth = material.split_off(key_len);
            Sa { spi, enc: material, auth, hash }
        };
        Ok(Child { inbound: sa(spi), outbound: sa(peer_spi) })
    }

    fn info(&self, socket: &UdpSocket, kind: u8, body: Vec<u8>) {
        let id = u32::from_be_bytes(crypto::random::<4>()).max(1);
        let hash = self.hash.hmac(&self.skeyid_a, &[&id.to_be_bytes(), &chain(&[(kind, body.clone())])]);
        let m = self.seal(INFO, id, &self.iv(id), &[(HASH_P, hash), (kind, body)]);
        // Потерю переживём: DPD повторяется, а Delete — только вежливость.
        let _ = self.wire(socket).send(&m);
    }

    fn notify(&self, socket: &UdpSocket, kind: u16, seq: &[u8]) {
        let mut b = vec![0, 0, 0, 1, 1, 16];
        b.extend(kind.to_be_bytes());
        b.extend(self.cookies);
        b.extend_from_slice(seq);
        self.info(socket, NOTIFY, b);
    }

    /// R-U-THERE: живой сервер ответит.
    pub fn probe(&mut self, socket: &UdpSocket) {
        self.dpd_seq = self.dpd_seq.wrapping_add(1);
        self.notify(socket, R_U_THERE, &self.dpd_seq.to_be_bytes());
    }

    pub fn delete_child(&self, socket: &UdpSocket, spi: [u8; 4]) {
        let mut b = vec![0, 0, 0, 1, 3, 4, 0, 1];
        b.extend(spi);
        self.info(socket, DELETE, b);
    }

    pub fn delete(&self, socket: &UdpSocket) {
        let mut b = vec![0, 0, 0, 1, 1, 16, 0, 1];
        b.extend(self.cookies);
        self.info(socket, DELETE, b);
    }

    /// Сообщение IKE (без маркера), пришедшее при работающем туннеле.
    pub fn handle(&mut self, socket: &UdpSocket, data: &[u8], outbound_spi: [u8; 4]) -> Event {
        if data.len() < 28 || data[..16] != self.cookies {
            return Event::None;
        }
        let len = u32::from_be_bytes(data[24..28].try_into().unwrap_or_default()) as usize;
        if len < 28 || len > data.len() {
            return Event::None;
        }
        let data = &data[..len];
        let id = u32::from_be_bytes(data[20..24].try_into().unwrap_or_default());
        if data[18] == QUICK {
            // Повтор второго сообщения: наше третье потерялось.
            if self.last_quick.get(20..24) == Some(&data[20..24]) {
                let _ = self.wire(socket).send(&self.last_quick);
                return Event::None;
            }
            let ours = self.unseal(data, &self.iv(id)).is_some_and(|(hash, _, rest)| {
                crypto::same(&self.hash.hmac(&self.skeyid_a, &[&data[20..24], &rest]), &hash)
            });
            return if ours { Event::Restart("Сервер начал смену ключей.") } else { Event::None };
        }
        if data[18] != INFO {
            return Event::None;
        }
        let Some((hash, first, rest)) = self.unseal(data, &self.iv(id)) else { return Event::None };
        if !crypto::same(&self.hash.hmac(&self.skeyid_a, &[&id.to_be_bytes(), &rest]), &hash) {
            return Event::None;
        }
        for (kind, body) in payloads(first, &rest).unwrap_or_default() {
            if kind == NOTIFY && body.len() >= 28 {
                match notify_type(body) {
                    Some(R_U_THERE) => {
                        self.notify(socket, R_U_THERE_ACK, &body[24..28]);
                        return Event::Alive;
                    }
                    Some(R_U_THERE_ACK) => return Event::Alive,
                    _ => {}
                }
            }
            if kind == DELETE && body.len() >= 8 {
                // Протокол 1 — сама IKE SA, 3 — ESP.
                if body[4] == 1 || (body[4] == 3 && body[8..].chunks(4).any(|s| s == outbound_spi)) {
                    return Event::Restart("Сервер закрыл IPsec.");
                }
            }
        }
        Event::Alive
    }
}
