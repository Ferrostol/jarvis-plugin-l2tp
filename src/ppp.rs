//! PPP поверх L2TP: LCP, вход по PAP, CHAP-MD5 или MS-CHAPv2, IPCP.
use crate::crypto;
use des::cipher::{BlockEncrypt, KeyInit};
use md4::{Digest, Md4};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const LCP: u16 = 0xc021;
const PAP: u16 = 0xc023;
const CHAP: u16 = 0xc223;
const IPCP: u16 = 0x8021;
const IPV4: u16 = 0x0021;

pub const BAD_LOGIN: &str = "Сервер отклонил логин или пароль.";

pub enum Input {
    Nothing,
    Ip(Vec<u8>),
    Up { local: Ipv4Addr, peer: Option<Ipv4Addr> },
    Failed(&'static str),
}

#[derive(Clone, Copy, PartialEq)]
enum Auth {
    None,
    Pap,
    Md5,
    Ms,
}

pub struct Ppp {
    user: String,
    password: String,
    mtu: u16,
    magic: [u8; 4],
    auth: Auth,
    our_ack: bool,
    peer_ack: bool,
    authenticated: bool,
    ip_our_ack: bool,
    ip_peer_ack: bool,
    ip: Ipv4Addr,
    peer_ip: Option<Ipv4Addr>,
    /// Что MS-CHAPv2 должен вернуть сервер в доказательство, что знает пароль.
    expect: Option<String>,
    up: bool,
    /// Номер последнего запроса; у LCP и IPCP свои, чтобы чужие пакеты их не сбивали.
    ident: u8,
    lcp_ident: u8,
    ip_ident: u8,
    last: Instant,
    tries: u32,
    step: Duration,
    outbox: Vec<Vec<u8>>,
}

fn options(mut data: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let len = usize::from(*data.get(1)?);
        if len < 2 || len > data.len() {
            return None;
        }
        out.push((data[0], &data[2..len]));
        data = &data[len..];
    }
    Some(out)
}

fn option(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    out.extend([kind, value.len() as u8 + 2]);
    out.extend_from_slice(value);
}

fn des_block(key7: &[u8], data: &[u8]) -> [u8; 8] {
    let bits = key7.iter().fold(0u64, |acc, b| acc << 8 | u64::from(*b));
    let mut key = [0u8; 8];
    for (i, k) in key.iter_mut().enumerate() {
        *k = ((bits >> (49 - 7 * i)) as u8) << 1;
    }
    let mut block = des::cipher::generic_array::GenericArray::clone_from_slice(data);
    des::Des::new(&key.into()).encrypt_block(&mut block);
    block.into()
}

/// RFC 2759: ответ клиента и строка, которую должен прислать сервер.
pub fn ms_chap2(user: &str, password: &str, server: &[u8], peer: &[u8]) -> ([u8; 24], String) {
    let sha = |parts: &[&[u8]]| crypto::Hash::Sha1.digest(parts);
    let unicode: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let nt: [u8; 16] = Md4::digest(&unicode).into();
    // Домен в хеш вызова не входит.
    let name = user.rsplit('\\').next().unwrap_or(user);
    let challenge = sha(&[peer, server, name.as_bytes()]);
    let mut key = nt.to_vec();
    key.resize(21, 0);
    let mut response = [0u8; 24];
    for i in 0..3 {
        response[i * 8..i * 8 + 8].copy_from_slice(&des_block(&key[i * 7..i * 7 + 7], &challenge[..8]));
    }
    let hash_hash = Md4::digest(nt);
    let digest = sha(&[&hash_hash, &response, b"Magic server to client signing constant"]);
    let proof = sha(&[&digest, &challenge[..8], b"Pad to make it do more than one iteration"]);
    let text = proof.iter().fold(String::from("S="), |s, b| s + &format!("{b:02X}"));
    (response, text)
}

impl Ppp {
    pub fn new(user: &str, password: &str, mtu: u16, step: Duration) -> Ppp {
        let mut p = Ppp {
            user: user.into(),
            password: password.into(),
            mtu,
            magic: crypto::random::<4>(),
            auth: Auth::None,
            our_ack: false,
            peer_ack: false,
            authenticated: false,
            ip_our_ack: false,
            ip_peer_ack: false,
            ip: Ipv4Addr::UNSPECIFIED,
            peer_ip: None,
            expect: None,
            up: false,
            ident: 0,
            lcp_ident: 0,
            ip_ident: 0,
            last: Instant::now(),
            tries: 0,
            step,
            outbox: Vec::new(),
        };
        p.request_lcp();
        p
    }

    pub fn take(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.outbox)
    }

    fn frame(protocol: u16, body: &[u8]) -> Vec<u8> {
        let mut f = vec![0xff, 0x03];
        f.extend(protocol.to_be_bytes());
        f.extend_from_slice(body);
        f
    }

    fn send(&mut self, protocol: u16, code: u8, ident: u8, data: &[u8]) {
        let mut b = vec![code, ident];
        b.extend((data.len() as u16 + 4).to_be_bytes());
        b.extend_from_slice(data);
        self.outbox.push(Self::frame(protocol, &b));
    }

    pub fn ip_frame(packet: &[u8]) -> Vec<u8> {
        Self::frame(IPV4, packet)
    }

    fn request_lcp(&mut self) {
        let mut o = Vec::new();
        option(&mut o, 1, &self.mtu.to_be_bytes());
        option(&mut o, 5, &self.magic);
        self.lcp_ident = self.lcp_ident.wrapping_add(1);
        self.send(LCP, 1, self.lcp_ident, &o);
    }

    fn request_ipcp(&mut self) {
        let mut o = Vec::new();
        option(&mut o, 3, &self.ip.octets());
        self.ip_ident = self.ip_ident.wrapping_add(1);
        self.send(IPCP, 1, self.ip_ident, &o);
    }

    fn request_pap(&mut self) {
        let mut d = vec![self.user.len() as u8];
        d.extend_from_slice(self.user.as_bytes());
        d.push(self.password.len() as u8);
        d.extend_from_slice(self.password.as_bytes());
        self.ident = self.ident.wrapping_add(1);
        self.send(PAP, 1, self.ident, &d);
    }

    fn lcp_open(&self) -> bool {
        self.our_ack && self.peer_ack
    }

    fn start_network(&mut self) {
        self.authenticated = true;
        self.tries = 0;
        self.request_ipcp();
    }

    fn lcp_opened(&mut self) {
        self.tries = 0;
        match self.auth {
            Auth::None => self.start_network(),
            Auth::Pap => self.request_pap(),
            // CHAP начинает сервер.
            _ => {}
        }
    }

    /// Повторы запросов. false — переговоры не сходятся.
    pub fn tick(&mut self) -> bool {
        if self.up || self.last.elapsed() < self.step * 2 {
            return true;
        }
        self.last = Instant::now();
        self.tries += 1;
        if !self.our_ack {
            self.request_lcp();
        } else if self.authenticated && !self.ip_our_ack {
            self.request_ipcp();
        } else if !self.authenticated && self.auth == Auth::Pap && self.peer_ack {
            self.request_pap();
        }
        self.tries <= 10
    }

    /// LCP Echo: проверка, что сервер жив.
    pub fn echo(&mut self) {
        let magic = self.magic;
        self.ident = self.ident.wrapping_add(1);
        self.send(LCP, 9, self.ident, &magic);
    }

    pub fn close(&mut self) {
        self.send(LCP, 5, 0, &[]);
    }

    pub fn receive(&mut self, frame: &[u8]) -> Input {
        let f = frame.strip_prefix(&[0xff, 0x03]).unwrap_or(frame);
        let Some(&first) = f.first() else { return Input::Nothing };
        // Нечётный первый байт — сжатое поле протокола.
        let (protocol, body) = if first & 1 == 1 {
            (u16::from(first), &f[1..])
        } else if f.len() >= 2 {
            (u16::from_be_bytes([first, f[1]]), &f[2..])
        } else {
            return Input::Nothing;
        };
        if protocol == IPV4 {
            return if self.up && body.first().is_some_and(|b| b >> 4 == 4) { Input::Ip(body.to_vec()) } else { Input::Nothing };
        }
        if body.len() < 4 {
            return Input::Nothing;
        }
        let (code, ident) = (body[0], body[1]);
        let len = usize::from(u16::from_be_bytes([body[2], body[3]]));
        let Some(data) = body.get(4..len) else { return Input::Nothing };
        match protocol {
            LCP => self.lcp(code, ident, data),
            CHAP => self.chap(code, ident, data),
            PAP if code == 2 && !self.authenticated => {
                self.start_network();
                Input::Nothing
            }
            PAP if code == 3 => Input::Failed(BAD_LOGIN),
            IPCP => self.ipcp(code, ident, data),
            PAP => Input::Nothing,
            _ => {
                // CCP, IPV6CP и прочее не поддерживаем.
                if self.lcp_open() {
                    let mut d = protocol.to_be_bytes().to_vec();
                    d.extend_from_slice(&body[..len.min(64)]);
                    self.ident = self.ident.wrapping_add(1);
                    self.send(LCP, 8, self.ident, &d);
                }
                Input::Nothing
            }
        }
    }

    fn lcp(&mut self, code: u8, ident: u8, data: &[u8]) -> Input {
        let was_open = self.lcp_open();
        match code {
            1 => {
                let Some(list) = options(data) else { return Input::Nothing };
                let (mut reject, mut nak) = (Vec::new(), Vec::new());
                let mut auth = Auth::None;
                for (kind, value) in list {
                    match (kind, value) {
                        (1, _) | (2, _) | (5, _) => {}
                        (3, [0xc0, 0x23]) => auth = Auth::Pap,
                        (3, [0xc2, 0x23, 0x81]) => auth = Auth::Ms,
                        (3, [0xc2, 0x23, 0x05]) => auth = Auth::Md5,
                        (3, _) => option(&mut nak, 3, &[0xc2, 0x23, 0x81]),
                        _ => option(&mut reject, kind, value),
                    }
                }
                if !reject.is_empty() {
                    self.send(LCP, 4, ident, &reject);
                } else if !nak.is_empty() {
                    self.send(LCP, 3, ident, &nak);
                } else {
                    self.auth = auth;
                    self.send(LCP, 2, ident, data);
                    self.peer_ack = true;
                }
            }
            2 if ident == self.lcp_ident => self.our_ack = true,
            3 | 4 if ident == self.lcp_ident => self.request_lcp(),
            5 => {
                self.send(LCP, 6, ident, &[]);
                return Input::Failed(if self.authenticated { "Сервер завершил PPP." } else { BAD_LOGIN });
            }
            9 if was_open => {
                let magic = self.magic;
                self.send(LCP, 10, ident, &magic);
            }
            _ => {}
        }
        if !was_open && self.lcp_open() {
            self.lcp_opened();
        }
        Input::Nothing
    }

    fn chap(&mut self, code: u8, ident: u8, data: &[u8]) -> Input {
        match code {
            1 => {
                let Some(challenge) = data.first().and_then(|n| data.get(1..1 + usize::from(*n))) else { return Input::Nothing };
                let mut value = Vec::new();
                match self.auth {
                    Auth::Ms if challenge.len() == 16 => {
                        let peer = crypto::random::<16>();
                        let (response, proof) = ms_chap2(&self.user, &self.password, challenge, &peer);
                        self.expect = Some(proof);
                        value.extend(peer);
                        value.extend([0; 8]);
                        value.extend(response);
                        value.push(0);
                    }
                    Auth::Md5 => {
                        use md5::{Digest, Md5};
                        value.extend(Md5::new().chain_update([ident]).chain_update(&self.password).chain_update(challenge).finalize());
                    }
                    _ => return Input::Nothing,
                }
                let mut d = vec![value.len() as u8];
                d.extend(value);
                d.extend_from_slice(self.user.as_bytes());
                self.send(CHAP, 2, ident, &d);
                Input::Nothing
            }
            3 => {
                if let Some(expect) = &self.expect {
                    if !data.starts_with(expect.as_bytes()) {
                        return Input::Failed("Сервер не подтвердил, что знает пароль.");
                    }
                } else if self.auth == Auth::Ms {
                    return Input::Nothing;
                }
                if !self.authenticated {
                    self.start_network();
                }
                Input::Nothing
            }
            4 => Input::Failed(BAD_LOGIN),
            _ => Input::Nothing,
        }
    }

    fn ipcp(&mut self, code: u8, ident: u8, data: &[u8]) -> Input {
        // IPCP до входа не принимаем: сервер повторит.
        if !self.authenticated {
            return Input::Nothing;
        }
        let Some(list) = options(data) else { return Input::Nothing };
        let address = list.iter().find_map(|(k, v)| (*k == 3).then(|| <[u8; 4]>::try_from(*v).ok()).flatten()).map(Ipv4Addr::from);
        match code {
            1 => {
                let mut reject = Vec::new();
                list.iter().filter(|o| o.0 != 3).for_each(|(k, v)| option(&mut reject, *k, v));
                if reject.is_empty() {
                    self.peer_ip = address;
                    self.send(IPCP, 2, ident, data);
                    self.ip_peer_ack = true;
                } else {
                    self.send(IPCP, 4, ident, &reject);
                }
            }
            2 if ident == self.ip_ident => self.ip_our_ack = true,
            3 if ident == self.ip_ident => {
                if let Some(a) = address {
                    self.ip = a;
                }
                self.request_ipcp();
            }
            4 if ident == self.ip_ident => return Input::Failed("Сервер не выдаёт IPv4-адрес."),
            _ => {}
        }
        if !self.up && self.ip_our_ack && self.ip_peer_ack && !self.ip.is_unspecified() {
            self.up = true;
            return Input::Up { local: self.ip, peer: self.peer_ip };
        }
        Input::Nothing
    }
}
