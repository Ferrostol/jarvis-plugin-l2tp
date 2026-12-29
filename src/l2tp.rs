//! L2TPv2, сторона LAC (RFC 2661): один туннель, одна сессия.
use std::time::{Duration, Instant};

const SCCRQ: u16 = 1;
const SCCRP: u16 = 2;
const SCCCN: u16 = 3;
const STOP: u16 = 4;
const HELLO: u16 = 6;
const ICRQ: u16 = 10;
const ICRP: u16 = 11;
const ICCN: u16 = 12;
const CDN: u16 = 14;

pub enum Input {
    Nothing,
    /// Сессия готова: можно начинать PPP.
    Up,
    /// Кадр PPP из сессии.
    Frame(Vec<u8>),
    Down,
}

pub struct L2tp {
    id: u16,
    session: u16,
    peer: u16,
    peer_session: u16,
    ns: u16,
    nr: u16,
    /// Управляющие сообщения идут по одному: ждём подтверждения первого.
    queue: Vec<(u16, u16, Vec<u8>)>,
    sent: Option<Instant>,
    tries: u32,
    outbox: Vec<Vec<u8>>,
    step: Duration,
}

fn avp(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend((0x8000 | (value.len() as u16 + 6)).to_be_bytes());
    out.extend([0, 0]);
    out.extend(kind.to_be_bytes());
    out.extend_from_slice(value);
}

fn message(kind: u16, rest: &[(u16, &[u8])]) -> Vec<u8> {
    let mut b = Vec::new();
    avp(&mut b, 0, &kind.to_be_bytes());
    rest.iter().for_each(|(k, v)| avp(&mut b, *k, v));
    b
}

fn word(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*data.get(at)?, *data.get(at + 1)?]))
}

impl L2tp {
    pub fn new(id: u16, session: u16, step: Duration) -> L2tp {
        let mut t = L2tp { id: id.max(1), session: session.max(1), peer: 0, peer_session: 0, ns: 0, nr: 0, queue: Vec::new(), sent: None, tries: 0, outbox: Vec::new(), step };
        let id = t.id.to_be_bytes();
        t.push(
            0,
            message(SCCRQ, &[(2, &[1, 0]), (7, b"jarvis"), (3, &3u32.to_be_bytes()), (9, &id), (10, &4u16.to_be_bytes())]),
        );
        t
    }

    fn header(&self, session: u16, ns: u16, body: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        for field in [0xc802, 12 + body.len() as u16, self.peer, session, ns, self.nr] {
            p.extend(u16::to_be_bytes(field));
        }
        p.extend_from_slice(body);
        p
    }

    fn push(&mut self, session: u16, body: Vec<u8>) {
        self.queue.push((session, self.ns, body));
        self.ns = self.ns.wrapping_add(1);
        self.flush();
    }

    fn flush(&mut self) {
        if self.sent.is_none() {
            if let Some((session, ns, body)) = self.queue.first() {
                let p = self.header(*session, *ns, body);
                self.outbox.push(p);
                self.sent = Some(Instant::now());
            }
        }
    }

    /// Пакеты, которые пора отправить.
    pub fn take(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.outbox)
    }

    /// Повторы. false — сервер перестал отвечать.
    pub fn tick(&mut self) -> bool {
        if self.sent.is_some_and(|at| at.elapsed() >= self.step * 2) {
            self.tries += 1;
            if self.tries > 6 {
                return false;
            }
            self.sent = None;
            self.flush();
        }
        true
    }

    pub fn data(&self, frame: &[u8]) -> Vec<u8> {
        let mut p = Vec::with_capacity(frame.len() + 6);
        for field in [0x0002, self.peer, self.peer_session] {
            p.extend(u16::to_be_bytes(field));
        }
        p.extend_from_slice(frame);
        p
    }

    pub fn close(&mut self) {
        if self.peer != 0 {
            // Вне очереди: при отключении ждать подтверждений некогда.
            let body = message(STOP, &[(9, &self.id.to_be_bytes()), (1, &[0, 1])]);
            let p = self.header(0, self.ns, &body);
            self.outbox.push(p);
        }
    }

    pub fn receive(&mut self, p: &[u8]) -> Input {
        let Some(flags) = word(p, 0) else { return Input::Nothing };
        if flags & 0x000f != 2 {
            return Input::Nothing;
        }
        let mut at = if flags & 0x4000 != 0 { 4 } else { 2 };
        let (Some(tunnel), Some(session)) = (word(p, at), word(p, at + 2)) else { return Input::Nothing };
        at += 4;
        if tunnel != self.id {
            return Input::Nothing;
        }
        let ns_nr = if flags & 0x0800 != 0 {
            at += 4;
            (word(p, at - 4), word(p, at - 2))
        } else {
            (None, None)
        };
        if flags & 0x0200 != 0 {
            at += 2 + usize::from(word(p, at).unwrap_or(0));
        }
        let Some(mut body) = p.get(at..) else { return Input::Nothing };
        if flags & 0x8000 == 0 {
            return if session == self.session { Input::Frame(body.to_vec()) } else { Input::Nothing };
        }
        let (Some(ns), Some(nr)) = ns_nr else { return Input::Nothing };
        // Подтверждение нашего сообщения.
        if self.queue.first().is_some_and(|m| nr == m.1.wrapping_add(1)) {
            self.queue.remove(0);
            self.sent = None;
            self.tries = 0;
        }
        if body.is_empty() {
            self.flush();
            return Input::Nothing;
        }
        if ns != self.nr {
            // Повтор: наше подтверждение потерялось.
            let ack = self.header(0, self.ns, &[]);
            self.outbox.push(ack);
            return Input::Nothing;
        }
        self.nr = self.nr.wrapping_add(1);
        let (mut kind, mut assigned) = (0, 0);
        while body.len() >= 6 {
            let len = usize::from(u16::from_be_bytes([body[0], body[1]]) & 0x3ff);
            if len < 6 || len > body.len() {
                break;
            }
            let value = &body[6..len];
            if body[2..4] == [0, 0] {
                match u16::from_be_bytes([body[4], body[5]]) {
                    0 => kind = word(value, 0).unwrap_or(0),
                    9 | 14 => assigned = word(value, 0).unwrap_or(0),
                    _ => {}
                }
            }
            body = &body[len..];
        }
        let before = self.queue.len();
        let result = match kind {
            SCCRP if assigned != 0 && self.peer == 0 => {
                self.peer = assigned;
                self.push(0, message(SCCCN, &[]));
                let session = self.session.to_be_bytes();
                self.push(0, message(ICRQ, &[(14, &session), (15, &1u32.to_be_bytes())]));
                Input::Nothing
            }
            ICRP if assigned != 0 && session == self.session && self.peer_session == 0 => {
                self.peer_session = assigned;
                let speed = 10_000_000u32.to_be_bytes();
                self.push(assigned, message(ICCN, &[(24, &speed), (19, &1u32.to_be_bytes())]));
                Input::Up
            }
            STOP | CDN => Input::Down,
            HELLO => Input::Nothing,
            _ => Input::Nothing,
        };
        self.flush();
        // Отдельное подтверждение, если ответить нечем.
        if self.queue.len() <= before {
            let ack = self.header(0, self.ns, &[]);
            self.outbox.push(ack);
        }
        result
    }
}
