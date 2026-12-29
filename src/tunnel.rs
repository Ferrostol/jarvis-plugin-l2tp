//! Один туннель: сокет → ESP → L2TP → PPP → TUN. Всё в одном потоке.
use crate::esp::{Inbound, Outbound};
use crate::ike::{self, Child, Event, Ike};
use crate::l2tp::{self, L2tp};
use crate::ppp::{self, Ppp};
use crate::route::{self, Undo};
use crate::tun::Tun;
use crate::vpn::{Config, Job};
use crate::crypto;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

/// Почему туннель перестал работать.
pub enum End {
    Lost(String),
    /// Плановое переподключение: поднимаем заново и без автоподключения.
    Restart(&'static str),
}

pub struct Tunnel {
    socket: UdpSocket,
    server: Ipv4Addr,
    natt: SocketAddr,
    ike: Ike,
    inbound: Inbound,
    /// Прежняя входящая SA: после смены ключей сервер ещё может слать по ней.
    previous: Option<Inbound>,
    outbound: Outbound,
    l2tp: L2tp,
    ppp: Option<Ppp>,
    tun: Tun,
    network: Option<Undo>,
    address: Option<(Ipv4Addr, Option<Ipv4Addr>)>,
    sent: u64,
    received: u64,
    heard: Instant,
    step: Duration,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        // Прощаемся без ожидания ответов: у stop() меньше секунды.
        if let Some(p) = self.ppp.as_mut() {
            p.close();
        }
        self.flush();
        self.l2tp.close();
        self.flush();
        self.ike.delete_child(&self.socket, self.inbound.sa.spi);
        self.ike.delete(&self.socket);
    }
}

fn resolve(server: &str) -> Result<Ipv4Addr, String> {
    (server, 500)
        .to_socket_addrs()
        .ok()
        .and_then(|mut all| all.find_map(|a| match a.ip() {
            IpAddr::V4(ip) => Some(ip),
            _ => None,
        }))
        .ok_or_else(|| "Не удалось найти IPv4 сервера VPN.".into())
}

impl Tunnel {
    pub fn connect(job: &Job, cfg: &Config) -> Result<Tunnel, String> {
        let env = job.env();
        route::ensure_free(env, job)?;
        let tun = Tun::open()?;
        let server = resolve(&cfg.server)?;
        job.alive()?;
        let network = |e: std::io::Error| format!("Сеть недоступна: {e}.");
        // Свой адрес на пути к серверу.
        let probe = UdpSocket::bind("0.0.0.0:0").map_err(network)?;
        probe.connect((server, ike::PORTS.ike)).map_err(network)?;
        let IpAddr::V4(local) = probe.local_addr().map_err(network)?.ip() else { return Err("Нужен IPv4.".into()) };
        // Порт случайный: не мешаем другим IKE-демонам на 500/4500.
        let socket = UdpSocket::bind("0.0.0.0:0").map_err(network)?;
        socket.set_read_timeout(Some(Duration::from_millis(20))).map_err(network)?;

        let alive = || job.alive();
        let mut ike = Ike::main_mode(&socket, server, local, ike::PORTS, cfg.psk.as_bytes(), &alive, env.step)?;
        let Child { inbound, outbound } = ike.quick_mode(&socket, &alive, env.step)?;

        let ids = crypto::random::<4>();
        let mut t = Tunnel {
            socket,
            server,
            natt: (server, ike::PORTS.natt).into(),
            ike,
            inbound: Inbound::new(inbound),
            previous: None,
            outbound: Outbound::new(outbound),
            l2tp: L2tp::new(u16::from_be_bytes([ids[0], ids[1]]), u16::from_be_bytes([ids[2], ids[3]]), env.step),
            ppp: None,
            tun,
            network: None,
            address: None,
            sent: 0,
            received: 0,
            heard: Instant::now(),
            step: env.step,
        };
        t.socket.set_nonblocking(true).map_err(network)?;
        let end = Instant::now() + env.step * 30;
        while t.address.is_none() {
            job.alive()?;
            if Instant::now() >= end {
                return Err(format!("L2TP/PPP не подключился. Через IPsec отправлено пакетов: {}, получено: {}.", t.sent, t.received));
            }
            match t.pump(cfg) {
                Ok(()) => {}
                Err(End::Lost(why)) => return Err(why),
                Err(End::Restart(why)) => return Err(why.into()),
            }
        }
        let (ip, peer) = t.address.unwrap_or((Ipv4Addr::UNSPECIFIED, None));
        t.network = Some(route::apply(env, job, &t.tun.name, ip, peer, server, cfg.mtu)?);
        Ok(t)
    }

    pub fn name(&self) -> (String, String) {
        (self.tun.name.clone(), self.address.map_or(String::new(), |a| a.0.to_string()))
    }

    fn esp(&mut self, l2tp: &[u8]) {
        if let Some(p) = self.outbound.seal(l2tp) {
            self.sent += 1;
            // Переполненный буфер равен потере пакета в сети.
            let _ = self.socket.send_to(&p, self.natt);
        }
    }

    fn flush(&mut self) {
        let frames = self.ppp.as_mut().map(Ppp::take).unwrap_or_default();
        for f in frames {
            let p = self.l2tp.data(&f);
            self.esp(&p);
        }
        for p in self.l2tp.take() {
            self.esp(&p);
        }
    }

    fn datagram(&mut self, data: &[u8], cfg: &Config) -> Result<(), End> {
        // Один байт 0xFF — keepalive NAT.
        if data.len() < 8 {
            return Ok(());
        }
        if let Some(message) = data.strip_prefix(&[0; 4]) {
            return match self.ike.handle(&self.socket, message, self.outbound.sa.spi) {
                Event::Restart(why) => Err(End::Restart(why)),
                Event::Alive => {
                    self.heard = Instant::now();
                    Ok(())
                }
                Event::None => Ok(()),
            };
        }
        let plain = self.inbound.open(data).or_else(|| self.previous.as_mut().and_then(|p| p.open(data)));
        let Some(plain) = plain else { return Ok(()) };
        self.received += 1;
        self.heard = Instant::now();
        match self.l2tp.receive(&plain) {
            l2tp::Input::Up => self.ppp = Some(Ppp::new(&cfg.user, &cfg.password, cfg.mtu, self.step)),
            l2tp::Input::Down => return Err(End::Lost("Сервер закрыл L2TP.".into())),
            l2tp::Input::Frame(frame) => match self.ppp.as_mut().map(|p| p.receive(&frame)) {
                Some(ppp::Input::Ip(packet)) => self.tun.write(&packet),
                Some(ppp::Input::Up { local, peer }) => self.address = Some((local, peer)),
                Some(ppp::Input::Failed(why)) => {
                    self.flush();
                    return Err(End::Lost(why.into()));
                }
                _ => {}
            },
            l2tp::Input::Nothing => {}
        }
        Ok(())
    }

    /// Ждёт пакеты не дольше 100 мс, обрабатывает их и повторы.
    fn pump(&mut self, cfg: &Config) -> Result<(), End> {
        let watch = |fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
        // До получения адреса из TUN читать нечего.
        let tun = if self.network.is_some() { self.tun.fd() } else { -1 };
        let mut fds = [watch(self.socket.as_raw_fd()), watch(tun)];
        // SAFETY: массив жив, его длина передана верно.
        unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 100) };
        let mut buf = [0u8; 4096];
        // Порциями: поток трафика не должен задерживать отмену и таймеры.
        for _ in 0..64 {
            match self.socket.recv_from(&mut buf) {
                Ok((n, from)) if from.ip() == IpAddr::V4(self.server) => self.datagram(&buf[..n], cfg)?,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        if self.network.is_some() {
            for _ in 0..64 {
                let Some(n) = self.tun.read(&mut buf) else { break };
                // IPv6 туннель не переносит.
                if buf[0] >> 4 == 4 {
                    let p = self.l2tp.data(&Ppp::ip_frame(&buf[..n]));
                    self.esp(&p);
                }
            }
        }
        if !self.l2tp.tick() {
            return Err(End::Lost("Сервер L2TP не отвечает.".into()));
        }
        if self.ppp.as_mut().is_some_and(|p| !p.tick()) {
            return Err(End::Lost("PPP не согласуется с сервером.".into()));
        }
        self.flush();
        Ok(())
    }

    /// Работает, пока не отменят или не оборвётся.
    pub fn run(&mut self, job: &Job, cfg: &Config) -> End {
        let step = job.env().step;
        let started = Instant::now();
        let (mut rekeyed, mut probed, mut kept) = (Instant::now(), Instant::now(), Instant::now());
        loop {
            if let Err(e) = job.alive() {
                return End::Lost(e);
            }
            if let Err(end) = self.pump(cfg) {
                return end;
            }
            if self.heard.elapsed() > step * 90 {
                return End::Lost("Сервер перестал отвечать.".into());
            }
            if kept.elapsed() > step * 20 {
                kept = Instant::now();
                let _ = self.socket.send_to(&[0xff], self.natt);
                if let Some(p) = self.ppp.as_mut() {
                    p.echo();
                }
            }
            if self.heard.elapsed() > step * 30 && probed.elapsed() > step * 10 {
                probed = Instant::now();
                self.ike.probe(&self.socket);
            }
            // Первая фаза согласована на 8 часов.
            if started.elapsed() > step * 7 * 3600 {
                return End::Restart("Плановая смена ключей.");
            }
            if rekeyed.elapsed() > cfg.rekey {
                rekeyed = Instant::now();
                let _ = self.socket.set_nonblocking(false);
                let child = self.ike.quick_mode(&self.socket, &|| job.alive(), step);
                let _ = self.socket.set_nonblocking(true);
                match child {
                    Ok(Child { inbound, outbound }) => {
                        if let Some(old) = self.previous.replace(std::mem::replace(&mut self.inbound, Inbound::new(inbound))) {
                            self.ike.delete_child(&self.socket, old.sa.spi);
                        }
                        self.outbound = Outbound::new(outbound);
                        eprintln!("l2tp: ключи ESP сменены");
                    }
                    Err(e) => return End::Lost(e),
                }
            }
        }
    }
}
