//! Настройки, состояние и управление подключением.
use crate::ike;
use crate::ppp;
use crate::tun;
use crate::tunnel::{End, Tunnel};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const CANCELLED: &str = "отменено";

/// Окружение: в тестах подменяется.
#[derive(Clone)]
pub struct Env {
    pub path: String,
    pub data: PathBuf,
    pub root: PathBuf,
    pub step: Duration,
}

impl Env {
    pub fn station(data: PathBuf) -> Env {
        Env { path: "/usr/sbin:/usr/bin:/sbin:/bin:/system/bin".into(), data, root: "/".into(), step: Duration::from_secs(1) }
    }
    pub fn find(&self, name: &str) -> Option<PathBuf> {
        self.path
            .split(':')
            .map(|d| Path::new(d).join(name))
            .find(|p| fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
    }
}

#[derive(Clone, PartialEq)]
pub struct Config {
    pub server: String,
    pub user: String,
    pub password: String,
    pub psk: String,
    pub autoconnect: bool,
    pub mtu: u16,
    /// Через сколько менять ключи ESP.
    pub rekey: Duration,
}

impl Config {
    /// Ошибки никогда не содержат значений паролей.
    pub fn parse(s: &BTreeMap<String, String>) -> Result<Config, String> {
        let get = |k: &str| s.get(k).map(String::as_str).unwrap_or("");
        let server = get("server").trim();
        if server.is_empty() || server.len() > 253 || !server.bytes().all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c)) {
            return Err("Укажите сервер: домен или IPv4 без схемы и порта.".into());
        }
        for (key, name) in [("username", "логин"), ("password", "пароль"), ("psk", "общий ключ IPsec")] {
            let v = get(key);
            if v.is_empty() || v.len() > 250 || v.chars().any(char::is_control) {
                return Err(format!("Проверьте {name}: пусто, слишком длинно или есть перевод строки."));
            }
        }
        Ok(Config {
            server: server.into(),
            user: get("username").into(),
            password: get("password").into(),
            psk: get("psk").into(),
            autoconnect: get("autoconnect") == "true",
            mtu: get("mtu").parse::<f64>().map_or(1280, |v| v.clamp(576.0, 1400.0) as u16),
            // Скрытая настройка для проверки смены ключей; по умолчанию 40 минут при сроке SA в час.
            rekey: Duration::from_secs(get("rekey_seconds").parse::<u64>().map_or(2400, |v| v.clamp(5, 3000))),
        })
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum Phase {
    Off,
    Connecting,
    Connected { iface: String, ip: String },
    Retrying(String),
    Failed(String),
}

impl Phase {
    pub fn text(&self) -> String {
        match self {
            Phase::Off => "VPN отключён.".into(),
            Phase::Connecting => "VPN подключается.".into(),
            Phase::Connected { iface, ip } => format!("VPN подключён: {iface}, адрес {ip}."),
            Phase::Retrying(why) => format!("VPN переподключается. {why}"),
            Phase::Failed(why) => format!("VPN не подключён. {why}"),
        }
    }
    fn busy(&self) -> bool {
        matches!(self, Phase::Connecting | Phase::Connected { .. } | Phase::Retrying(_))
    }
}

struct Inner {
    settings: BTreeMap<String, String>,
    phase: Phase,
    worker: Option<JoinHandle<()>>,
}

struct Shared {
    env: Env,
    generation: AtomicU64,
    inner: Mutex<Inner>,
}

/// Один запуск подключения. Отменён, как только сменилось поколение.
pub struct Job {
    shared: Arc<Shared>,
    pub generation: u64,
}

impl Job {
    pub fn env(&self) -> &Env {
        &self.shared.env
    }
    pub fn alive(&self) -> Result<(), String> {
        if self.shared.generation.load(Ordering::SeqCst) == self.generation { Ok(()) } else { Err(CANCELLED.into()) }
    }
    fn set(&self, phase: Phase) {
        let mut inner = self.shared.inner.lock().unwrap();
        if self.alive().is_ok() {
            eprintln!("l2tp: {}", phase.text());
            inner.phase = phase;
        }
    }
    fn pause(&self, total: Duration) -> Result<(), String> {
        let end = Instant::now() + total;
        while Instant::now() < end {
            self.alive()?;
            thread::sleep(Duration::from_millis(20));
        }
        self.alive()
    }
}

pub fn diagnose(env: &Env) -> String {
    let mut bad = Vec::new();
    let status = fs::read_to_string(env.root.join("proc/self/status")).unwrap_or_default();
    let uid = status.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|v| v.split_whitespace().next());
    if uid != Some("0") {
        bad.push("нет прав root");
    }
    if !tun::DEVICES.iter().any(|d| env.root.join(d).exists()) {
        bad.push("нет устройства TUN (поддержка TUN в ядре)");
    }
    if env.find("ip").is_none() {
        bad.push("нет программы ip");
    }
    if bad.is_empty() { "root, TUN и ip на месте.".into() } else { format!("Не готово: {}.", bad.join(", ")) }
}

fn work(job: &Job, cfg: &Config) {
    let mut delay = 5;
    loop {
        if job.alive().is_err() {
            return;
        }
        let (error, planned) = match Tunnel::connect(job, cfg) {
            Ok(mut tunnel) => {
                delay = 5;
                let (iface, ip) = tunnel.name();
                job.set(Phase::Connected { iface, ip });
                match tunnel.run(job, cfg) {
                    End::Lost(why) => (why, false),
                    End::Restart(why) => (why.to_string(), true),
                }
            }
            Err(e) => (e, false),
        };
        if job.alive().is_err() {
            return;
        }
        // Неверный пароль не повторяем, чтобы сервер не заблокировал учётку.
        let hopeless = error == ppp::BAD_LOGIN || error == ike::BAD_KEY;
        if hopeless || !(cfg.autoconnect || planned) {
            job.set(Phase::Failed(error));
            return;
        }
        job.set(Phase::Retrying(error));
        if job.pause(job.env().step * if planned { 1 } else { delay }).is_err() {
            return;
        }
        delay = (delay * 2).min(60);
        job.set(Phase::Connecting);
    }
}

pub struct Vpn(Arc<Shared>);

impl Vpn {
    pub fn new(env: Env, settings: BTreeMap<String, String>) -> Vpn {
        let auto = settings.get("autoconnect").is_some_and(|v| v == "true");
        let vpn = Vpn(Arc::new(Shared {
            env,
            generation: AtomicU64::new(0),
            inner: Mutex::new(Inner { settings, phase: Phase::Off, worker: None }),
        }));
        if auto {
            vpn.connect();
        }
        vpn
    }

    pub fn phase(&self) -> Phase {
        self.0.inner.lock().unwrap().phase.clone()
    }

    /// Не блокирует: подключение идёт в фоне.
    pub fn connect(&self) -> String {
        let mut inner = self.0.inner.lock().unwrap();
        if inner.phase.busy() {
            return inner.phase.text();
        }
        let cfg = match Config::parse(&inner.settings) {
            Ok(c) => c,
            Err(e) => {
                inner.phase = Phase::Failed(e);
                return inner.phase.text();
            }
        };
        let generation = self.0.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let previous = inner.worker.take();
        inner.phase = Phase::Connecting;
        let job = Job { shared: self.0.clone(), generation };
        inner.worker = Some(thread::spawn(move || {
            // Предыдущий запуск должен сначала убрать свои демоны.
            if let Some(p) = previous {
                let _ = p.join();
            }
            work(&job, &cfg);
        }));
        "Подключаю VPN.".into()
    }

    /// Отменяет и идущее подключение. Уборка заканчивается в фоне.
    pub fn disconnect(&self) -> String {
        let mut inner = self.0.inner.lock().unwrap();
        let was = inner.phase.clone();
        self.0.generation.fetch_add(1, Ordering::SeqCst);
        inner.phase = Phase::Off;
        match was {
            Phase::Off | Phase::Failed(_) => "VPN уже отключён.".into(),
            Phase::Connected { .. } => "Отключаю VPN.".into(),
            _ => "Подключение VPN отменено.".into(),
        }
    }

    pub fn configure(&self, settings: BTreeMap<String, String>) {
        let auto = settings.get("autoconnect").is_some_and(|v| v == "true");
        let (changed, active) = {
            let mut inner = self.0.inner.lock().unwrap();
            let changed = inner.settings != settings;
            inner.settings = settings;
            (changed, inner.phase.busy())
        };
        if changed && (active || auto) {
            self.disconnect();
            self.connect();
        }
    }

    /// Отключить и дождаться уборки, но не дольше `limit` (ядро даёт около секунды).
    pub fn stop(&self, limit: Duration) {
        self.disconnect();
        let worker = self.0.inner.lock().unwrap().worker.take();
        let end = Instant::now() + limit;
        if let Some(w) = worker {
            while !w.is_finished() && Instant::now() < end {
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// Голосовая фраза уже нормализована ядром. None — чужая команда.
    /// Фразы со словом «новый», чтобы не пересекаться с плагином l2tp-ipsec.
    pub fn voice(&self, text: &str) -> Option<String> {
        Some(match text {
            "подключи новый впн" | "включи новый впн" | "подключись к новому впн" => self.connect(),
            "отключи новый впн" | "выключи новый впн" | "отмени подключение нового впн" => self.disconnect(),
            "статус нового впн" | "состояние нового впн" | "что с новым впн" => self.phase().text(),
            _ => return None,
        })
    }

    pub fn action(&self, action: &str) -> Result<String, String> {
        match action {
            "check" => Ok(diagnose(&self.0.env)),
            "connect" => Ok(self.connect()),
            "disconnect" => Ok(self.disconnect()),
            "status" => Ok(self.phase().text()),
            _ => Err("Неизвестное действие.".into()),
        }
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
