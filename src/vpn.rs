//! L2TP/IPsec поверх strongSwan, xl2tpd и pppd из пакета плагина. Только `std`: тестируется без SDK.
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const CONN: &str = "yajarvis-l2tp";
const BUNDLED: [&str; 4] = ["charon", "swanctl", "xl2tpd", "pppd"];
const DEFAULT_IKE: &str = "aes256-sha256-modp2048,aes128-sha256-modp2048,aes256-sha1-modp2048,aes128-sha1-modp2048,aes256-sha1-modp1024,aes128-sha1-modp1024,3des-sha1-modp1024!";
const DEFAULT_ESP: &str = "aes256-sha256,aes128-sha256,aes256-sha1,aes128-sha1,3des-sha1!";
const CANCELLED: &str = "отменено";

unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn recv(fd: i32, buf: *mut u8, len: usize, flags: i32) -> isize;
}
const SIGTERM: i32 = 15;

/// Окружение: в тестах подменяется на поддельные программы и каталоги.
#[derive(Clone)]
pub struct Env {
    pub path: String,
    pub data: PathBuf,
    pub root: PathBuf,
    pub step: Duration,
}

impl Env {
    /// Программы лежат в папке плагина, рядом с `data`. `ip` и `zcat` берём у Станции.
    pub fn station(data: PathBuf) -> Env {
        let plugin = data.parent().map(Path::to_path_buf).unwrap_or_default();
        // Ядро ставит файлам из ZIP права 0644: делаем программы исполняемыми.
        for name in BUNDLED {
            let _ = fs::set_permissions(plugin.join(name), fs::Permissions::from_mode(0o700));
        }
        Env {
            path: format!("{}:/usr/sbin:/usr/bin:/sbin:/bin", plugin.display()),
            data,
            root: "/".into(),
            step: Duration::from_secs(1),
        }
    }
    fn find(&self, name: &str) -> Option<PathBuf> {
        self.path
            .split(':')
            .map(|d| Path::new(d).join(name))
            .find(|p| fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0))
    }
    fn sys(&self, p: &str) -> PathBuf {
        self.root.join(p)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Net {
    pub addr: u32,
    pub len: u8,
}

impl Net {
    fn mask(len: u8) -> u32 {
        if len == 0 { 0 } else { u32::MAX << (32 - len) }
    }
    pub fn parse(s: &str) -> Option<Net> {
        let (ip, len) = s.split_once('/').unwrap_or((s, "32"));
        let ip: Ipv4Addr = ip.parse().ok()?;
        let len: u8 = len.parse().ok().filter(|l| *l <= 32)?;
        Some(Net { addr: u32::from(ip) & Net::mask(len), len })
    }
    pub fn overlaps(&self, other: &Net) -> bool {
        let m = Net::mask(self.len.min(other.len));
        self.addr & m == other.addr & m
    }
    fn text(&self) -> String {
        format!("{}/{}", Ipv4Addr::from(self.addr), self.len)
    }
}

#[derive(Clone, PartialEq)]
pub struct Config {
    server: String,
    user: String,
    password: String,
    psk: String,
    routes: Vec<Net>,
    full_tunnel: bool,
    pub autoconnect: bool,
    software_crypto: bool,
    mtu: u16,
    ike: String,
    esp: String,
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
            if v.is_empty() || v.len() > 255 || v.chars().any(char::is_control) {
                return Err(format!("Проверьте {name}: пусто, слишком длинно или есть перевод строки."));
            }
        }
        let full_tunnel = get("full_tunnel") == "true";
        let mut routes = Vec::new();
        // При полном туннеле список подсетей не используется.
        let listed = if full_tunnel { "" } else { get("routes") };
        for item in listed.split(|c: char| c.is_whitespace() || c == ',' || c == ';').filter(|p| !p.is_empty()) {
            let net = Net::parse(item).ok_or_else(|| format!("Неверная подсеть: {}", item.chars().take(40).collect::<String>()))?;
            if net.len < 8 {
                return Err("Подсети шире /8 не принимаются: для этого включите «Весь трафик через VPN».".into());
            }
            if !routes.contains(&net) {
                routes.push(net);
            }
        }
        if full_tunnel {
            // Две половины вместо маршрута по умолчанию: прежний остаётся на месте, LAN точнее их.
            routes = vec![Net { addr: 0, len: 1 }, Net { addr: 1 << 31, len: 1 }];
        }
        if routes.is_empty() || routes.len() > 64 {
            return Err("Укажите от 1 до 64 подсетей через VPN.".into());
        }
        let proposal = |key: &str, default: &str| -> Result<String, String> {
            let v = get(key).trim();
            let v = if v.is_empty() { default } else { v };
            if v.bytes().all(|c| c.is_ascii_alphanumeric() || b"-_,!".contains(&c)) {
                Ok(v.into())
            } else {
                Err(format!("Неверный набор шифров {key}."))
            }
        };
        Ok(Config {
            server: server.into(),
            user: get("username").into(),
            password: get("password").into(),
            psk: get("psk").into(),
            routes,
            full_tunnel,
            autoconnect: get("autoconnect") == "true",
            software_crypto: get("software_crypto") == "true",
            mtu: get("mtu").parse::<f64>().map_or(1280, |v| v.clamp(576.0, 1400.0) as u16),
            ike: proposal("ike", DEFAULT_IKE)?,
            esp: proposal("esp", DEFAULT_ESP)?,
        })
    }
}

fn base64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Файлы для демонов. Всё с правами 0600. Пути `data/etc` и `data/run` зашиты и в сами программы.
fn write_configs(env: &Env, cfg: &Config, ip: Ipv4Addr) -> std::io::Result<()> {
    let d = env.data.display();
    for dir in ["etc", "etc/ppp", "run"] {
        fs::create_dir_all(env.data.join(dir))?;
        fs::set_permissions(env.data.join(dir), fs::Permissions::from_mode(0o700))?;
    }
    // После SIGKILL pid мог достаться другой программе, и charon отказался бы стартовать.
    let _ = fs::remove_file(env.data.join("run/charon.pid"));
    let put = |name: &str, body: String| -> std::io::Result<()> {
        let path = env.data.join(name);
        let _ = fs::remove_file(&path);
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?.write_all(body.as_bytes())
    };
    // swanctl всегда берёт только перечисленные наборы, «!» из ipsec.conf ему не нужен.
    let (ike, esp) = (cfg.ike.trim_end_matches('!'), cfg.esp.trim_end_matches('!'));
    put("swanctl.conf", format!(
        "connections {{\n  {CONN} {{\n    version = 1\n    remote_addrs = {ip}\n    proposals = {ike}\n    \
         unique = never\n    dpd_delay = 30s\n    keyingtries = 1\n    local {{\n      auth = psk\n    }}\n    \
         remote {{\n      auth = psk\n    }}\n    children {{\n      l2tp {{\n        mode = transport\n        \
         local_ts = dynamic[udp/1701]\n        remote_ts = dynamic[udp/1701]\n        esp_proposals = {esp}\n        \
         start_action = trap\n        dpd_action = trap\n      }}\n    }}\n  }}\n}}\n\
         secrets {{\n  ike-{CONN} {{\n    secret = 0s{}\n  }}\n}}\n", base64(cfg.psk.as_bytes())))?;
    put("strongswan.conf", format!(
        "charon {{\n  install_routes = no\n  filelog {{\n    stdout {{\n      default = 1\n      flush_line = yes\n    }}\n  }}\n  plugins {{\n    vici {{\n      socket = unix://{d}/run/charon.vici\n    }}\n  }}\n}}\n"))?;
    put("xl2tpd.conf", format!(
        "[global]\naccess control = no\nforce userspace = yes\n\n[lac yajarvis]\nlns = {ip}\n\
         pppoptfile = {d}/ppp.options\nlength bit = yes\nautodial = yes\nredial = no\n"))?;
    put("ppp.options", format!(
        "ipcp-accept-local\nipcp-accept-remote\nrefuse-eap\nnoccp\nnoauth\nnodefaultroute\nnoproxyarp\n\
         mtu {0}\nmru {0}\nconnect-delay 5000\nlogfile {d}/ppp.log\nname {1}\npassword {2}\n",
        cfg.mtu, quote(&cfg.user), quote(&cfg.password)))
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
struct Job {
    shared: Arc<Shared>,
    generation: u64,
}

impl Job {
    fn env(&self) -> &Env {
        &self.shared.env
    }
    fn alive(&self) -> Result<(), String> {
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

fn command(env: &Env, program: &Path) -> Command {
    let mut c = Command::new(program);
    c.env_clear()
        .env("PATH", &env.path)
        .env("STRONGSWAN_CONF", env.data.join("strongswan.conf"))
        .stdin(Stdio::null())
        // stdout плагина занят RPC: дочерним процессам его не отдаём.
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    c
}

/// Короткая команда с таймаутом и отменой. Ok((успех, вывод)).
fn run(env: &Env, job: Option<&Job>, program: &str, args: &[&str], limit: Duration) -> Result<(bool, String), String> {
    let exe = env.find(program).ok_or_else(|| format!("Нет программы {program}."))?;
    let out = env.data.join(format!("cmd-{}.log", job.map_or(0, |j| j.generation)));
    let file = File::create(&out).map_err(|e| e.to_string())?;
    let err = file.try_clone().map_err(|e| e.to_string())?;
    let mut child = command(env, &exe).args(args).stdout(file).stderr(err).spawn().map_err(|e| format!("{program}: {e}"))?;
    let end = Instant::now() + limit;
    let result = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break Ok(status.success());
        }
        if let Some(Err(e)) = job.map(Job::alive) {
            break Err(e);
        }
        if Instant::now() >= end {
            break Err(format!("{program} не ответил вовремя."));
        }
        thread::sleep(Duration::from_millis(20));
    };
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let text = fs::read_to_string(&out).unwrap_or_default();
    let _ = fs::remove_file(&out);
    result.map(|ok| (ok, text))
}

/// Долгоживущий демон: при уничтожении получает SIGTERM, потом SIGKILL.
struct Daemon(Child);

impl Daemon {
    fn spawn(env: &Env, program: &str, args: &[&str], log: &str) -> Result<Daemon, String> {
        let exe = env.find(program).ok_or_else(|| format!("Нет программы {program}."))?;
        let file = File::create(env.data.join(log)).map_err(|e| e.to_string())?;
        let err = file.try_clone().map_err(|e| e.to_string())?;
        command(env, &exe).args(args).stdout(file).stderr(err).spawn().map(Daemon).map_err(|e| format!("{program}: {e}"))
    }
    fn running(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if !self.running() {
            return;
        }
        // SAFETY: pid принадлежит нашему ещё не дождавшемуся ребёнку и не мог быть переиспользован.
        unsafe { kill(self.0.id() as i32, SIGTERM) };
        let end = Instant::now() + Duration::from_millis(350);
        while self.running() && Instant::now() < end {
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Живой туннель. Поля уничтожаются по порядку: сначала L2TP, затем IPsec.
struct Tunnel {
    l2tp: Daemon,
    ipsec: Daemon,
    iface: String,
    _routing: Undo,
}

/// То, что само не исчезнет вместе с интерфейсом PPP: команды `ip` для отката.
struct Undo {
    env: Env,
    commands: Vec<Vec<String>>,
}
impl Drop for Undo {
    fn drop(&mut self) {
        for c in self.commands.iter().rev() {
            let args: Vec<&str> = c.iter().map(String::as_str).collect();
            let _ = run(&self.env, None, "ip", &args, self.env.step * 3);
        }
    }
}

/// Приоритет нашего правила: раньше правил netd (от 10000).
const RULE: [&str; 6] = ["from", "all", "lookup", "main", "pref", "9000"];

/// Слово после `key` в ответе `ip route get`.
fn word<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut words = text.split_whitespace();
    words.find(|w| *w == key)?;
    words.next()
}

/// Прямой путь к серверу: при полном туннеле IPsec не должен уходить в сам туннель.
fn keep_server_direct(job: &Job, server: Ipv4Addr, undo: &mut Undo) -> Result<(), String> {
    let env = job.env();
    let limit = env.step * 3;
    let ip = server.to_string();
    let (ok, path) = run(env, Some(job), "ip", &["route", "get", &ip], limit)?;
    let dev = word(&path, "dev").filter(|d| ok && !d.starts_with("ppp"));
    let dev = dev.ok_or("Не удалось определить путь до сервера VPN.")?;
    let target = format!("{ip}/32");
    let mut route = vec![target.as_str()];
    if let Some(gateway) = word(&path, "via") {
        route.extend(["via", gateway]);
    }
    route.extend(["dev", dev]);
    let command = |action: &str| -> Vec<String> {
        ["route", action].iter().chain(&route).map(|s| s.to_string()).collect()
    };
    let add = command("replace");
    let add: Vec<&str> = add.iter().map(String::as_str).collect();
    if !run(env, Some(job), "ip", &add, limit)?.0 {
        return Err("Не удалось закрепить маршрут до сервера VPN.".into());
    }
    undo.commands.push(command("del"));
    Ok(())
}

/// Правила маршрутизации системы могут обходить таблицу main: проверяем и при нужде ставим её выше.
fn ensure_used(job: &Job, probe: &str, iface: &str, undo: &mut Undo) -> Result<(), String> {
    let env = job.env();
    let limit = env.step * 3;
    let through = || -> Result<Option<bool>, String> {
        let (ok, path) = run(env, Some(job), "ip", &["route", "get", probe], limit)?;
        Ok(word(&path, "dev").filter(|_| ok).map(|d| d == iface))
    };
    if through()? != Some(false) {
        return Ok(());
    }
    // Правило могло остаться от прошлого запуска.
    let rule = |action| -> Vec<&str> { ["rule", action].into_iter().chain(RULE).collect() };
    let _ = run(env, Some(job), "ip", &rule("del"), limit)?;
    if run(env, Some(job), "ip", &rule("add"), limit)?.0 {
        undo.commands.push(rule("del").into_iter().map(String::from).collect());
    }
    if through()? == Some(false) {
        return Err("Маршруты добавлены, но система направляет трафик мимо VPN.".into());
    }
    Ok(())
}

struct Secrets(PathBuf);
impl Drop for Secrets {
    fn drop(&mut self) {
        for name in ["swanctl.conf", "ppp.options"] {
            let _ = fs::remove_file(self.0.join(name));
        }
    }
}

/// Подсети, доступные напрямую (LAN), из /proc/net/route.
fn local_nets(env: &Env) -> Vec<Net> {
    let table = fs::read_to_string(env.sys("proc/net/route")).unwrap_or_default();
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let hex = |i: usize| u32::from_str_radix(f.get(i)?, 16).ok().map(u32::swap_bytes);
            let (iface, dest, gw, mask) = (f.first()?, hex(1)?, hex(2)?, hex(7)?);
            (gw == 0 && mask != 0 && !iface.starts_with("ppp")).then(|| Net { addr: dest, len: mask.count_ones() as u8 })
        })
        .collect()
}

fn resolve(server: &str) -> Result<Ipv4Addr, String> {
    (server, 1701)
        .to_socket_addrs()
        .ok()
        .and_then(|mut all| all.find_map(|a| match a.ip() {
            IpAddr::V4(ip) => Some(ip),
            _ => None,
        }))
        .ok_or_else(|| "Не удалось найти IPv4 сервера VPN.".into())
}

fn after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    text.lines().rev().find_map(|l| l.split_once(marker)?.1.split_whitespace().next())
}

fn ipsec_up(status: &str) -> bool {
    status.contains("ESTABLISHED") && status.contains("INSTALLED")
}

/// Что мешает работе. Пустой список — можно подключаться.
fn missing(env: &Env) -> Vec<String> {
    let mut bad = Vec::new();
    let status = fs::read_to_string(env.sys("proc/self/status")).unwrap_or_default();
    if after(&status, "Uid:") != Some("0") {
        bad.push("нет прав root".into());
    }
    for p in BUNDLED.into_iter().chain(["ip"]) {
        if env.find(p).is_none() {
            bad.push(format!("нет программы {p}"));
        }
    }
    if !env.sys("dev/ppp").exists() {
        bad.push("нет /dev/ppp (PPP в ядре)".into());
    }
    bad
}

/// Аппаратное шифрование Amlogic: на Мини 1 (ядро 4.9) оно портит ESP.
const AML_DRIVERS: [&str; 2] = ["aml_sha_dma", "aml_aes_dma"];

/// Устройства, привязанные к этим драйверам: (каталог драйвера, имя устройства).
fn aml_bound(env: &Env) -> Vec<(PathBuf, String)> {
    let mut bound = Vec::new();
    for driver in AML_DRIVERS {
        let dir = env.sys("sys/bus/platform/drivers").join(driver);
        for entry in fs::read_dir(&dir).into_iter().flatten().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name != "module" && entry.file_type().is_ok_and(|t| t.is_symlink()) {
                bound.push((dir.clone(), name));
            }
        }
    }
    bound
}

/// Отвязывает драйверы до перезагрузки: ядро переходит на программное шифрование.
fn unbind_aml(env: &Env) -> Result<(), String> {
    for (dir, device) in aml_bound(env) {
        eprintln!("l2tp: отвязываю {device} до перезагрузки");
        fs::write(dir.join("unbind"), &device).map_err(|e| format!("Не удалось отключить аппаратное шифрование: {e}"))?;
    }
    Ok(())
}

pub fn diagnose(env: &Env) -> String {
    let bad = missing(env);
    let config = env.sys("proc/config.gz");
    let built_in = config.exists()
        && run(env, None, "zcat", &[&config.to_string_lossy()], Duration::from_secs(3)).is_ok_and(|(ok, text)| {
            let has = |o: &str| text.lines().any(|l| l == format!("CONFIG_{o}=y"));
            ok && ["XFRM_USER", "INET_ESP", "INET_XFRM_MODE_TRANSPORT"].into_iter().all(has)
        });
    let xfrm = built_in
        || env.sys("proc/net/xfrm_stat").exists()
        || run(env, None, "ip", &["xfrm", "state"], Duration::from_secs(3)).is_ok_and(|r| r.0);
    let xfrm = if xfrm { "XFRM в ядре найден." } else { "XFRM проверить не удалось: IPsec может не заработать." };
    let crypto = if aml_bound(env).is_empty() {
        ""
    } else {
        " Активно аппаратное шифрование Amlogic: если VPN не получает ответов, включите его обход в настройках."
    };
    if bad.is_empty() {
        format!("Программы, root и /dev/ppp на месте. {xfrm}{crypto}")
    } else {
        format!("Не готово: {}. {xfrm}{crypto}", bad.join(", "))
    }
}

/// Команда управления нашим charon.
fn swanctl(job: &Job, args: &[&str], limit: Duration) -> Result<(bool, String), String> {
    let uri = format!("unix://{}/run/charon.vici", job.env().data.display());
    let mut all = args.to_vec();
    all.extend(["--uri", &uri]);
    run(job.env(), Some(job), "swanctl", &all, limit)
}

fn establish(job: &Job, cfg: &Config) -> Result<(Tunnel, String), String> {
    let env = job.env();
    let secs = |n: u32| env.step * n;
    let bad = missing(env);
    if !bad.is_empty() {
        return Err(format!("Станция не готова: {}.", bad.join(", ")));
    }
    let ip = resolve(&cfg.server)?;
    job.alive()?;
    let server = Net { addr: ip.into(), len: 32 };
    if !cfg.full_tunnel && cfg.routes.iter().any(|r| r.overlaps(&server)) {
        return Err("Подсети через VPN не должны включать адрес самого сервера.".into());
    }
    let local = local_nets(env);
    if let Some(r) = cfg.routes.iter().find(|r| !cfg.full_tunnel && local.iter().any(|l| l.overlaps(r))) {
        return Err(format!("Подсеть {} пересекается с локальной сетью Станции.", r.text()));
    }
    // До запуска charon: пока нет наших SA, драйверы никем из VPN не заняты.
    if cfg.software_crypto {
        unbind_aml(env)?;
        job.pause(secs(1))?;
    }
    write_configs(env, cfg, ip).map_err(|e| format!("Не удалось записать конфигурацию: {e}"))?;
    // Отчёты прошлой попытки только путают.
    for old in ["ppp.log", "xl2tpd.log", "initiate.log"] {
        let _ = fs::remove_file(env.data.join(old));
    }

    let mut ipsec = Daemon::spawn(env, "charon", &[], "ipsec.log")?;
    let conf = env.data.join("swanctl.conf");
    let conf = conf.to_str().ok_or("Недопустимый путь данных.")?;
    let mut ready = false;
    for _ in 0..10 {
        job.pause(secs(1))?;
        if !ipsec.running() {
            break;
        }
        if swanctl(job, &["--stats"], secs(3))?.0 {
            ready = swanctl(job, &["--load-all", "--file", conf], secs(5))?.0;
            break;
        }
    }
    if !ready {
        return Err("strongSwan не запустился: смотрите ipsec.log.".into());
    }
    // L2TP запускаем только после IPsec: иначе логин ушёл бы открытым текстом.
    let (ok, up) = swanctl(job, &["--initiate", "--child", "l2tp", "--timeout", "25"], secs(30))?;
    if !ok || !up.contains("completed successfully") {
        // Ответ swanctl сохраняем для разбора; секретов в нём нет.
        let _ = fs::write(env.data.join("initiate.log"), &up);
        let log = up + &fs::read_to_string(env.data.join("ipsec.log")).unwrap_or_default();
        return Err(if log.contains("NO_PROPOSAL_CHOSEN") {
            "Сервер не принял наборы шифров IKE или ESP.".into()
        } else if ["AUTHENTICATION_FAILED", "INVALID_HASH", "PAYLOAD_MALFORMED", "PAYLOAD-MALFORMED", "decryption failed", "could not decrypt"].iter().any(|m| log.contains(m)) {
            "IPsec: неверный общий ключ.".into()
        } else {
            "IPsec не установлен: проверьте адрес, общий ключ и UDP 500/4500.".into()
        });
    }

    let mut sniffer = Sniffer::open(ip);
    let path = |n: &str| env.data.join(n).to_string_lossy().into_owned();
    let (c, p, ctl) = (path("xl2tpd.conf"), path("xl2tpd.pid"), path("xl2tpd.control"));
    let mut l2tp = Daemon::spawn(env, "xl2tpd", &["-D", "-c", &c, "-p", &p, "-C", &ctl], "xl2tpd.log")?;
    for _ in 0..40 {
        job.pause(secs(1))?;
        if let Some(s) = sniffer.as_mut() {
            s.drain();
        }
        let log = fs::read_to_string(env.data.join("ppp.log")).unwrap_or_default();
        if log.contains("authentication failed") {
            return Err("Сервер отклонил логин или пароль.".into());
        }
        if let (Some(iface), Some(local_ip), Some(peer_ip)) =
            (after(&log, "Using interface "), after(&log, "local  IP address "), after(&log, "remote IP address "))
        {
            if !iface.starts_with("ppp") || local_ip.parse::<Ipv4Addr>().is_err() {
                break;
            }
            let (iface, local_ip) = (iface.to_string(), local_ip.to_string());
            // Маршрут до адреса сервера внутри туннеля ядро уже добавило само.
            let peer = Net::parse(peer_ip);
            let mut routing = Undo { env: env.clone(), commands: Vec::new() };
            if cfg.full_tunnel {
                keep_server_direct(job, ip, &mut routing)?;
            }
            for r in cfg.routes.iter().filter(|r| Some(**r) != peer) {
                if !run(env, Some(job), "ip", &["route", "add", &r.text(), "dev", &iface], secs(3))?.0 {
                    return Err(format!("Не удалось добавить маршрут {}.", r.text()));
                }
            }
            // Адрес для проверки: внешний при полном туннеле, иначе первая подсеть.
            let probe = if cfg.full_tunnel { Ipv4Addr::new(1, 1, 1, 1) } else { Ipv4Addr::from(cfg.routes[0].addr) };
            ensure_used(job, &probe.to_string(), &iface, &mut routing)?;
            return Ok((Tunnel { l2tp, ipsec, iface, _routing: routing }, local_ip));
        }
        if !l2tp.running() {
            break;
        }
    }
    // Счётчики SA показывают, где теряются пакеты. Снимаем, пока туннель жив.
    let sas = swanctl(job, &["--list-sas"], secs(3))?.1;
    let _ = fs::write(env.data.join("sa.log"), &sas);
    let counters = match (packets(&sas, "out"), packets(&sas, "in")) {
        (Some(out), Some(inn)) => format!(" Через IPsec отправлено пакетов: {out}, получено: {inn}."),
        _ => " IPsec SA к этому моменту пропала.".into(),
    };
    let wire = sniffer.map_or(String::new(), |mut s| {
        s.drain();
        format!(" ESP-пакетов от сервера на интерфейсе: {}.", s.esp)
    });
    let hint = if packets(&sas, "in") == Some(0) && !aml_bound(env).is_empty() && !cfg.software_crypto {
        " Включите обход аппаратного шифрования в настройках."
    } else {
        ""
    };
    Err(format!("L2TP/PPP не подключился.{counters}{wire}{hint}"))
}

/// Это ESP от сервера? `packet` начинается с заголовка IPv4: ESP напрямую или внутри UDP 4500.
fn is_esp_from(packet: &[u8], server: Ipv4Addr) -> bool {
    let Some(head) = packet.first().map(|b| usize::from(b & 15) * 4) else { return false };
    if packet[0] >> 4 != 4 || head < 20 || packet.len() < head || packet[12..16] != server.octets() {
        return false;
    }
    match packet[9] {
        50 => true,
        // Четыре нулевых байта в начале означают IKE, один байт 0xFF — keepalive.
        17 => packet[head..].get(..2) == Some(&4500u16.to_be_bytes()[..])
            && packet.get(head + 8..head + 12).is_some_and(|spi| spi != [0; 4]),
        _ => false,
    }
}

/// Считает ESP от сервера до того, как ядро их расшифрует или отбросит. Нужен root.
struct Sniffer {
    socket: OwnedFd,
    server: Ipv4Addr,
    esp: u64,
}

impl Sniffer {
    fn open(server: Ipv4Addr) -> Option<Sniffer> {
        // AF_PACKET, SOCK_DGRAM | SOCK_CLOEXEC, ETH_P_IP.
        // SAFETY: обычный системный вызов без указателей; дескриптор сразу получает владельца.
        let fd = unsafe { socket(17, 2 | 0o2_000_000, i32::from(0x0800u16.to_be())) };
        // SAFETY: fd только что создан и никому больше не принадлежит.
        (fd >= 0).then(|| Sniffer { socket: unsafe { OwnedFd::from_raw_fd(fd) }, server, esp: 0 })
    }
    fn drain(&mut self) {
        let mut buf = [0u8; 128];
        // Не больше очереди за раз, чтобы поток чужого трафика не задержал отмену.
        for _ in 0..4096 {
            // SAFETY: буфер жив и его длина передана верно; MSG_DONTWAIT не блокирует.
            let n = unsafe { recv(self.socket.as_raw_fd(), buf.as_mut_ptr(), buf.len(), 0x40) };
            if n <= 0 {
                break;
            }
            self.esp += u64::from(is_esp_from(&buf[..n as usize], self.server));
        }
    }
}

/// Число пакетов из строки `in …` или `out …` вывода `swanctl --list-sas`.
fn packets(sas: &str, direction: &str) -> Option<u64> {
    let line = sas.lines().map(str::trim_start).find(|l| l.split_whitespace().next() == Some(direction))?;
    let words: Vec<&str> = line.split([' ', ',']).filter(|w| !w.is_empty()).collect();
    let at = words.iter().position(|w| *w == "packets")?;
    words.get(at.checked_sub(1)?)?.parse().ok()
}

/// Ждём обрыва. Ok никогда не возвращается.
fn watch(job: &Job, tunnel: &mut Tunnel) -> Result<(), String> {
    let env = job.env();
    let mut ipsec_misses = 0;
    loop {
        job.pause(env.step * 2)?;
        if !tunnel.l2tp.running() || !tunnel.ipsec.running() {
            return Err("Демон VPN завершился.".into());
        }
        if !env.sys("sys/class/net").join(&tunnel.iface).exists() {
            return Err("Интерфейс PPP пропал.".into());
        }
        let (_, status) = swanctl(job, &["--list-sas"], env.step * 3)?;
        // Несколько проверок подряд: во время смены ключей SA может не быть мгновение.
        ipsec_misses = if ipsec_up(&status) { 0 } else { ipsec_misses + 1 };
        if ipsec_misses >= 3 {
            return Err("IPsec оборвался.".into());
        }
    }
}

fn work(job: &Job, cfg: &Config) {
    let mut delay = 5;
    loop {
        if job.alive().is_err() {
            return;
        }
        let error = {
            let _secrets = Secrets(job.env().data.clone());
            match establish(job, cfg) {
                Ok((mut tunnel, ip)) => {
                    delay = 5;
                    job.set(Phase::Connected { iface: tunnel.iface.clone(), ip });
                    watch(job, &mut tunnel).err().unwrap_or_default()
                }
                Err(e) => e,
            }
        };
        if job.alive().is_err() {
            return;
        }
        // Неверный пароль не повторяем, чтобы сервер не заблокировал учётку.
        if !cfg.autoconnect || error.contains("отклонил") || error.contains("неверный общий ключ") {
            job.set(Phase::Failed(error));
            return;
        }
        job.set(Phase::Retrying(error));
        if job.pause(job.env().step * delay).is_err() {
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
    pub fn voice(&self, text: &str) -> Option<String> {
        Some(match text {
            "подключи впн" | "включи впн" | "подключись к впн" => self.connect(),
            "отключи впн" | "выключи впн" | "отмени подключение впн" => self.disconnect(),
            "статус впн" | "состояние впн" | "что с впн" => self.phase().text(),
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
