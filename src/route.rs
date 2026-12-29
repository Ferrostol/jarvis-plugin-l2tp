//! Адрес интерфейса и маршруты через команду `ip`, с откатом.
use crate::vpn::{Env, Job};
use std::fs::{self, File};
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Две половины вместо маршрута по умолчанию: прежний остаётся на месте, LAN точнее их.
const ROUTES: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
/// Приоритет нашего правила: раньше правил netd (от 10000).
const RULE: [&str; 6] = ["from", "all", "lookup", "main", "pref", "8999"];

/// Короткая команда `ip` с таймаутом и отменой. Ok((успех, вывод)).
fn ip(env: &Env, job: Option<&Job>, args: &[&str]) -> Result<(bool, String), String> {
    let exe = env.find("ip").ok_or("Нет программы ip.")?;
    let out = env.data.join(format!("cmd-{}.log", job.map_or(0, |j| j.generation)));
    let file = File::create(&out).map_err(|e| e.to_string())?;
    let err = file.try_clone().map_err(|e| e.to_string())?;
    // stdout плагина занят RPC: дочерним процессам его не отдаём.
    let mut child = Command::new(exe)
        .args(args)
        .env_clear()
        .env("PATH", &env.path)
        .stdin(Stdio::null())
        .stdout(file)
        .stderr(err)
        .spawn()
        .map_err(|e| format!("ip: {e}"))?;
    let end = Instant::now() + env.step * 3;
    let result = loop {
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            break Ok(status.success());
        }
        if let Some(Err(e)) = job.map(Job::alive) {
            break Err(e);
        }
        if Instant::now() >= end {
            break Err("ip не ответил вовремя.".into());
        }
        thread::sleep(Duration::from_millis(10));
    };
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let text = fs::read_to_string(&out).unwrap_or_default();
    let _ = fs::remove_file(&out);
    result.map(|ok| (ok, text))
}

/// То, что само не исчезнет вместе с интерфейсом: команды `ip` для отката.
pub struct Undo {
    env: Env,
    commands: Vec<Vec<String>>,
}

impl Drop for Undo {
    fn drop(&mut self) {
        for c in self.commands.iter().rev() {
            let args: Vec<&str> = c.iter().map(String::as_str).collect();
            let _ = ip(&self.env, None, &args);
        }
    }
}

/// Слово после `key` в ответе `ip route get`.
fn word<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let mut words = text.split_whitespace();
    words.find(|w| *w == key)?;
    words.next()
}

/// Два плагина VPN не должны делить маршруты.
pub fn ensure_free(env: &Env, job: &Job) -> Result<(), String> {
    let (_, table) = ip(env, Some(job), &["route", "show", ROUTES[0]])?;
    if table.trim().is_empty() { Ok(()) } else { Err("Весь трафик уже направляет другой VPN: отключите его.".into()) }
}

/// Направляет весь IPv4 в интерфейс, оставляя прямой путь к серверу.
pub fn apply(env: &Env, job: &Job, iface: &str, local: Ipv4Addr, peer: Option<Ipv4Addr>, server: Ipv4Addr, mtu: u16) -> Result<Undo, String> {
    let mut undo = Undo { env: env.clone(), commands: Vec::new() };
    let must = |args: &[&str]| -> Result<(), String> {
        match ip(env, Some(job), args)? {
            (true, _) => Ok(()),
            (false, why) => Err(format!("Не удалось настроить сеть: ip {}: {}", args.join(" "), why.trim())),
        }
    };
    let address = local.to_string();
    let peer = peer.filter(|p| *p != server).map(|p| p.to_string());
    match &peer {
        Some(p) => must(&["addr", "add", &address, "peer", p, "dev", iface])?,
        None => must(&["addr", "add", &address, "dev", iface])?,
    }
    must(&["link", "set", "dev", iface, "up", "mtu", &mtu.to_string()])?;

    // Зашифрованные пакеты не должны уходить в сам туннель.
    let target = server.to_string();
    let (ok, path) = ip(env, Some(job), &["route", "get", &target])?;
    let dev = word(&path, "dev").filter(|_| ok).ok_or("Не удалось определить путь до сервера VPN.")?;
    let target = format!("{target}/32");
    let mut route = vec![target.as_str()];
    if let Some(gateway) = word(&path, "via") {
        route.extend(["via", gateway]);
    }
    route.extend(["dev", dev]);
    let command = |action: &'static str| -> Vec<&str> { ["route", action].into_iter().chain(route.iter().copied()).collect() };
    must(&command("replace"))?;
    undo.commands.push(command("del").iter().map(|s| s.to_string()).collect());

    for r in ROUTES {
        must(&["route", "add", r, "dev", iface])?;
    }

    // Правила маршрутизации системы могут обходить таблицу main: проверяем по внешнему адресу.
    let through = || -> Result<Option<bool>, String> {
        let (ok, path) = ip(env, Some(job), &["route", "get", "1.1.1.1"])?;
        Ok(word(&path, "dev").filter(|_| ok).map(|d| d == iface))
    };
    if through()? == Some(false) {
        let rule = |action: &'static str| -> Vec<&str> { ["rule", action].into_iter().chain(RULE).collect() };
        // Правило могло остаться от прошлого запуска.
        let _ = ip(env, Some(job), &rule("del"))?;
        must(&rule("add"))?;
        undo.commands.push(rule("del").iter().map(|s| s.to_string()).collect());
        if through()? == Some(false) {
            return Err("Маршруты добавлены, но система направляет трафик мимо VPN.".into());
        }
    }
    Ok(undo)
}
