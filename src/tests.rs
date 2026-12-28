//! Поддельные ipsec/xl2tpd/ip вместо настоящих демонов.
use super::*;

struct Station {
    env: Env,
    dir: PathBuf,
}

impl Drop for Station {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn exe(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

/// up: вывод `ipsec up`; ppp: что «pppd» пишет в лог.
fn station(name: &str, up: &str, ppp: &str) -> Station {
    let dir = std::env::temp_dir().join(format!("l2tp-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    for d in ["bin", "data", "root/dev", "root/proc/self", "root/proc/net", "root/sys/class/net/ppp0"] {
        fs::create_dir_all(dir.join(d)).unwrap();
    }
    let t = dir.display().to_string();
    fs::write(dir.join("root/dev/ppp"), "").unwrap();
    fs::write(dir.join("root/proc/self/status"), "Uid:\t0\t0\t0\t0\n").unwrap();
    // 192.168.1.0/24 на wlan0
    fs::write(dir.join("root/proc/net/route"), "Iface Destination Gateway Flags RefCnt Use Metric Mask\nwlan0 0001A8C0 00000000 0001 0 0 0 00FFFFFF\n").unwrap();
    let bin = dir.join("bin");
    exe(&bin.join("charon"), &format!(r#"
touch {t}/ipsec.on; echo charon >> {t}/calls
trap 'rm -f {t}/ipsec.on; echo ipsec-term >> {t}/calls; exit 0' TERM; while :; do sleep 0.02; done"#));
    exe(&bin.join("swanctl"), &format!(r#"
echo "swanctl $1" >> {t}/calls
[ -f {t}/ipsec.on ] || exit 1
case "$1" in
  --initiate) echo "{up}" ;;
  --list-sas) [ -f {t}/sa.down ] || echo "ESTABLISHED INSTALLED" ;;
esac"#));
    exe(&bin.join("xl2tpd"), &format!(r#"
echo xl2tpd >> {t}/calls
printf '%b' "{ppp}" > {t}/data/ppp.log
trap 'echo xl2tpd-term >> {t}/calls; exit 0' TERM
while :; do sleep 0.02; done"#));
    exe(&bin.join("pppd"), "exit 0");
    exe(&bin.join("ip"), &format!("echo \"ip $*\" >> {t}/calls"));
    let env = Env {
        path: format!("{t}/bin:/usr/bin:/bin"),
        data: dir.join("data"),
        root: dir.join("root"),
        step: Duration::from_millis(60),
    };
    Station { env, dir }
}

const OK_UP: &str = "initiate completed successfully";
const OK_PPP: &str = "Using interface ppp0\\nlocal  IP address 10.8.0.2\\nremote IP address 10.8.0.1\\n";

fn settings() -> BTreeMap<String, String> {
    [("server", "203.0.113.10"), ("username", "user"), ("password", "s3cr\"et"), ("psk", "top-psk"), ("routes", "10.8.0.0/24\n10.20.0.5")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn wait(vpn: &Vpn, what: impl Fn(&Phase) -> bool) -> Phase {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let p = vpn.phase();
        if what(&p) {
            return p;
        }
        assert!(Instant::now() < end, "застряли в {p:?}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn calls(s: &Station) -> String {
    fs::read_to_string(s.dir.join("calls")).unwrap_or_default()
}

#[test]
fn connects_routes_and_cleans_up() {
    let s = station("ok", OK_UP, OK_PPP);
    let vpn = Vpn::new(s.env.clone(), settings());
    assert_eq!(vpn.voice("подключи впн").unwrap(), "Подключаю VPN.");
    let p = wait(&vpn, |p| matches!(p, Phase::Connected { .. }));
    assert_eq!(p, Phase::Connected { iface: "ppp0".into(), ip: "10.8.0.2".into() });
    let log = calls(&s);
    assert!(log.contains("ip route add 10.8.0.0/24 dev ppp0"));
    assert!(log.contains("ip route add 10.20.0.5/32 dev ppp0"));
    assert!(log.find("swanctl --initiate").unwrap() < log.find("xl2tpd").unwrap());
    assert!(!log.contains("s3cr") && !log.contains("top-psk"));
    let mode = fs::metadata(s.env.data.join("ppp.options")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    vpn.stop(Duration::from_secs(2));
    assert_eq!(vpn.phase(), Phase::Off);
    let log = calls(&s);
    assert!(log.find("xl2tpd-term").unwrap() < log.find("ipsec-term").unwrap());
    assert!(!s.env.data.join("ppp.options").exists() && !s.env.data.join("swanctl.conf").exists());
}

#[test]
fn cancel_during_connect_stops_daemons() {
    let s = station("cancel", OK_UP, "");
    let vpn = Vpn::new(s.env.clone(), settings());
    vpn.connect();
    let end = Instant::now() + Duration::from_secs(5);
    while !calls(&s).contains("xl2tpd") {
        assert!(Instant::now() < end);
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(vpn.voice("отмени подключение впн").unwrap(), "Подключение VPN отменено.");
    vpn.stop(Duration::from_secs(2));
    assert_eq!(vpn.phase(), Phase::Off);
    assert!(calls(&s).contains("ipsec-term") && !calls(&s).contains("route add"));
}

#[test]
fn ipsec_failure_never_starts_l2tp() {
    let s = station("psk", "received AUTHENTICATION_FAILED", OK_PPP);
    let mut cfg = settings();
    cfg.insert("autoconnect".into(), "true".into());
    let vpn = Vpn::new(s.env.clone(), cfg);
    let p = wait(&vpn, |p| matches!(p, Phase::Failed(_)));
    assert!(p.text().contains("общий ключ"), "{p:?}");
    assert!(!calls(&s).contains("xl2tpd"));
}

#[test]
fn wrong_password_is_not_retried() {
    let s = station("auth", OK_UP, "MS-CHAP authentication failed\\n");
    let mut cfg = settings();
    cfg.insert("autoconnect".into(), "true".into());
    let vpn = Vpn::new(s.env.clone(), cfg);
    let p = wait(&vpn, |p| matches!(p, Phase::Failed(_)));
    assert!(p.text().contains("логин или пароль") && !p.text().contains("s3cr"));
    thread::sleep(Duration::from_millis(600));
    assert_eq!(calls(&s).matches("swanctl --initiate").count(), 1);
}

#[test]
fn lost_sa_tears_down_and_reconnects() {
    let s = station("drop", OK_UP, OK_PPP);
    let mut cfg = settings();
    cfg.insert("autoconnect".into(), "true".into());
    let vpn = Vpn::new(s.env.clone(), cfg);
    wait(&vpn, |p| matches!(p, Phase::Connected { .. }));
    fs::write(s.dir.join("sa.down"), "").unwrap();
    wait(&vpn, |p| matches!(p, Phase::Retrying(_)));
    assert!(calls(&s).contains("xl2tpd-term"));
    fs::remove_file(s.dir.join("sa.down")).unwrap();
    wait(&vpn, |p| matches!(p, Phase::Connected { .. }));
    vpn.stop(Duration::from_secs(2));
}

#[test]
fn preflight_and_route_safety() {
    let s = station("safe", OK_UP, OK_PPP);
    for (routes, expect) in [("192.168.1.0/24", "локальной сетью"), ("203.0.113.0/24", "адрес самого сервера"), ("0.0.0.0/0", "шире /8")] {
        let mut cfg = settings();
        cfg.insert("routes".into(), routes.into());
        let vpn = Vpn::new(s.env.clone(), cfg);
        vpn.connect();
        let p = wait(&vpn, |p| matches!(p, Phase::Failed(_)));
        assert!(p.text().contains(expect), "{routes}: {p:?}");
    }
    assert!(!calls(&s).contains("charon"));
    fs::remove_file(s.dir.join("root/dev/ppp")).unwrap();
    assert!(diagnose(&s.env).contains("/dev/ppp"));
}

#[test]
fn foreign_commands_pass_and_bad_input_is_rejected() {
    let s = station("cmd", OK_UP, OK_PPP);
    let vpn = Vpn::new(s.env.clone(), BTreeMap::new());
    for text in ["включи свет", "подключи впн на телевизоре", "что такое впн"] {
        assert_eq!(vpn.voice(text), None);
    }
    assert!(vpn.connect().contains("Укажите сервер"));
    assert_eq!(vpn.disconnect(), "VPN уже отключён.");
    for (key, value) in [("server", "a b"), ("password", "x\nplugin evil.so"), ("psk", ""), ("ike", "aes\n  leftupdown=/x")] {
        let mut cfg = settings();
        cfg.insert(key.into(), value.into());
        assert!(Config::parse(&cfg).is_err(), "{key}");
    }
    assert_eq!(base64(b"top-psk"), "dG9wLXBzaw==");
}

#[test]
fn saving_settings_applies_autoconnect_and_reconnects() {
    let s = station("cfg", OK_UP, OK_PPP);
    let vpn = Vpn::new(s.env.clone(), BTreeMap::new());
    let mut cfg = settings();
    cfg.insert("autoconnect".into(), "true".into());
    vpn.configure(cfg.clone());
    wait(&vpn, |p| matches!(p, Phase::Connected { .. }));
    cfg.insert("routes".into(), "10.9.0.0/24".into());
    vpn.configure(cfg);
    wait(&vpn, |p| matches!(p, Phase::Connected { .. }));
    assert!(calls(&s).contains("ip route add 10.9.0.0/24 dev ppp0"));
    vpn.stop(Duration::from_secs(2));
}

#[test]
fn diagnose_reads_kernel_config() {
    let s = station("kconf", OK_UP, OK_PPP);
    exe(&s.dir.join("bin/ip"), "exit 1");
    exe(&s.dir.join("bin/zcat"), "cat \"$1\"");
    assert!(diagnose(&s.env).contains("проверить не удалось"));
    let config = "CONFIG_XFRM_USER=y\nCONFIG_INET_ESP=y\nCONFIG_INET_XFRM_MODE_TRANSPORT=y\n";
    fs::write(s.dir.join("root/proc/config.gz"), config).unwrap();
    assert!(diagnose(&s.env).contains("XFRM в ядре найден"));
}

#[test]
fn peer_route_already_exists_and_is_not_added_twice() {
    let s = station("peer", OK_UP, OK_PPP);
    // Как настоящее ядро: маршрут до адреса на той стороне PPP уже есть.
    exe(&s.dir.join("bin/ip"), &format!("echo \"ip $*\" >> {}/calls\ncase \"$*\" in *10.8.0.1/32*) exit 2 ;; esac", s.dir.display()));
    let mut cfg = settings();
    cfg.insert("routes".into(), "10.8.0.1\n10.20.0.0/24".into());
    let vpn = Vpn::new(s.env.clone(), cfg);
    vpn.connect();
    wait(&vpn, |p| matches!(p, Phase::Connected { .. }));
    assert!(!calls(&s).contains("10.8.0.1/32") && calls(&s).contains("route add 10.20.0.0/24"));
    vpn.stop(Duration::from_secs(2));
}

#[test]
fn silent_l2tp_reports_ipsec_counters() {
    let s = station("counters", OK_UP, "");
    let t = s.dir.display().to_string();
    exe(&s.dir.join("bin/swanctl"), &format!(r#"
[ -f {t}/ipsec.on ] || exit 1
case "$1" in
  --initiate) echo "initiate completed successfully" ;;
  --list-sas) echo "  l2tp: #1, INSTALLED, TRANSPORT"; echo "    in  c1234567,      0 bytes,     0 packets"; echo "    out c7654321,    540 bytes,     5 packets,     2s ago" ;;
esac"#));
    let vpn = Vpn::new(s.env.clone(), settings());
    vpn.connect();
    let p = wait(&vpn, |p| matches!(p, Phase::Failed(_)));
    assert!(p.text().contains("отправлено пакетов: 5, получено: 0"), "{p:?}");
    assert!(s.env.data.join("sa.log").exists());
}

#[test]
fn counts_only_esp_from_server() {
    let server = Ipv4Addr::new(203, 0, 113, 10);
    let packet = |proto: u8, src: [u8; 4], port: u16, payload: &[u8]| {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[9] = proto;
        p[12..16].copy_from_slice(&src);
        p.extend(port.to_be_bytes());
        p.extend([0; 6]);
        p.extend(payload);
        p
    };
    let ip = server.octets();
    assert!(is_esp_from(&packet(17, ip, 4500, &[1, 2, 3, 4, 5]), server));
    assert!(is_esp_from(&packet(50, ip, 0, &[1; 8]), server));
    assert!(!is_esp_from(&packet(17, ip, 4500, &[0, 0, 0, 0, 9]), server), "IKE");
    assert!(!is_esp_from(&packet(17, ip, 4500, &[0xff]), server), "keepalive");
    assert!(!is_esp_from(&packet(17, ip, 500, &[1, 2, 3, 4]), server));
    assert!(!is_esp_from(&packet(17, [1, 1, 1, 1], 4500, &[1, 2, 3, 4]), server));
    assert!(!is_esp_from(&[0x45, 0], server) && !is_esp_from(&[], server));
}

#[test]
fn software_crypto_unbinds_aml_drivers_only_when_enabled() {
    let s = station("aml", OK_UP, OK_PPP);
    let drivers = s.dir.join("root/sys/bus/platform/drivers");
    for (driver, device) in [("aml_sha_dma", "x.aml_dma:aml_sha"), ("aml_aes_dma", "x.aml_dma:aml_aes")] {
        fs::create_dir_all(drivers.join(driver)).unwrap();
        fs::write(drivers.join(driver).join("unbind"), "").unwrap();
        std::os::unix::fs::symlink("/nonexistent", drivers.join(driver).join(device)).unwrap();
    }
    let unbound = || fs::read_to_string(drivers.join("aml_aes_dma/unbind")).unwrap();
    assert!(diagnose(&s.env).contains("Amlogic"));
    for enabled in ["false", "true"] {
        let mut cfg = settings();
        cfg.insert("software_crypto".into(), enabled.into());
        let vpn = Vpn::new(s.env.clone(), cfg);
        vpn.connect();
        wait(&vpn, |p| matches!(p, Phase::Connected { .. }));
        assert_eq!(unbound(), if enabled == "true" { "x.aml_dma:aml_aes" } else { "" });
        vpn.stop(Duration::from_secs(2));
    }
    assert_eq!(fs::read_to_string(drivers.join("aml_sha_dma/unbind")).unwrap(), "x.aml_dma:aml_sha");
}

#[test]
fn full_tunnel_keeps_server_direct_and_cleans_up() {
    let s = station("full", OK_UP, OK_PPP);
    let dir = s.dir.display().to_string();
    // Система с правилами: пока нет нашего правила, внешний адрес идёт мимо main.
    exe(&s.dir.join("bin/ip"), &format!(r#"echo "ip $*" >> {dir}/calls
case "$*" in
  "route get 203.0.113.10") echo "203.0.113.10 via 192.168.1.1 dev wlan0 src 192.168.1.5" ;;
  "route get 1.1.1.1") if [ -f {dir}/rule ]; then echo "1.1.1.1 dev ppp0"; else echo "1.1.1.1 via 192.168.1.1 dev wlan0 table wlan0"; fi ;;
  "rule add"*) touch {dir}/rule ;;
  "rule del"*) rm -f {dir}/rule ;;
esac"#));
    let mut cfg = settings();
    cfg.insert("full_tunnel".into(), "true".into());
    cfg.insert("routes".into(), "".into());
    let vpn = Vpn::new(s.env.clone(), cfg);
    vpn.connect();
    wait(&vpn, |p| matches!(p, Phase::Connected { .. }));
    let log = calls(&s);
    let host = log.find("ip route replace 203.0.113.10/32 via 192.168.1.1 dev wlan0").unwrap();
    assert!(host < log.find("ip route add 0.0.0.0/1 dev ppp0").unwrap());
    assert!(log.contains("ip route add 128.0.0.0/1 dev ppp0"));
    assert!(log.contains("ip rule add from all lookup main pref 9000"));
    vpn.stop(Duration::from_secs(2));
    assert!(calls(&s).contains("ip route del 203.0.113.10/32 via 192.168.1.1 dev wlan0"));
    assert!(!s.dir.join("rule").exists());
}
