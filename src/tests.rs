//! Проверки без сети. Обмен с настоящим сервером — в test/e2e.py.
use super::*;
use crate::crypto::{self, Dh, Hash};
use crate::esp::{Inbound, Outbound, Sa};
use crate::ppp::{Input, Ppp, ms_chap2};

fn settings() -> BTreeMap<String, String> {
    [("server", "203.0.113.10"), ("username", "user"), ("password", "s3cr\"et"), ("psk", "top-psk")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// Пример из RFC 2759, раздел 9.2.
#[test]
fn ms_chap2_matches_rfc() {
    let (response, proof) = ms_chap2("User", "clientPass", &hex("5B5D7C7D7B3F2F3E3C2C602132262628"), &hex("21402324255E262A28295F2B3A337C7E"));
    assert_eq!(response.to_vec(), hex("82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF"));
    assert_eq!(proof, "S=407A5589115FD0D6209F510FE9C04566932CDA56");
}

#[test]
fn dh_agrees_and_rejects_degenerate_keys() {
    let (a, b) = (Dh::new(), Dh::new());
    assert_eq!(a.shared(&b.public), b.shared(&a.public));
    assert_eq!(a.public.len(), 256);
    assert!(a.shared(&[0]).is_none() && a.shared(&[1]).is_none() && a.shared(&[0xff; 256]).is_none());
}

#[test]
fn esp_rejects_replay_and_tampering() {
    for (hash, key) in [(Hash::Sha1, 16), (Hash::Sha256, 32)] {
        let sa = Sa { spi: [1, 2, 3, 4], enc: vec![7; key], auth: vec![9; hash.len()], hash };
        let (mut out, mut inn) = (Outbound::new(sa.clone()), Inbound::new(sa));
        for len in 0..40 {
            let data = vec![0xab; len];
            let packet = out.seal(&data).unwrap();
            let mut broken = packet.clone();
            broken[20] ^= 1;
            assert!(inn.open(&broken).is_none());
            assert_eq!(inn.open(&packet), Some(data));
            assert!(inn.open(&packet).is_none(), "повтор");
        }
    }
    assert!(crypto::same(b"ab", b"ab") && !crypto::same(b"ab", b"ac") && !crypto::same(b"a", b"ab"));
}

#[test]
fn ppp_negotiates_address_after_login() {
    let mut p = Ppp::new("user", "pw", 1280, Duration::from_secs(1));
    let ours = p.take();
    assert_eq!(&ours[0][..5], &[0xff, 0x03, 0xc0, 0x21, 1]);
    let frame = |protocol: u16, code: u8, ident: u8, data: &[u8]| {
        let mut f = vec![0xff, 0x03];
        f.extend(protocol.to_be_bytes());
        f.extend([code, ident]);
        f.extend((data.len() as u16 + 4).to_be_bytes());
        f.extend(data);
        f
    };
    // Сервер просит PAP и подтверждает наш запрос.
    p.receive(&frame(0xc021, 1, 7, &[3, 4, 0xc0, 0x23]));
    p.receive(&frame(0xc021, 2, ours[0][5], &ours[0][8..]));
    assert!(p.take().iter().any(|f| f[2..4] == [0xc0, 0x23]), "запрос PAP");
    p.receive(&frame(0xc023, 2, 1, &[0]));
    let ipcp = p.take().pop().unwrap();
    // CCP от сервера не должен сбить номер нашего запроса IPCP.
    p.receive(&frame(0x80fd, 1, 1, &[]));
    p.receive(&frame(0x8021, 1, 1, &[3, 6, 10, 0, 0, 1]));
    p.receive(&frame(0x8021, 3, ipcp[5], &[3, 6, 10, 0, 0, 9]));
    let again = p.take().pop().unwrap();
    let up = p.receive(&frame(0x8021, 2, again[5], &again[8..]));
    assert!(matches!(up, Input::Up { local, peer: Some(peer) } if local == std::net::Ipv4Addr::new(10, 0, 0, 9) && peer == std::net::Ipv4Addr::new(10, 0, 0, 1)));
}

#[test]
fn foreign_commands_pass_and_bad_input_is_rejected() {
    let env = Env { path: String::new(), data: std::env::temp_dir(), root: "/nonexistent".into(), step: Duration::from_millis(50) };
    assert!(diagnose(&env).contains("TUN"));
    let vpn = Vpn::new(env, BTreeMap::new());
    // Фразы старого плагина не перехватываем.
    for text in ["включи свет", "подключи впн", "отключи впн", "статус впн"] {
        assert_eq!(vpn.voice(text), None);
    }
    assert!(vpn.voice("подключи новый впн").unwrap().contains("Укажите сервер"));
    assert_eq!(vpn.disconnect(), "VPN уже отключён.");
    for (key, value) in [("server", "a b"), ("password", "x\ny"), ("psk", "")] {
        let mut cfg = settings();
        cfg.insert(key.into(), value.into());
        assert!(Config::parse(&cfg).is_err(), "{key}");
    }
}
