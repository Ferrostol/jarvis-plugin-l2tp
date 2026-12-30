//! Тонкий адаптер между ядром YaJarvis (api 1) и модулем `vpn`.
mod crypto;
mod esp;
mod ike;
mod l2tp;
mod ppp;
mod route;
mod tun;
mod tunnel;
mod vpn;
use jarvis_plugin_sdk::{Map, Plugin, Response, Value, json, process};
use std::{collections::BTreeMap, time::Duration};

struct L2tp(vpn::Vpn);

fn strings(settings: Map<String, Value>) -> BTreeMap<String, String> {
    settings
        .into_iter()
        .map(|(k, v)| {
            let v = match v {
                Value::String(s) => s,
                Value::Null => String::new(),
                other => other.to_string(),
            };
            (k, v)
        })
        .collect()
}

impl Plugin for L2tp {
    fn tools(&self) -> Vec<Value> {
        vec![json!({
            "type": "function",
            "name": "l2tp_vpn",
            "description": "VPN по L2TP/IPsec: подключить, отключить или узнать состояние. Только по просьбе пользователя.",
            "parameters": {
                "type": "object",
                "properties": {"action": {"type": "string", "enum": ["connect", "disconnect", "status"]}},
                "required": ["action"]
            }
        })]
    }

    fn configure(&self, settings: Map<String, Value>) {
        self.0.configure(strings(settings));
    }

    fn stop(&self) {
        self.0.stop(Duration::from_millis(900));
    }

    fn request(&self, method: &str, params: Value) -> Response<'_> {
        let reply = match method {
            "command" => Ok(params.as_str().and_then(|t| self.0.voice(t)).map_or(Value::Null, Value::String)),
            "panel.action" => self.0.action(params["action"].as_str().unwrap_or("")).map(|m| json!({"message": m})),
            "tool" if params["name"] == "l2tp_vpn" => match params["arguments"]["action"].as_str() {
                Some(a @ ("connect" | "disconnect" | "status")) => self.0.action(a).map(Value::String),
                _ => Err("action: connect, disconnect или status".into()),
            },
            _ => Ok(Value::Null),
        };
        Box::pin(async move { reply })
    }
}

/// Версии 0.1.x писали сюда настройки демонов, в том числе пароль и общий ключ.
fn remove_legacy(data: &std::path::Path) {
    for file in ["swanctl.conf", "strongswan.conf", "xl2tpd.conf", "ppp.options"] {
        let _ = std::fs::remove_file(data.join(file));
    }
    for dir in ["etc", "run"] {
        let _ = std::fs::remove_dir_all(data.join(dir));
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> std::io::Result<()> {
    process::serve(|init| {
        let data = std::env::current_dir().map_err(|e| e.to_string())?;
        remove_legacy(&data);
        Ok(Box::new(L2tp(vpn::Vpn::new(vpn::Env::station(data), strings(init.settings)))))
    })
    .await
}
