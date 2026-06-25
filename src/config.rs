//! Runtime configuration loaded from `PORTA_*` environment variables with
//! unprivileged, NAT-aware defaults so the server runs out of the box.

use std::net::IpAddr;

#[derive(Clone)]
pub struct Config {
    /// Hostname shown in the greeting banner.
    pub host: String,
    /// Control-channel listen address (dev :2121, prod :21).
    pub control_addr: String,
    /// Reserved for the implicit-FTPS listener (P3).
    pub implicit_tls_addr: String,
    /// Web admin address (P4).
    pub web_addr: String,
    /// Passive data port range — must be open in the firewall in production.
    pub pasv_min: u16,
    pub pasv_max: u16,
    /// Public IP advertised in PASV replies when behind NAT.
    pub masquerade: Option<IpAddr>,
    /// Root directory holding `users.json` and user home trees.
    pub data_dir: String,
    pub welcome: String,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

impl Config {
    pub fn load() -> Config {
        let pasv_min = env_or("PORTA_PASV_MIN", "50000").parse().unwrap_or(50000);
        let pasv_max = env_or("PORTA_PASV_MAX", "50100").parse().unwrap_or(50100);
        let masquerade = std::env::var("PORTA_MASQUERADE").ok().and_then(|s| s.parse().ok());
        Config {
            host: env_or("PORTA_HOST", "porta.local"),
            control_addr: env_or("PORTA_CONTROL_ADDR", "0.0.0.0:2121"),
            implicit_tls_addr: env_or("PORTA_IMPLICIT_TLS_ADDR", "0.0.0.0:9990"),
            web_addr: env_or("PORTA_WEB_ADDR", "0.0.0.0:8021"),
            pasv_min,
            pasv_max,
            masquerade,
            data_dir: env_or("PORTA_DATA_DIR", "data"),
            welcome: env_or("PORTA_WELCOME", "Porta FTP ready"),
        }
    }
}
