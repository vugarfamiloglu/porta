//! Porta — a from-scratch FTP server in Rust (tokio). RFC 959 control channel,
//! active/passive data channels, virtual users with argon2 auth and a
//! path-traversal jail. TLS/FTPS and the web admin panel are later phases.

// Some store/log accessors are scaffolding consumed by the upcoming web admin
// panel (roadmap P4); allow them to exist ahead of their first caller.
#![allow(dead_code)]

mod auth;
mod config;
mod data;
mod log;
mod session;
mod store;
mod vfs;

use std::sync::Arc;

use tokio::net::TcpListener;

use crate::config::Config;
use crate::log::Logger;
use crate::store::{Store, User};

const VERSION: &str = "0.1.0";

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("serve");
    let cfg = Arc::new(Config::load());
    match cmd {
        "serve" => serve(cfg).await,
        "seed" => seed(cfg),
        "passwd" => passwd(cfg, args.get(2), args.get(3)),
        "version" | "-v" | "--version" => println!("porta {VERSION}"),
        _ => eprintln!("usage: porta [serve|seed|passwd <user> <pass>|version]"),
    }
}

async fn serve(cfg: Arc<Config>) {
    let store = Store::open(&cfg.data_dir).expect("open store");
    let log = Logger::new(500);
    let listener = TcpListener::bind(&cfg.control_addr)
        .await
        .expect("bind control address");
    print_banner(&cfg);
    log.info("ftp", format!("control listening on {}", cfg.control_addr));

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                log.info("ftp", "shutting down");
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let cfg = cfg.clone();
                        let store = store.clone();
                        let log = log.clone();
                        log.info("ftp", format!("connection from {peer}"));
                        tokio::spawn(async move {
                            session::Session::run(stream, cfg, store, log).await;
                        });
                    }
                    Err(e) => log.error("ftp", format!("accept failed: {e}")),
                }
            }
        }
    }
}

fn print_banner(cfg: &Config) {
    println!(
        r#"
  Porta FTP server {VERSION}
  ─────────────────────────────────────────────
  control      {control}
  passive      {pmin}-{pmax}
  data dir     {data}
  ─────────────────────────────────────────────
  run "porta seed" first to create the demo user.
  TLS/FTPS + web admin are later phases (no C toolchain present).
"#,
        VERSION = VERSION,
        control = cfg.control_addr,
        pmin = cfg.pasv_min,
        pmax = cfg.pasv_max,
        data = cfg.data_dir,
    );
}

fn seed(cfg: Arc<Config>) {
    let store = Store::open(&cfg.data_dir).expect("open store");
    let home = format!("{}/homes/ftpuser", cfg.data_dir);
    std::fs::create_dir_all(&home).ok();
    std::fs::create_dir_all(format!("{home}/uploads")).ok();
    std::fs::write(
        format!("{home}/welcome.txt"),
        "Welcome to Porta FTP!\nThis is your jailed home directory.\nUpload files into /uploads.\n",
    )
    .ok();

    if store.get_user("ftpuser").is_none() {
        let user = User {
            username: "ftpuser".to_string(),
            password_hash: String::new(),
            home: home.clone(),
            can_read: true,
            can_write: true,
            can_delete: true,
            can_list: true,
            quota_bytes: 0,
            used_bytes: 0,
            is_anonymous: false,
            active: true,
        };
        store.create_user(user, "Ftp2026!").expect("create user");
        println!("created user 'ftpuser' (password: Ftp2026!) with home {home}");
    } else {
        println!("user 'ftpuser' already exists");
    }
    println!("seed complete.");
}

fn passwd(cfg: Arc<Config>, user: Option<&String>, pass: Option<&String>) {
    let (user, pass) = match (user, pass) {
        (Some(u), Some(p)) => (u, p),
        _ => {
            eprintln!("usage: porta passwd <user> <password>");
            return;
        }
    };
    let store = Store::open(&cfg.data_dir).expect("open store");
    match store.set_password(user, pass) {
        Ok(_) => println!("password updated for {user}"),
        Err(e) => eprintln!("error: {e}"),
    }
}
