//! The FTP control session: an RFC 959 command/reply state machine. One task
//! per control connection; it sets up data connections (PASV/PORT) and drives
//! transfers through the jailed virtual filesystem.

use std::io;
use std::mem;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use chrono::{DateTime, Local, Utc};
use tokio::io::{AsyncBufReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};

use crate::config::Config;
use crate::data::DataConn;
use crate::log::Logger;
use crate::store::{Store, Transfer, User};
use crate::vfs::Vfs;

pub struct Session {
    cfg: Arc<Config>,
    store: Arc<Store>,
    log: Logger,
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    local_ip: Ipv4Addr,
    client_ip: IpAddr,
    user: Option<User>,
    pending_user: Option<String>,
    cwd: String,
    binary: bool,
    data: DataConn,
    rename_from: Option<String>,
    rest: u64,
}

impl Session {
    pub async fn run(stream: TcpStream, cfg: Arc<Config>, store: Arc<Store>, log: Logger) {
        let client_ip = stream
            .peer_addr()
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let local_ip = match stream.local_addr() {
            Ok(SocketAddr::V4(a)) => *a.ip(),
            _ => Ipv4Addr::LOCALHOST,
        };
        let (r, w) = stream.into_split();
        let mut s = Session {
            cfg,
            store,
            log,
            reader: BufReader::new(r),
            writer: w,
            local_ip,
            client_ip,
            user: None,
            pending_user: None,
            cwd: "/".to_string(),
            binary: true,
            data: DataConn::None,
            rename_from: None,
            rest: 0,
        };
        let banner = format!("{} (Porta FTP)", s.cfg.welcome);
        if s.reply(220, &banner).await.is_err() {
            return;
        }
        s.command_loop().await;
    }

    async fn reply(&mut self, code: u16, text: &str) -> io::Result<()> {
        self.writer
            .write_all(format!("{code} {text}\r\n").as_bytes())
            .await
    }

    async fn command_loop(&mut self) {
        let mut line = String::new();
        loop {
            line.clear();
            match self.reader.read_line(&mut line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                continue;
            }
            let (cmd, arg) = match trimmed.split_once(' ') {
                Some((c, a)) => (c.to_uppercase(), a.to_string()),
                None => (trimmed.to_uppercase(), String::new()),
            };
            if cmd == "QUIT" {
                let _ = self.reply(221, "Goodbye.").await;
                break;
            }
            if self.dispatch(&cmd, &arg).await.is_err() {
                break;
            }
        }
    }

    async fn dispatch(&mut self, cmd: &str, arg: &str) -> io::Result<()> {
        match cmd {
            "USER" => self.cmd_user(arg).await,
            "PASS" => self.cmd_pass(arg).await,
            "SYST" => self.reply(215, "UNIX Type: L8").await,
            "FEAT" => self.cmd_feat().await,
            "OPTS" => self.reply(200, "OK").await,
            "NOOP" => self.reply(200, "NOOP ok").await,
            "TYPE" => self.cmd_type(arg).await,
            "PWD" | "XPWD" => {
                let cwd = self.cwd.clone();
                self.reply(257, &format!("\"{cwd}\" is the current directory")).await
            }
            "CWD" | "XCWD" => self.cmd_cwd(arg).await,
            "CDUP" | "XCUP" => self.cmd_cwd("..").await,
            "PASV" => self.cmd_pasv().await,
            "EPSV" => self.cmd_epsv().await,
            "PORT" => self.cmd_port(arg).await,
            "EPRT" => self.cmd_eprt(arg).await,
            "LIST" => self.cmd_list(arg, true).await,
            "NLST" => self.cmd_list(arg, false).await,
            "MLSD" => self.cmd_mlsd(arg).await,
            "RETR" => self.cmd_retr(arg).await,
            "STOR" => self.cmd_stor(arg, false).await,
            "APPE" => self.cmd_stor(arg, true).await,
            "DELE" => self.cmd_dele(arg).await,
            "MKD" | "XMKD" => self.cmd_mkd(arg).await,
            "RMD" | "XRMD" => self.cmd_rmd(arg).await,
            "RNFR" => self.cmd_rnfr(arg).await,
            "RNTO" => self.cmd_rnto(arg).await,
            "SIZE" => self.cmd_size(arg).await,
            "MDTM" => self.cmd_mdtm(arg).await,
            "REST" => self.cmd_rest(arg).await,
            "AUTH" => self.reply(502, "TLS not available in this build (roadmap P3)").await,
            _ => self.reply(502, "Command not implemented").await,
        }
    }

    // --- authentication ----------------------------------------------------

    async fn cmd_user(&mut self, arg: &str) -> io::Result<()> {
        self.user = None;
        self.pending_user = Some(arg.to_string());
        self.reply(331, "Please specify the password.").await
    }

    async fn cmd_pass(&mut self, arg: &str) -> io::Result<()> {
        let username = match self.pending_user.take() {
            Some(u) => u,
            None => return self.reply(503, "Login with USER first.").await,
        };
        match self.store.authenticate(&username, arg) {
            Some(user) => {
                self.log.info("ftp", format!("login ok: {username} from {}", self.client_ip));
                self.user = Some(user);
                self.cwd = "/".to_string();
                self.reply(230, "Login successful.").await
            }
            None => {
                self.log.warn("ftp", format!("login failed: {username} from {}", self.client_ip));
                self.reply(530, "Login incorrect.").await
            }
        }
    }

    fn require_user(&self) -> Option<User> {
        self.user.clone()
    }

    async fn cmd_feat(&mut self) -> io::Result<()> {
        let feat = "211-Features:\r\n UTF8\r\n PASV\r\n EPSV\r\n EPRT\r\n SIZE\r\n MDTM\r\n REST STREAM\r\n MLSD\r\n211 End\r\n";
        self.writer.write_all(feat.as_bytes()).await
    }

    async fn cmd_type(&mut self, arg: &str) -> io::Result<()> {
        match arg.chars().next().map(|c| c.to_ascii_uppercase()) {
            Some('I') => {
                self.binary = true;
                self.reply(200, "Type set to I.").await
            }
            Some('A') => {
                self.binary = false;
                self.reply(200, "Type set to A.").await
            }
            _ => self.reply(504, "Unsupported type.").await,
        }
    }

    // --- navigation --------------------------------------------------------

    async fn cmd_cwd(&mut self, arg: &str) -> io::Result<()> {
        let user = match self.require_user() {
            Some(u) => u,
            None => return self.reply(530, "Please login with USER and PASS.").await,
        };
        let vpath = Vfs::virtual_join(&self.cwd, arg);
        let vfs = Vfs::new(user.home.clone());
        let real = vfs.real(&vpath);
        if real.is_dir() && vfs.is_within(&real) {
            self.cwd = vpath;
            let cwd = self.cwd.clone();
            self.reply(250, &format!("Directory changed to {cwd}.")).await
        } else {
            self.reply(550, "Failed to change directory.").await
        }
    }

    // --- data channel setup ------------------------------------------------

    async fn bind_passive(&self) -> Option<TcpListener> {
        for port in self.cfg.pasv_min..=self.cfg.pasv_max {
            if let Ok(listener) = TcpListener::bind(("0.0.0.0", port)).await {
                return Some(listener);
            }
        }
        None
    }

    async fn cmd_pasv(&mut self) -> io::Result<()> {
        if self.user.is_none() {
            return self.reply(530, "Not logged in.").await;
        }
        let listener = match self.bind_passive().await {
            Some(l) => l,
            None => return self.reply(425, "Can't open passive connection.").await,
        };
        let port = listener.local_addr()?.port();
        let ip = match self.cfg.masquerade {
            Some(IpAddr::V4(v)) => v,
            _ => self.local_ip,
        };
        let o = ip.octets();
        self.data = DataConn::Passive(listener);
        self.reply(
            227,
            &format!(
                "Entering Passive Mode ({},{},{},{},{},{})",
                o[0], o[1], o[2], o[3], port >> 8, port & 0xff
            ),
        )
        .await
    }

    async fn cmd_epsv(&mut self) -> io::Result<()> {
        if self.user.is_none() {
            return self.reply(530, "Not logged in.").await;
        }
        let listener = match self.bind_passive().await {
            Some(l) => l,
            None => return self.reply(425, "Can't open passive connection.").await,
        };
        let port = listener.local_addr()?.port();
        self.data = DataConn::Passive(listener);
        self.reply(229, &format!("Entering Extended Passive Mode (|||{port}|)")).await
    }

    async fn cmd_port(&mut self, arg: &str) -> io::Result<()> {
        let nums: Vec<u8> = arg.split(',').filter_map(|s| s.trim().parse().ok()).collect();
        if nums.len() != 6 {
            return self.reply(501, "Bad PORT syntax.").await;
        }
        let ip = Ipv4Addr::new(nums[0], nums[1], nums[2], nums[3]);
        let port = ((nums[4] as u16) << 8) | nums[5] as u16;
        if !self.bounce_ok(IpAddr::V4(ip)) {
            return self.reply(504, "PORT address must match the control connection.").await;
        }
        self.data = DataConn::Active(SocketAddr::new(IpAddr::V4(ip), port));
        self.reply(200, "PORT command successful.").await
    }

    async fn cmd_eprt(&mut self, arg: &str) -> io::Result<()> {
        // Format: |proto|addr|port|
        let parts: Vec<&str> = arg.split('|').collect();
        if parts.len() < 4 {
            return self.reply(501, "Bad EPRT syntax.").await;
        }
        let addr: IpAddr = match parts[2].parse() {
            Ok(a) => a,
            Err(_) => return self.reply(501, "Bad EPRT address.").await,
        };
        let port: u16 = match parts[3].parse() {
            Ok(p) => p,
            Err(_) => return self.reply(501, "Bad EPRT port.").await,
        };
        if !self.bounce_ok(addr) {
            return self.reply(504, "EPRT address must match the control connection.").await;
        }
        self.data = DataConn::Active(SocketAddr::new(addr, port));
        self.reply(200, "EPRT command successful.").await
    }

    /// FTP-bounce protection: the data target must be the same host as the
    /// control connection (loopback-to-loopback is allowed for local testing).
    fn bounce_ok(&self, target: IpAddr) -> bool {
        target == self.client_ip || (target.is_loopback() && self.client_ip.is_loopback())
    }

    async fn open_data(&mut self) -> io::Result<TcpStream> {
        let dc = mem::replace(&mut self.data, DataConn::None);
        dc.open().await
    }

    // --- listings ----------------------------------------------------------

    async fn cmd_list(&mut self, arg: &str, long: bool) -> io::Result<()> {
        let user = match self.require_user() {
            Some(u) => u,
            None => return self.reply(530, "Please login with USER and PASS.").await,
        };
        if !user.can_list {
            return self.reply(550, "Listing not permitted.").await;
        }
        let arg = strip_list_flags(arg);
        let vpath = Vfs::virtual_join(&self.cwd, &arg);
        let vfs = Vfs::new(user.home.clone());
        let dir = vfs.real(&vpath);
        let listing = match build_listing(&dir, long).await {
            Ok(l) => l,
            Err(_) => return self.reply(550, "Directory unavailable.").await,
        };
        self.reply(150, "Here comes the directory listing.").await?;
        match self.open_data().await {
            Ok(mut stream) => {
                let _ = stream.write_all(listing.as_bytes()).await;
                let _ = stream.shutdown().await;
                self.reply(226, "Directory send OK.").await
            }
            Err(_) => self.reply(425, "Can't open data connection.").await,
        }
    }

    async fn cmd_mlsd(&mut self, arg: &str) -> io::Result<()> {
        let user = match self.require_user() {
            Some(u) => u,
            None => return self.reply(530, "Please login with USER and PASS.").await,
        };
        let vpath = Vfs::virtual_join(&self.cwd, arg);
        let vfs = Vfs::new(user.home.clone());
        let dir = vfs.real(&vpath);
        let listing = match build_mlsd(&dir).await {
            Ok(l) => l,
            Err(_) => return self.reply(550, "Directory unavailable.").await,
        };
        self.reply(150, "Here comes the directory listing.").await?;
        match self.open_data().await {
            Ok(mut stream) => {
                let _ = stream.write_all(listing.as_bytes()).await;
                let _ = stream.shutdown().await;
                self.reply(226, "Directory send OK.").await
            }
            Err(_) => self.reply(425, "Can't open data connection.").await,
        }
    }

    // --- transfers ---------------------------------------------------------

    async fn cmd_retr(&mut self, arg: &str) -> io::Result<()> {
        let user = match self.require_user() {
            Some(u) => u,
            None => return self.reply(530, "Please login with USER and PASS.").await,
        };
        if !user.can_read {
            return self.reply(550, "Read not permitted.").await;
        }
        let vpath = Vfs::virtual_join(&self.cwd, arg);
        let vfs = Vfs::new(user.home.clone());
        let real = vfs.real(&vpath);
        let mut file = match tokio::fs::File::open(&real).await {
            Ok(f) => f,
            Err(_) => return self.reply(550, "File not found.").await,
        };
        let offset = mem::take(&mut self.rest);
        if offset > 0 {
            let _ = file.seek(io::SeekFrom::Start(offset)).await;
        }
        self.reply(150, "Opening data connection.").await?;
        let mut stream = match self.open_data().await {
            Ok(s) => s,
            Err(_) => return self.reply(425, "Can't open data connection.").await,
        };
        let result = tokio::io::copy(&mut file, &mut stream).await;
        let _ = stream.shutdown().await;
        match result {
            Ok(n) => {
                self.audit(&user, "RETR", &vpath, n, "ok");
                self.reply(226, "Transfer complete.").await
            }
            Err(_) => self.reply(426, "Transfer aborted.").await,
        }
    }

    async fn cmd_stor(&mut self, arg: &str, append: bool) -> io::Result<()> {
        let user = match self.require_user() {
            Some(u) => u,
            None => return self.reply(530, "Please login with USER and PASS.").await,
        };
        if !user.can_write {
            return self.reply(550, "Write not permitted.").await;
        }
        if user.quota_bytes > 0 && user.used_bytes >= user.quota_bytes {
            return self.reply(552, "Quota exceeded.").await;
        }
        let vpath = Vfs::virtual_join(&self.cwd, arg);
        let vfs = Vfs::new(user.home.clone());
        let real = vfs.real(&vpath);
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create(true);
        if append {
            opts.append(true);
        } else {
            opts.truncate(true);
        }
        let mut file = match opts.open(&real).await {
            Ok(f) => f,
            Err(_) => return self.reply(550, "Cannot create file.").await,
        };
        self.reply(150, "Opening data connection.").await?;
        let mut stream = match self.open_data().await {
            Ok(s) => s,
            Err(_) => return self.reply(425, "Can't open data connection.").await,
        };
        let result = tokio::io::copy(&mut stream, &mut file).await;
        match result {
            Ok(n) => {
                self.store.add_used(&user.username, n as i64);
                self.audit(&user, "STOR", &vpath, n, "ok");
                self.reply(226, "Transfer complete.").await
            }
            Err(_) => self.reply(426, "Transfer aborted.").await,
        }
    }

    // --- file operations ---------------------------------------------------

    async fn cmd_dele(&mut self, arg: &str) -> io::Result<()> {
        let user = match self.require_user() {
            Some(u) => u,
            None => return self.reply(530, "Please login with USER and PASS.").await,
        };
        if !user.can_delete {
            return self.reply(550, "Delete not permitted.").await;
        }
        let vfs = Vfs::new(user.home.clone());
        let real = vfs.real(&Vfs::virtual_join(&self.cwd, arg));
        match tokio::fs::remove_file(&real).await {
            Ok(_) => self.reply(250, "File deleted.").await,
            Err(_) => self.reply(550, "Delete failed.").await,
        }
    }

    async fn cmd_mkd(&mut self, arg: &str) -> io::Result<()> {
        let user = match self.require_user() {
            Some(u) => u,
            None => return self.reply(530, "Please login with USER and PASS.").await,
        };
        if !user.can_write {
            return self.reply(550, "Write not permitted.").await;
        }
        let vpath = Vfs::virtual_join(&self.cwd, arg);
        let vfs = Vfs::new(user.home.clone());
        match tokio::fs::create_dir(vfs.real(&vpath)).await {
            Ok(_) => self.reply(257, &format!("\"{vpath}\" created.")).await,
            Err(_) => self.reply(550, "Create directory failed.").await,
        }
    }

    async fn cmd_rmd(&mut self, arg: &str) -> io::Result<()> {
        let user = match self.require_user() {
            Some(u) => u,
            None => return self.reply(530, "Please login with USER and PASS.").await,
        };
        if !user.can_delete {
            return self.reply(550, "Delete not permitted.").await;
        }
        let vfs = Vfs::new(user.home.clone());
        let real = vfs.real(&Vfs::virtual_join(&self.cwd, arg));
        match tokio::fs::remove_dir(&real).await {
            Ok(_) => self.reply(250, "Directory removed.").await,
            Err(_) => self.reply(550, "Remove directory failed.").await,
        }
    }

    async fn cmd_rnfr(&mut self, arg: &str) -> io::Result<()> {
        let user = match self.require_user() {
            Some(u) => u,
            None => return self.reply(530, "Please login with USER and PASS.").await,
        };
        let vpath = Vfs::virtual_join(&self.cwd, arg);
        let vfs = Vfs::new(user.home.clone());
        if vfs.real(&vpath).exists() {
            self.rename_from = Some(vpath);
            self.reply(350, "Ready for RNTO.").await
        } else {
            self.reply(550, "File not found.").await
        }
    }

    async fn cmd_rnto(&mut self, arg: &str) -> io::Result<()> {
        let user = match self.require_user() {
            Some(u) => u,
            None => return self.reply(530, "Please login with USER and PASS.").await,
        };
        if !user.can_write {
            return self.reply(550, "Write not permitted.").await;
        }
        let from = match self.rename_from.take() {
            Some(f) => f,
            None => return self.reply(503, "RNFR required first.").await,
        };
        let vfs = Vfs::new(user.home.clone());
        let to = Vfs::virtual_join(&self.cwd, arg);
        match tokio::fs::rename(vfs.real(&from), vfs.real(&to)).await {
            Ok(_) => self.reply(250, "Rename successful.").await,
            Err(_) => self.reply(550, "Rename failed.").await,
        }
    }

    async fn cmd_size(&mut self, arg: &str) -> io::Result<()> {
        let user = match self.require_user() {
            Some(u) => u,
            None => return self.reply(530, "Please login with USER and PASS.").await,
        };
        let vfs = Vfs::new(user.home.clone());
        let real = vfs.real(&Vfs::virtual_join(&self.cwd, arg));
        match tokio::fs::metadata(&real).await {
            Ok(m) if m.is_file() => self.reply(213, &m.len().to_string()).await,
            _ => self.reply(550, "Could not get file size.").await,
        }
    }

    async fn cmd_mdtm(&mut self, arg: &str) -> io::Result<()> {
        let user = match self.require_user() {
            Some(u) => u,
            None => return self.reply(530, "Please login with USER and PASS.").await,
        };
        let vfs = Vfs::new(user.home.clone());
        let real = vfs.real(&Vfs::virtual_join(&self.cwd, arg));
        match tokio::fs::metadata(&real).await {
            Ok(m) => {
                let t: DateTime<Utc> = m.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH).into();
                self.reply(213, &t.format("%Y%m%d%H%M%S").to_string()).await
            }
            Err(_) => self.reply(550, "Could not get modification time.").await,
        }
    }

    async fn cmd_rest(&mut self, arg: &str) -> io::Result<()> {
        match arg.trim().parse::<u64>() {
            Ok(n) => {
                self.rest = n;
                self.reply(350, &format!("Restarting at {n}. Send STORE or RETRIEVE.")).await
            }
            Err(_) => self.reply(501, "Bad REST offset.").await,
        }
    }

    fn audit(&self, user: &User, action: &str, path: &str, bytes: u64, status: &str) {
        self.store.log_transfer(Transfer {
            user: user.username.clone(),
            action: action.to_string(),
            path: path.to_string(),
            bytes,
            status: status.to_string(),
            ip: self.client_ip.to_string(),
            at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        });
        self.log.info("ftp", format!("{action} {path} {bytes}b {status}"));
    }
}

// --- listing helpers -------------------------------------------------------

fn strip_list_flags(arg: &str) -> String {
    arg.split_whitespace()
        .filter(|tok| !tok.starts_with('-'))
        .collect::<Vec<_>>()
        .join(" ")
}

async fn build_listing(dir: &std::path::Path, long: bool) -> io::Result<String> {
    let mut entries = tokio::fs::read_dir(dir).await?;
    let mut out = String::new();
    while let Some(entry) = entries.next_entry().await? {
        let name = entry.file_name().to_string_lossy().to_string();
        if !long {
            out.push_str(&name);
            out.push_str("\r\n");
            continue;
        }
        let meta = match entry.metadata().await {
            Ok(m) => m,
            Err(_) => continue,
        };
        let is_dir = meta.is_dir();
        let perms = if is_dir { "drwxr-xr-x" } else { "-rw-r--r--" };
        let dt: DateTime<Local> = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH).into();
        let date = dt.format("%b %e %H:%M");
        out.push_str(&format!(
            "{perms} 1 owner group {:>12} {date} {name}\r\n",
            meta.len()
        ));
    }
    Ok(out)
}

async fn build_mlsd(dir: &std::path::Path) -> io::Result<String> {
    let mut entries = tokio::fs::read_dir(dir).await?;
    let mut out = String::new();
    while let Some(entry) = entries.next_entry().await? {
        let name = entry.file_name().to_string_lossy().to_string();
        let meta = match entry.metadata().await {
            Ok(m) => m,
            Err(_) => continue,
        };
        let t: DateTime<Utc> = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH).into();
        let modify = t.format("%Y%m%d%H%M%S");
        if meta.is_dir() {
            out.push_str(&format!("type=dir;modify={modify}; {name}\r\n"));
        } else {
            out.push_str(&format!("type=file;size={};modify={modify}; {name}\r\n", meta.len()));
        }
    }
    Ok(out)
}
