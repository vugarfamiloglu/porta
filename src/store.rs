//! Virtual-user store (independent of OS accounts) plus a transfer log,
//! persisted as JSON. A small, pure-Rust storage layer with no C dependency.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use serde::{Deserialize, Serialize};

use crate::auth;

fn yes() -> bool {
    true
}

/// A virtual FTP user with its own home directory and permissions.
#[derive(Serialize, Deserialize, Clone)]
pub struct User {
    pub username: String,
    pub password_hash: String,
    /// Real filesystem path used as this user's jail root ("/").
    pub home: String,
    #[serde(default = "yes")]
    pub can_read: bool,
    #[serde(default = "yes")]
    pub can_write: bool,
    #[serde(default = "yes")]
    pub can_delete: bool,
    #[serde(default = "yes")]
    pub can_list: bool,
    #[serde(default)]
    pub quota_bytes: u64,
    #[serde(default)]
    pub used_bytes: u64,
    #[serde(default)]
    pub is_anonymous: bool,
    #[serde(default = "yes")]
    pub active: bool,
}

/// One recorded transfer / file operation (for the admin log).
#[derive(Serialize, Deserialize, Clone)]
pub struct Transfer {
    pub user: String,
    pub action: String,
    pub path: String,
    pub bytes: u64,
    pub status: String,
    pub ip: String,
    pub at: String,
}

pub struct Store {
    path: PathBuf,
    users: RwLock<HashMap<String, User>>,
    transfers: Mutex<Vec<Transfer>>,
}

impl Store {
    pub fn open(data_dir: &str) -> std::io::Result<Arc<Store>> {
        std::fs::create_dir_all(data_dir)?;
        let path = Path::new(data_dir).join("users.json");
        let users = if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            let list: Vec<User> = serde_json::from_str(&raw).unwrap_or_default();
            list.into_iter().map(|u| (u.username.clone(), u)).collect()
        } else {
            HashMap::new()
        };
        Ok(Arc::new(Store {
            path,
            users: RwLock::new(users),
            transfers: Mutex::new(Vec::new()),
        }))
    }

    fn persist(&self) {
        let list: Vec<User> = self.users.read().unwrap().values().cloned().collect();
        if let Ok(json) = serde_json::to_string_pretty(&list) {
            let _ = std::fs::write(&self.path, json);
        }
    }

    pub fn get_user(&self, username: &str) -> Option<User> {
        self.users.read().unwrap().get(username).cloned()
    }

    pub fn authenticate(&self, username: &str, password: &str) -> Option<User> {
        let user = self.get_user(username)?;
        if user.active && auth::verify(&user.password_hash, password) {
            Some(user)
        } else {
            None
        }
    }

    pub fn create_user(&self, mut user: User, password: &str) -> Result<(), String> {
        user.password_hash = auth::hash_password(password)?;
        self.users
            .write()
            .unwrap()
            .insert(user.username.clone(), user);
        self.persist();
        Ok(())
    }

    pub fn set_password(&self, username: &str, password: &str) -> Result<(), String> {
        let hash = auth::hash_password(password)?;
        {
            let mut w = self.users.write().unwrap();
            let user = w.get_mut(username).ok_or("user not found")?;
            user.password_hash = hash;
        }
        self.persist();
        Ok(())
    }

    pub fn list_users(&self) -> Vec<User> {
        self.users.read().unwrap().values().cloned().collect()
    }

    pub fn add_used(&self, username: &str, delta: i64) {
        {
            let mut w = self.users.write().unwrap();
            if let Some(user) = w.get_mut(username) {
                user.used_bytes = (user.used_bytes as i64 + delta).max(0) as u64;
            }
        }
        self.persist();
    }

    pub fn log_transfer(&self, t: Transfer) {
        let mut v = self.transfers.lock().unwrap();
        if v.len() >= 1000 {
            v.remove(0);
        }
        v.push(t);
    }

    pub fn transfers(&self) -> Vec<Transfer> {
        self.transfers.lock().unwrap().clone()
    }
}
