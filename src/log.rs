//! Tiny structured logger: prints to stderr and keeps the most recent entries
//! in a ring buffer for the web log monitor (P4).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Entry {
    pub time: String,
    pub level: String,
    pub src: String,
    pub msg: String,
}

#[derive(Clone)]
pub struct Logger {
    ring: Arc<Mutex<VecDeque<Entry>>>,
    cap: usize,
}

impl Logger {
    pub fn new(cap: usize) -> Logger {
        Logger {
            ring: Arc::new(Mutex::new(VecDeque::with_capacity(cap))),
            cap,
        }
    }

    pub fn log(&self, level: &str, src: &str, msg: impl Into<String>) {
        let msg = msg.into();
        let time = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        eprintln!("{time} [{level:>5}] [{src}] {msg}");
        let mut ring = self.ring.lock().unwrap();
        if ring.len() == self.cap {
            ring.pop_front();
        }
        ring.push_back(Entry {
            time,
            level: level.to_string(),
            src: src.to_string(),
            msg,
        });
    }

    pub fn info(&self, src: &str, msg: impl Into<String>) {
        self.log("INFO", src, msg);
    }
    pub fn warn(&self, src: &str, msg: impl Into<String>) {
        self.log("WARN", src, msg);
    }
    pub fn error(&self, src: &str, msg: impl Into<String>) {
        self.log("ERROR", src, msg);
    }

    pub fn recent(&self) -> Vec<Entry> {
        self.ring.lock().unwrap().iter().cloned().collect()
    }
}
