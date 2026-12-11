use parking_lot::Mutex;
use serde::Serialize;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Serialize)]
struct AuditRecord<'a> {
    ts: String,
    event: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lane: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
}

pub struct AuditLogger {
    path: Option<PathBuf>,
    writer: Mutex<Option<BufWriter<File>>>,
}

impl AuditLogger {
    pub fn open(explicit: Option<&Path>) -> Self {
        let log_path = explicit.map(PathBuf::from).or_else(default_log_path);
        let writer = log_path.as_ref().and_then(|p| {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
                .ok()
                .map(BufWriter::new)
        });
        Self {
            path: if writer.is_some() { log_path } else { None },
            writer: Mutex::new(writer),
        }
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn log(
        &self,
        event: &str,
        path: Option<&str>,
        lane: Option<&str>,
        bytes: Option<u64>,
        detail: Option<&str>,
    ) {
        let mut guard = self.writer.lock();
        let Some(w) = guard.as_mut() else {
            return;
        };
        let rec = AuditRecord {
            ts: chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%.3f").to_string(),
            event,
            path,
            lane,
            bytes,
            detail,
        };
        if let Ok(line) = serde_json::to_string(&rec) {
            let _ = writeln!(w, "{}", line);
        }
    }

    pub fn flush(&self) {
        let mut guard = self.writer.lock();
        if let Some(w) = guard.as_mut() {
            let _ = w.flush();
        }
    }
}

fn default_log_path() -> Option<PathBuf> {
    let base = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)?;
    let ts = chrono::Local::now().format("%Y%m%d-%H%M%S");
    Some(base.join(".carve").join("logs").join(format!("carve-{}.jsonl", ts)))
}
