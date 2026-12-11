use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BaselineEntry {
    pub size: u64,
    pub mtime_ns: i64,
    pub src_change_time: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BaselineCache {
    pub version: u32,
    pub src: String,
    pub dst: String,
    pub entries: HashMap<String, BaselineEntry>,
}

impl BaselineCache {
    pub const CURRENT_VERSION: u32 = 1;

    pub fn new(src: &Path, dst: &Path) -> Self {
        Self {
            version: Self::CURRENT_VERSION,
            src: crate::util::display_path(src),
            dst: crate::util::display_path(dst),
            entries: HashMap::new(),
        }
    }

    pub fn state_file_path(src: &Path, dst: &Path, override_dir: Option<&Path>) -> Option<PathBuf> {
        let base_dir = if let Some(dir) = override_dir {
            dir.to_path_buf()
        } else {
            let home = std::env::var_os("USERPROFILE")
                .or_else(|| std::env::var_os("HOME"))
                .map(PathBuf::from)?;
            home.join(".carve").join("state")
        };

        let mut hasher = blake3::Hasher::new();
        hasher.update(crate::util::display_path(src).to_lowercase().as_bytes());
        hasher.update(b"\0->\0");
        hasher.update(crate::util::display_path(dst).to_lowercase().as_bytes());
        let hex = hasher.finalize().to_hex();
        Some(base_dir.join(format!("pair-{}.json", &hex[..24])))
    }

    pub fn load(src: &Path, dst: &Path, override_dir: Option<&Path>) -> Self {
        let Some(path) = Self::state_file_path(src, dst, override_dir) else {
            return Self::new(src, dst);
        };
        let Ok(bytes) = std::fs::read(&path) else {
            return Self::new(src, dst);
        };
        match serde_json::from_slice::<Self>(&bytes) {
            Ok(cache) if cache.version == Self::CURRENT_VERSION => cache,
            _ => Self::new(src, dst),
        }
    }

    /// Atomically write the baseline cache (temp file + rename so a crash never corrupts state).
    pub fn save(&self, src: &Path, dst: &Path, override_dir: Option<&Path>) -> std::io::Result<()> {
        let Some(path) = Self::state_file_path(src, dst, override_dir) else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let bytes = serde_json::to_vec(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        std::fs::write(&tmp, bytes)?;
        #[cfg(windows)]
        {
            let _ = std::fs::remove_file(&path);
        }
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }
}
