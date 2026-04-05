use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// File-based cache with TTL support.
pub struct FileCache {
    dir: PathBuf,
    default_ttl: Duration,
}

/// A cached entry with metadata.
pub struct CacheEntry {
    pub content: String,
    pub cached_at: SystemTime,
}

impl FileCache {
    pub fn new(dir: PathBuf, default_ttl: Duration) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            default_ttl,
        })
    }

    /// Default cache directory: ~/.cache/ssconv/
    pub fn default_dir() -> PathBuf {
        let home = std::env::var("HOME")
            .or_else(|_| std::env::var("USERPROFILE"))
            .unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".cache").join("ssconv")
    }

    /// Get cached content if it exists and is not expired.
    pub fn get(&self, url: &str) -> Option<CacheEntry> {
        let path = self.cache_path(url);
        let meta_path = self.meta_path(url);

        let content = std::fs::read_to_string(&path).ok()?;
        let meta = std::fs::read_to_string(&meta_path).ok()?;
        let cached_at = parse_meta_time(&meta)?;

        let entry = CacheEntry {
            content,
            cached_at,
        };

        // Check TTL
        if let Ok(elapsed) = entry.cached_at.elapsed() {
            if elapsed > self.default_ttl {
                return None; // expired
            }
        }

        Some(entry)
    }

    /// Get cached content even if expired (for fallback).
    pub fn get_stale(&self, url: &str) -> Option<CacheEntry> {
        let path = self.cache_path(url);
        let meta_path = self.meta_path(url);

        let content = std::fs::read_to_string(&path).ok()?;
        let meta = std::fs::read_to_string(&meta_path).ok()?;
        let cached_at = parse_meta_time(&meta)?;

        Some(CacheEntry {
            content,
            cached_at,
        })
    }

    /// Store content in cache.
    pub fn set(&self, url: &str, content: &str) -> std::io::Result<()> {
        let path = self.cache_path(url);
        let meta_path = self.meta_path(url);

        // Ensure parent directory exists
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        std::fs::write(&path, content)?;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let meta = format!("cached_at={now}\nurl={url}\n");
        std::fs::write(&meta_path, meta)?;
        Ok(())
    }

    fn cache_path(&self, url: &str) -> PathBuf {
        let hash = url_hash(url);
        self.dir.join(format!("{hash}.dat"))
    }

    fn meta_path(&self, url: &str) -> PathBuf {
        let hash = url_hash(url);
        self.dir.join(format!("{hash}.meta"))
    }
}

fn url_hash(url: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    hex::encode(hasher.finalize())[..16].to_string()
}

fn parse_meta_time(meta: &str) -> Option<SystemTime> {
    for line in meta.lines() {
        if let Some(val) = line.strip_prefix("cached_at=") {
            let secs: u64 = val.parse().ok()?;
            return Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs));
        }
    }
    None
}

/// Return whether the cache directory has any entries
pub fn cache_stats(dir: &Path) -> (usize, u64) {
    let mut count = 0usize;
    let mut total_bytes = 0u64;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            if entry.path().extension().is_some_and(|ext| ext == "dat") {
                count += 1;
                total_bytes += entry.metadata().map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    (count, total_bytes)
}
