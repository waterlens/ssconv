use crate::profiles::create_private_file;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

/// Default maximum cache size: 128 MiB.
pub const DEFAULT_MAX_CACHE_BYTES: u64 = 128 * 1024 * 1024;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// File-based cache with TTL, size-limit, atomic writes, and concurrency safety.
pub struct FileCache {
    dir: PathBuf,
    default_ttl: Duration,
    max_size_bytes: u64,
    lock: Mutex<()>,
}

/// A cached entry with metadata.
pub struct CacheEntry {
    pub content: String,
    pub cached_at: SystemTime,
}

impl FileCache {
    pub fn new(dir: PathBuf, default_ttl: Duration, max_size_bytes: u64) -> std::io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self {
            dir,
            default_ttl,
            max_size_bytes,
            lock: Mutex::new(()),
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
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.cache_path(url);
        let meta_path = self.meta_path(url);

        let content = std::fs::read_to_string(&path).ok()?;
        let meta = std::fs::read_to_string(&meta_path).ok()?;
        let cached_at = parse_meta_time(&meta)?;

        let entry = CacheEntry { content, cached_at };

        // Check TTL
        if let Ok(elapsed) = entry.cached_at.elapsed()
            && elapsed > self.default_ttl
        {
            return None; // expired
        }

        Some(entry)
    }

    /// Get cached content even if expired (for fallback).
    pub fn get_stale(&self, url: &str) -> Option<CacheEntry> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.cache_path(url);
        let meta_path = self.meta_path(url);

        let content = std::fs::read_to_string(&path).ok()?;
        let meta = std::fs::read_to_string(&meta_path).ok()?;
        let cached_at = parse_meta_time(&meta)?;

        Some(CacheEntry { content, cached_at })
    }

    /// Store content in cache atomically, evicting oldest entries if the size
    /// limit would be exceeded.
    pub fn set(&self, url: &str, content: &str) -> std::io::Result<()> {
        let new_entry_bytes = content.len() as u64;

        // If this single entry exceeds the entire budget, skip caching.
        if new_entry_bytes > self.max_size_bytes {
            return Ok(());
        }

        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());

        let path = self.cache_path(url);
        let meta_path = self.meta_path(url);

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        // Evict oldest entries (excluding the target path being overwritten)
        // until there is room for the new content.
        self.evict_to_fit(new_entry_bytes, &path)?;

        // Write .dat atomically first, then .meta atomically so readers never
        // observe a metadata file pointing to missing or truncated data.
        atomic_write(&self.dir, &path, content.as_bytes())?;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // Without the URL, which can contain a token.
        let meta = format!("cached_at={now}\n");
        atomic_write(&self.dir, &meta_path, meta.as_bytes())?;
        Ok(())
    }

    /// Evict oldest entries until `needed` bytes fit within the max_size_bytes
    /// budget, accounting for replacing `target_dat_path` if it already exists.
    fn evict_to_fit(&self, needed: u64, target_dat_path: &Path) -> std::io::Result<()> {
        let (mut total, mut entries) = self.enumerate_entries();

        // Exclude the entry we are about to overwrite from both total and eviction candidates.
        if let Some(pos) = entries.iter().position(|e| e.dat_path == target_dat_path) {
            total = total.saturating_sub(entries[pos].size);
            entries.remove(pos);
        }

        // Already fits?
        if total + needed <= self.max_size_bytes {
            return Ok(());
        }

        // Sort by cached_at ascending (oldest first).
        entries.sort_by_key(|e| e.cached_at_secs);

        for entry in &entries {
            if total + needed <= self.max_size_bytes {
                break;
            }
            // Remove data + meta files.
            let _ = std::fs::remove_file(&entry.dat_path);
            let _ = std::fs::remove_file(&entry.meta_path);
            total = total.saturating_sub(entry.size);
        }
        Ok(())
    }

    /// List all .dat entries with their size and cached_at timestamp.
    fn enumerate_entries(&self) -> (u64, Vec<CacheFileEntry>) {
        let mut total = 0u64;
        let mut entries = Vec::new();
        let Ok(dir) = std::fs::read_dir(&self.dir) else {
            return (0, entries);
        };
        for de in dir.flatten() {
            let path = de.path();
            if path.extension().is_some_and(|ext| ext == "dat") {
                let size = de.metadata().map(|m| m.len()).unwrap_or(0);
                total += size;

                let stem = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_string();
                let meta_path = self.dir.join(format!("{stem}.meta"));
                let cached_at_secs = std::fs::read_to_string(&meta_path)
                    .ok()
                    .and_then(|m| parse_meta_secs(&m))
                    .unwrap_or(0);

                entries.push(CacheFileEntry {
                    dat_path: path,
                    meta_path,
                    size,
                    cached_at_secs,
                });
            }
        }
        (total, entries)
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

struct CacheFileEntry {
    dat_path: PathBuf,
    meta_path: PathBuf,
    size: u64,
    cached_at_secs: u64,
}

fn atomic_write(dir: &Path, dest: &Path, data: &[u8]) -> std::io::Result<()> {
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(".tmp-{}-{seq}", std::process::id()));
    // In a container, an earlier process can have had the same ID and left this file.
    let _ = std::fs::remove_file(&tmp);
    if let Err(e) = create_private_file(&tmp).and_then(|mut file| file.write_all(data)) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&tmp, dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn url_hash(url: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(url.as_bytes());
    hex::encode(hasher.finalize())[..32].to_string()
}

fn parse_meta_time(meta: &str) -> Option<SystemTime> {
    let secs = parse_meta_secs(meta)?;
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
}

fn parse_meta_secs(meta: &str) -> Option<u64> {
    for line in meta.lines() {
        if let Some(val) = line.strip_prefix("cached_at=") {
            return val.parse().ok();
        }
    }
    None
}

/// Return cache entry count and total bytes of .dat files.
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

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_cache(max_bytes: u64) -> (FileCache, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let cache = FileCache::new(
            tmp.path().to_path_buf(),
            Duration::from_secs(3600),
            max_bytes,
        )
        .unwrap();
        (cache, tmp)
    }

    #[test]
    fn test_cache_basic_set_get() {
        let (cache, _tmp) = temp_cache(DEFAULT_MAX_CACHE_BYTES);
        cache.set("http://example.com/a", "content-a").unwrap();
        let entry = cache.get("http://example.com/a").unwrap();
        assert_eq!(entry.content, "content-a");
    }

    #[test]
    fn test_cache_size_limit_evicts_oldest() {
        // 100-byte budget
        let (cache, _tmp) = temp_cache(100);

        // Write 3 entries, ~40 bytes each, with different timestamps.
        // We fake different timestamps by writing manually.
        let content = "x".repeat(40);
        cache.set("http://a", &content).unwrap();
        // Manually backdate entry "a" to be oldest.
        let meta_a = cache.meta_path("http://a");
        std::fs::write(&meta_a, "cached_at=1000\nurl=http://a\n").unwrap();

        cache.set("http://b", &content).unwrap();
        let meta_b = cache.meta_path("http://b");
        std::fs::write(&meta_b, "cached_at=2000\nurl=http://b\n").unwrap();

        // Budget is 100, we have ~80 bytes. Adding another 40 would be 120 > 100,
        // so "a" (oldest) should be evicted.
        cache.set("http://c", &content).unwrap();

        // "a" should be gone
        assert!(cache.get_stale("http://a").is_none());
        // "b" and "c" should still exist
        assert!(cache.get_stale("http://b").is_some());
        assert!(cache.get_stale("http://c").is_some());
    }

    #[test]
    fn test_cache_files_are_private_and_do_not_name_the_url() {
        let (cache, tmp) = temp_cache(1000);
        let leftover = (0..1000).map(|seq| format!(".tmp-{}-{seq}", std::process::id()));
        for name in leftover {
            std::fs::write(tmp.path().join(name), "left over").unwrap();
        }
        let url = "http://user:secret@example.com/a?k=secret";
        cache.set(url, "content").unwrap();
        assert_eq!(cache.get(url).unwrap().content, "content");
        for path in [cache.cache_path(url), cache.meta_path(url)] {
            assert!(!std::fs::read_to_string(&path).unwrap().contains("secret"));
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }

        // Files of earlier versions have the URL as a second line.
        let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH);
        let old = format!("cached_at={}\nurl={url}\n", now.unwrap().as_secs());
        std::fs::write(cache.meta_path(url), old).unwrap();
        assert_eq!(cache.get(url).unwrap().content, "content");
    }

    #[test]
    fn test_cache_entry_too_large_for_budget() {
        let (cache, _tmp) = temp_cache(10);
        // Entry is larger than entire budget — should silently skip.
        cache.set("http://huge", &"x".repeat(20)).unwrap();
        assert!(cache.get("http://huge").is_none());
    }

    #[test]
    fn test_cache_overwrite_does_not_over_evict_and_leaves_no_tmp_files() {
        let (cache, tmp) = temp_cache(100);
        let content = "a".repeat(45);
        cache.set("http://a", &content).unwrap();
        cache.set("http://b", &content).unwrap();
        // Overwriting "a" with the same size should keep both "a" and "b" (total 90 <= 100)
        cache.set("http://a", &"z".repeat(45)).unwrap();
        assert_eq!(cache.get("http://a").unwrap().content, "z".repeat(45));
        assert_eq!(cache.get("http://b").unwrap().content, content);

        for entry in std::fs::read_dir(tmp.path()).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(!name.contains(".tmp-"), "stray temp file left: {name}");
        }
    }

    #[test]
    fn test_cache_concurrent_writes_and_reads() {
        use std::sync::Arc;
        let (cache, _tmp) = temp_cache(1024 * 1024);
        let cache = Arc::new(cache);
        let mut handles = Vec::new();
        for t in 0..8 {
            let c = Arc::clone(&cache);
            handles.push(std::thread::spawn(move || {
                for i in 0..25 {
                    let key = format!("http://example.com/key-{}", i % 5);
                    let val = format!("thread-{t}-iter-{i}-{}", "x".repeat(64));
                    c.set(&key, &val).unwrap();
                    let got = c.get(&key).unwrap();
                    assert!(got.content.starts_with("thread-"));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
    }
}
