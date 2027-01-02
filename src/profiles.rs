//! Hosted short links: one JSON file per stored conversion request.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, SystemTime};
use subtle::ConstantTimeEq;

/// Default limit of stored links.
pub const DEFAULT_MAX_PROFILES: usize = 1000;

/// 32 characters, so five random bits pick one without bias.
const ID_ALPHABET: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
const ID_LEN: usize = 16;
const TOKEN_BYTES: usize = 32;

/// Version of the file layout.
const FORMAT: u32 = 1;

/// A temporary file this old is not being written any more, by whichever server.
const LEFTOVER_AGE: Duration = Duration::from_secs(60 * 60);

/// One stored link, as it is on disk.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    format: u32,
    token_sha256: String,
    pub created_at: u64,
    pub updated_at: u64,
    /// As the client sent it, so that later defaults apply to what it left out
    pub request: Value,
}

#[derive(Debug)]
pub enum StoreError {
    NotFound,
    WrongToken,
    Full,
    Damaged,
    /// The request could be written, but not read back
    Unreadable,
    Io(std::io::Error),
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        StoreError::Io(e)
    }
}

/// All methods block on file work; async callers use `spawn_blocking`.
pub struct ProfileStore {
    dir: PathBuf,
    max_profiles: usize,
    /// Held by everything that writes. Readers need no lock: files appear and change by rename.
    write_lock: Mutex<()>,
}

impl ProfileStore {
    /// Create the directory if needed, check that it is writable, remove what interrupted
    /// writes left behind, and set damaged files aside.
    pub fn open(dir: PathBuf, max_profiles: usize) -> std::io::Result<Self> {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(&dir)?;

        let store = Self {
            dir,
            max_profiles,
            write_lock: Mutex::new(()),
        };
        let probe = store.temp_path()?;
        write_new_file(&probe, b"")?;
        std::fs::remove_file(&probe)?;
        store.clean_up()?;
        Ok(store)
    }

    /// A file that cannot be removed or renamed stays; that is no reason not to start.
    fn clean_up(&self) -> std::io::Result<()> {
        let mut damaged = 0;
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let path = entry.path();
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) {
                continue;
            }
            if is_temp_name(name) {
                let modified = entry.metadata().and_then(|meta| meta.modified());
                let age = modified.ok().and_then(|time| time.elapsed().ok());
                if age.is_some_and(|age| age > LEFTOVER_AGE) {
                    let _ = std::fs::remove_file(&path);
                }
            } else if name.strip_suffix(".json").is_some_and(is_id)
                && std::fs::read(&path).is_ok_and(|content| is_damaged(&content))
                && set_aside(&path).is_ok()
            {
                damaged += 1;
            }
        }
        if damaged > 0 {
            tracing::warn!(
                "{damaged} damaged short link file(s) in {} renamed to *.json.damaged",
                self.dir.display()
            );
        }
        Ok(())
    }

    /// Where links are stored without `--profile-dir`.
    pub fn default_dir() -> Option<PathBuf> {
        default_dir_from(|name| std::env::var(name).ok())
    }

    /// Store a new link; returns its ID and edit token.
    pub fn create(&self, request: Value) -> Result<(String, String), StoreError> {
        let _guard = self.lock();
        if self.count()? >= self.max_profiles {
            return Err(StoreError::Full);
        }
        let mut id = random_id()?;
        while self.path(&id).try_exists()? {
            id = random_id()?;
        }
        let token = random_token()?;
        let now = unix_now();
        let profile = Profile {
            format: FORMAT,
            token_sha256: hash_token(&token),
            created_at: now,
            updated_at: now,
            request,
        };
        self.write(&id, &profile)?;
        Ok((id, token))
    }

    pub fn read(&self, id: &str) -> Result<Profile, StoreError> {
        if !is_id(id) {
            return Err(StoreError::NotFound);
        }
        let content = std::fs::read(self.path(id)).map_err(|e| match e.kind() {
            ErrorKind::NotFound => StoreError::NotFound,
            _ => StoreError::Io(e),
        })?;
        parse(&content).ok_or(StoreError::Damaged)
    }

    pub fn read_with_token(&self, id: &str, token: &str) -> Result<Profile, StoreError> {
        let profile = self.read(id)?;
        let given = hash_token(token);
        if bool::from(given.as_bytes().ct_eq(profile.token_sha256.as_bytes())) {
            Ok(profile)
        } else {
            Err(StoreError::WrongToken)
        }
    }

    /// Replace the stored request; returns the time of the change.
    pub fn update(&self, id: &str, token: &str, request: Value) -> Result<u64, StoreError> {
        // Checked under the lock, so that an update cannot bring a deleted link back.
        let _guard = self.lock();
        let mut profile = self.read_with_token(id, token)?;
        profile.request = request;
        profile.updated_at = unix_now();
        self.write(id, &profile)?;
        Ok(profile.updated_at)
    }

    pub fn delete(&self, id: &str, token: &str) -> Result<(), StoreError> {
        let _guard = self.lock();
        self.read_with_token(id, token)?;
        std::fs::remove_file(self.path(id))?;
        sync_dir(&self.dir);
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, ()> {
        self.write_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    /// A new name for every write, so that nothing else writes to the same file.
    fn temp_path(&self) -> std::io::Result<PathBuf> {
        Ok(self.dir.join(format!(".{}.json.tmp", random_id()?)))
    }

    fn count(&self) -> std::io::Result<usize> {
        let mut count = 0;
        for entry in std::fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let id = name.to_str().and_then(|name| name.strip_suffix(".json"));
            count += usize::from(id.is_some_and(is_id));
        }
        Ok(count)
    }

    fn write(&self, id: &str, profile: &Profile) -> Result<(), StoreError> {
        let content = serde_json::to_vec(profile).map_err(std::io::Error::from)?;
        // The file is nested one level deeper than the request, and the parser has a limit.
        if parse(&content).is_none() {
            return Err(StoreError::Unreadable);
        }
        let temp = self.temp_path()?;
        let written =
            write_new_file(&temp, &content).and_then(|()| std::fs::rename(&temp, self.path(id)));
        if written.is_err() {
            let _ = std::fs::remove_file(&temp);
        }
        written?;
        sync_dir(&self.dir);
        Ok(())
    }
}

fn default_dir_from(var: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let var = |name| var(name).filter(|value| !value.is_empty());
    // systemd joins several state directories with colons.
    if let Some(dirs) = var("STATE_DIRECTORY")
        && let Some(first) = dirs.split(':').find(|dir| !dir.is_empty())
    {
        return Some(Path::new(first).join("profiles"));
    }
    let data = match var("XDG_DATA_HOME") {
        Some(data) => PathBuf::from(data),
        None => PathBuf::from(var("HOME").or_else(|| var("USERPROFILE"))?).join(".local/share"),
    };
    Some(data.join("ssconv/profiles"))
}

fn parse(content: &[u8]) -> Option<Profile> {
    serde_json::from_slice::<Profile>(content)
        .ok()
        .filter(|profile| profile.format == FORMAT)
}

/// Whether a file is unusable for every version of ssconv, and not just from a newer one.
fn is_damaged(content: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Header {
        format: u32,
    }
    parse(content).is_none()
        && !serde_json::from_slice::<Header>(content).is_ok_and(|header| header.format > FORMAT)
}

/// Rename `<id>.json` to `<id>.json.damaged`, or `.damaged.2` and so on if that is taken.
fn set_aside(path: &Path) -> std::io::Result<()> {
    let mut target = path.with_extension("json.damaged");
    let mut number = 1;
    while target.try_exists()? {
        number += 1;
        target = path.with_extension(format!("json.damaged.{number}"));
    }
    std::fs::rename(path, target)
}

/// Create a file that only this user can read.
pub(crate) fn create_private_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)
}

fn write_new_file(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let mut file = create_private_file(path)?;
    file.write_all(content)?;
    file.sync_all()
}

/// Makes a rename or removal survive a power cut. Not every file system can do this,
/// and the change itself is already done, so a failure is not an error.
fn sync_dir(dir: &Path) {
    let _ = File::open(dir).and_then(|dir| dir.sync_all());
}

fn is_id(text: &str) -> bool {
    text.len() == ID_LEN && text.bytes().all(|b| ID_ALPHABET.contains(&b))
}

fn is_temp_name(name: &str) -> bool {
    name.strip_prefix('.')
        .and_then(|name| name.strip_suffix(".json.tmp"))
        .is_some_and(is_id)
}

fn random_id() -> std::io::Result<String> {
    let mut bytes = [0u8; ID_LEN];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    Ok(bytes
        .iter()
        .map(|b| char::from(ID_ALPHABET[usize::from(b % 32)]))
        .collect())
}

fn random_token() -> std::io::Result<String> {
    let mut bytes = [0u8; TOKEN_BYTES];
    getrandom::fill(&mut bytes).map_err(std::io::Error::other)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn hash_token(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn store(max_profiles: usize) -> (ProfileStore, tempfile::TempDir) {
        let tmp = tempfile::tempdir().unwrap();
        let store = ProfileStore::open(tmp.path().join("a/profiles"), max_profiles).unwrap();
        (store, tmp)
    }

    fn file_names(store: &ProfileStore) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&store.dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn create_read_update_delete() {
        let (store, _tmp) = store(10);
        let request = json!({"subscriptions": ["https://example.com/x"], "unknown": 1});
        let (id, token) = store.create(request.clone()).unwrap();
        assert!(is_id(&id), "{id}");
        assert_eq!(token.len(), 43);

        let profile = store.read_with_token(&id, &token).unwrap();
        assert_eq!(profile.request, request);
        assert_eq!(profile.created_at, profile.updated_at);
        let on_disk = std::fs::read_to_string(store.path(&id)).unwrap();
        assert!(!on_disk.contains(&token));

        let updated_at = store.update(&id, &token, json!({"a": 1})).unwrap();
        let updated = store.read(&id).unwrap();
        assert_eq!(updated.request, json!({"a": 1}));
        assert_eq!(updated.created_at, profile.created_at);
        assert_eq!(updated.updated_at, updated_at);
        assert_eq!(file_names(&store), [format!("{id}.json")]);

        store.delete(&id, &token).unwrap();
        assert!(matches!(store.read(&id), Err(StoreError::NotFound)));
        assert!(matches!(
            store.update(&id, &token, json!({})),
            Err(StoreError::NotFound)
        ));
        assert!(file_names(&store).is_empty());
    }

    #[test]
    fn a_wrong_token_changes_nothing() {
        let (store, _tmp) = store(10);
        let (id, token) = store.create(json!({"n": 1})).unwrap();
        let (_, other) = store.create(json!({})).unwrap();
        for wrong in ["", "x", &token[1..], &other, &hash_token(&token)] {
            for result in [
                store.read_with_token(&id, wrong).map(|_| ()),
                store.update(&id, wrong, json!({"n": 2})).map(|_| ()),
                store.delete(&id, wrong),
            ] {
                assert!(matches!(result, Err(StoreError::WrongToken)), "{result:?}");
            }
        }
        assert_eq!(store.read(&id).unwrap().request, json!({"n": 1}));
    }

    #[test]
    fn only_well_formed_ids_reach_the_file_system() {
        let (store, tmp) = store(10);
        let (id, token) = store.create(json!({})).unwrap();
        let outside = tmp.path().join("a/outside.json");
        std::fs::copy(store.path(&id), &outside).unwrap();
        for bad in [
            "",
            "..",
            "../outside",
            "%2e%2e%2foutside",
            &format!("../profiles/{id}"),
            &format!("./{id}"),
            &id.to_uppercase(),
            &format!("{id}a"),
            &id[1..],
            &format!("{}\0", &id[1..]),
            &format!("{}l", &id[1..]),
            &format!("{}é", &id[2..]),
            &"a".repeat(100_000),
        ] {
            for result in [
                store.read(bad).map(|_| ()),
                store.update(bad, &token, json!({})).map(|_| ()),
                store.delete(bad, &token),
            ] {
                assert!(matches!(result, Err(StoreError::NotFound)), "{result:?}");
            }
        }
        assert!(outside.exists() && store.read(&id).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let (store, _tmp) = store(10);
        let (id, token) = store.create(json!({})).unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&store.dir), 0o700);
        assert_eq!(mode(&store.path(&id)), 0o600);
        store.update(&id, &token, json!({"a": 1})).unwrap();
        assert_eq!(mode(&store.path(&id)), 0o600);
    }

    #[test]
    fn parallel_creation_stops_at_the_limit() {
        let (store, _tmp) = store(10);
        let (created, full) = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| (0..4).map(|_| store.create(json!({}))).collect::<Vec<_>>())
                })
                .collect();
            let results: Vec<_> = workers
                .into_iter()
                .flat_map(|worker| worker.join().unwrap())
                .collect();
            let full = results
                .iter()
                .filter(|result| matches!(result, Err(StoreError::Full)))
                .count();
            let created: Vec<_> = results.into_iter().flatten().collect();
            (created, full)
        });
        assert_eq!((created.len(), full), (10, 22));
        assert_eq!(file_names(&store).len(), 10);

        // Only creation is limited, and a deletion makes room.
        let (id, token) = &created[0];
        store.update(id, token, json!({"a": 1})).unwrap();
        store.delete(id, token).unwrap();
        store.create(json!({})).unwrap();
        assert!(matches!(store.create(json!({})), Err(StoreError::Full)));
    }

    #[test]
    fn a_limit_of_zero_keeps_existing_links() {
        let (first, _tmp) = store(1);
        let (id, token) = first.create(json!({"n": 1})).unwrap();
        let store = ProfileStore::open(first.dir.clone(), 0).unwrap();
        assert!(matches!(store.create(json!({})), Err(StoreError::Full)));
        store.update(&id, &token, json!({"n": 2})).unwrap();
        assert_eq!(store.read(&id).unwrap().request, json!({"n": 2}));
    }

    #[test]
    fn damaged_and_foreign_files_affect_nothing_else() {
        let (store, _tmp) = store(3);
        let (good, _) = store.create(json!({"n": 1})).unwrap();
        let (damaged, token) = store.create(json!({})).unwrap();
        let content = std::fs::read_to_string(store.path(&damaged)).unwrap();
        for broken in [
            "",
            &content[..content.len() / 2],
            "{}",
            &content.replace("\"format\":1", "\"format\":2"),
        ] {
            std::fs::write(store.path(&damaged), broken).unwrap();
            for result in [
                store.read(&damaged).map(|_| ()),
                store.update(&damaged, &token, json!({})).map(|_| ()),
                store.delete(&damaged, &token),
            ] {
                assert!(matches!(result, Err(StoreError::Damaged)), "{result:?}");
            }
        }

        for foreign in ["notes.txt", "README.json", ".tmp-1-2", ".hidden.json.tmp"] {
            std::fs::write(store.dir.join(foreign), "mine").unwrap();
        }
        assert_eq!(file_names(&store).len(), 2 + 4);
        assert_eq!(store.read(&good).unwrap().request, json!({"n": 1}));
        // The foreign files do not count.
        store.create(json!({})).unwrap();
        assert!(matches!(store.create(json!({})), Err(StoreError::Full)));
    }

    fn write_file(path: &Path, content: &str, age: Duration) {
        std::fs::write(path, content).unwrap();
        let file = OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(SystemTime::now() - age).unwrap();
    }

    #[test]
    fn start_removes_only_old_leftovers() {
        let (store, _tmp) = store(3);
        let old = store.temp_path().unwrap();
        let recent = store.temp_path().unwrap();
        let directory = store.temp_path().unwrap();
        write_file(&old, "half", LEFTOVER_AGE + Duration::from_secs(60));
        write_file(&recent, "half", LEFTOVER_AGE - Duration::from_secs(60));
        std::fs::create_dir(&directory).unwrap();
        ProfileStore::open(store.dir.clone(), 3).unwrap();
        assert!(!old.exists() && recent.exists() && directory.is_dir());
    }

    #[test]
    fn start_sets_damaged_files_aside() {
        let (store, _tmp) = store(3);
        let (good, _) = store.create(json!({"n": 1})).unwrap();
        let (damaged, _) = store.create(json!({})).unwrap();
        let (newer, _) = store.create(json!({})).unwrap();
        let newer_content = r#"{"format":2,"other":"layout"}"#;
        std::fs::write(store.path(&newer), newer_content).unwrap();
        let aside = store.dir.join(format!("{damaged}.json.damaged"));

        for (broken, kept) in [
            ("{", aside.clone()),
            (r#"{"format":1}"#, aside.with_extension("damaged.2")),
            ("", aside.with_extension("damaged.3")),
        ] {
            std::fs::write(store.path(&damaged), broken).unwrap();
            assert!(matches!(store.create(json!({})), Err(StoreError::Full)));
            let reopened = ProfileStore::open(store.dir.clone(), 3).unwrap();
            assert_eq!(std::fs::read_to_string(kept).unwrap(), broken);
            assert!(matches!(reopened.read(&damaged), Err(StoreError::NotFound)));
            assert_eq!(reopened.count().unwrap(), 2);
        }
        assert_eq!(std::fs::read_to_string(&aside).unwrap(), "{");
        assert_eq!(store.read(&good).unwrap().request, json!({"n": 1}));
        let content = std::fs::read_to_string(store.path(&newer)).unwrap();
        assert_eq!(content, newer_content);
        assert!(matches!(store.read(&newer), Err(StoreError::Damaged)));
    }

    #[test]
    fn a_request_that_cannot_be_read_back_is_not_stored() {
        let (store, _tmp) = store(3);
        let (id, token) = store.create(json!({"n": 1})).unwrap();
        let nested = (0..127).fold(json!(1), |inner, _| json!([inner]));
        assert!(matches!(
            store.create(nested.clone()),
            Err(StoreError::Unreadable)
        ));
        assert!(matches!(
            store.update(&id, &token, nested),
            Err(StoreError::Unreadable)
        ));
        assert_eq!(store.read(&id).unwrap().request, json!({"n": 1}));
        assert_eq!(file_names(&store), [format!("{id}.json")]);
    }

    #[test]
    fn two_servers_do_not_break_each_others_writes() {
        let (first, _tmp) = store(1);
        let (id, token) = first.create(json!({})).unwrap();
        std::thread::scope(|scope| {
            for _ in 0..3 {
                scope.spawn(|| {
                    let other = ProfileStore::open(first.dir.clone(), 1).unwrap();
                    for n in 0..30 {
                        other.update(&id, &token, json!({"n": n})).unwrap();
                    }
                });
            }
        });
        assert_eq!(file_names(&first), [format!("{id}.json")]);
    }

    #[test]
    fn readers_never_see_a_partial_file() {
        let (store, _tmp) = store(1);
        let request = |n: usize| json!({"n": n, "fill": "x".repeat(n * 2000)});
        let (id, token) = store.create(request(0)).unwrap();
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    while !done.load(std::sync::atomic::Ordering::Relaxed) {
                        let seen = store.read(&id).unwrap().request;
                        let n = seen["n"].as_u64().unwrap() as usize;
                        assert_eq!(seen, request(n));
                    }
                });
            }
            let writers: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn(|| {
                        for n in 0..30 {
                            store.update(&id, &token, request(n)).unwrap();
                        }
                    })
                })
                .collect();
            for writer in writers {
                writer.join().unwrap();
            }
            done.store(true, std::sync::atomic::Ordering::Relaxed);
        });
        assert_eq!(file_names(&store), [format!("{id}.json")]);
    }

    #[test]
    fn default_directory_follows_the_environment() {
        let dir = |vars: &[(&str, &str)]| {
            default_dir_from(|name| {
                let var = vars.iter().find(|(key, _)| *key == name);
                var.map(|(_, value)| value.to_string())
            })
            .map(|dir| dir.to_str().unwrap().to_string())
        };
        let home = ("HOME", "/home/me");
        let xdg = ("XDG_DATA_HOME", "/data");
        for (vars, expected) in [
            (
                &[("STATE_DIRECTORY", "/var/lib/ssconv"), xdg, home][..],
                Some("/var/lib/ssconv/profiles"),
            ),
            (
                &[("STATE_DIRECTORY", "/var/lib/a:/var/lib/b")],
                Some("/var/lib/a/profiles"),
            ),
            (
                &[("STATE_DIRECTORY", ""), xdg, home],
                Some("/data/ssconv/profiles"),
            ),
            (&[home], Some("/home/me/.local/share/ssconv/profiles")),
            (&[], None),
        ] {
            assert_eq!(dir(vars).as_deref(), expected, "{vars:?}");
        }
    }
}
