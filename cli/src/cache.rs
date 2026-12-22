//! Scan result caching based on directory content hashing.
//!
//! Computes a hash of all file paths and bytes in a directory.
//! If the hash matches a cached result, returns the cached scan without re-scanning.

use crate::scanner::ScanResult;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const CACHE_DIR: &str = ".sigil/cache";
const CACHE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct CacheEntry {
    version: u32,
    // A cached verdict is only valid for the scanner build that produced it:
    // new detection logic / signatures must re-scan, or upgrades silently
    // serve stale security verdicts. Entries without this field are invalid.
    #[serde(default)]
    scanner_version: String,
    // The corpus can change without the binary changing (an installed
    // `~/.sigil/corpus/`, or a dev rebuild under the same version), and a
    // verdict from an older rule set is just as stale. Entries without this
    // field are invalid.
    #[serde(default)]
    corpus_digest: String,
    directory_hash: String,
    result: ScanResult,
}

/// Compute a hash of directory contents (file paths + bytes).
pub fn compute_directory_hash(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let mut hasher = Sha256::new();
    let mut file_map: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();

    for entry in WalkDir::new(path)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
    {
        let rel_path = entry
            .path()
            .strip_prefix(path)
            .unwrap_or(entry.path())
            .to_path_buf();
        file_map.insert(rel_path, entry.path().to_path_buf());
    }

    for (relative_path, absolute_path) in &file_map {
        hasher.update(relative_path.to_string_lossy().as_bytes());
        hasher.update([0]);

        let mut file = fs::File::open(absolute_path)?;
        let mut buffer = [0_u8; 8192];
        loop {
            let read = file.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        hasher.update([0]);
    }

    Ok(hex::encode(hasher.finalize()))
}

/// Get cache directory path.
fn cache_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(CACHE_DIR)
}

/// Try to load a cached scan result for the given directory.
pub fn load_cached(path: &Path) -> Option<ScanResult> {
    load_cached_in(&cache_dir(), path)
}

fn load_cached_in(cache_path: &Path, path: &Path) -> Option<ScanResult> {
    let dir_hash = compute_directory_hash(path).ok()?;
    let cache_file = cache_path.join(format!("{}.json", &dir_hash[..16]));

    let data = fs::read_to_string(&cache_file).ok()?;
    let entry: CacheEntry = serde_json::from_str(&data).ok()?;

    if entry.version == CACHE_VERSION
        && entry.scanner_version == env!("CARGO_PKG_VERSION")
        && entry.corpus_digest == crate::corpus::compiled::corpus().digest()
        && entry.directory_hash == dir_hash
    {
        Some(entry.result)
    } else {
        None
    }
}

/// Save a scan result to cache.
pub fn save_to_cache(path: &Path, result: &ScanResult) -> Result<(), Box<dyn std::error::Error>> {
    save_to_cache_in(&cache_dir(), path, result)
}

fn save_to_cache_in(
    cache_path: &Path,
    path: &Path,
    result: &ScanResult,
) -> Result<(), Box<dyn std::error::Error>> {
    let dir_hash = compute_directory_hash(path)?;
    fs::create_dir_all(cache_path)?;

    let entry = CacheEntry {
        version: CACHE_VERSION,
        scanner_version: env!("CARGO_PKG_VERSION").to_string(),
        corpus_digest: crate::corpus::compiled::corpus().digest(),
        directory_hash: dir_hash.clone(),
        result: result.clone(),
    };

    let cache_file = cache_path.join(format!("{}.json", &dir_hash[..16]));
    fs::write(&cache_file, serde_json::to_string(&entry)?)?;

    // Prune old cache entries (keep max 100)
    prune_cache(cache_path, 100);

    Ok(())
}

/// Remove oldest cache entries if over limit.
fn prune_cache(cache_dir: &Path, max_entries: usize) {
    let mut entries: Vec<_> = fs::read_dir(cache_dir)
        .ok()
        .map(|rd| rd.filter_map(|e| e.ok()).collect())
        .unwrap_or_default();

    if entries.len() <= max_entries {
        return;
    }

    entries.sort_by_key(|e| {
        e.metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .unwrap_or(std::time::UNIX_EPOCH)
    });

    for entry in entries.iter().take(entries.len() - max_entries) {
        let _ = fs::remove_file(entry.path());
    }
}

/// Clear all cached scan results.
pub fn clear_cache() -> Result<usize, Box<dyn std::error::Error>> {
    let cache_path = cache_dir();
    if !cache_path.exists() {
        return Ok(0);
    }

    let mut count = 0;
    for entry in fs::read_dir(&cache_path)?.flatten() {
        if entry.path().extension().is_some_and(|e| e == "json") {
            fs::remove_file(entry.path())?;
            count += 1;
        }
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::{compute_directory_hash, load_cached_in, save_to_cache_in};
    use std::fs;
    use std::time::{Duration, SystemTime};
    use tempfile::tempdir;

    /// A cached verdict is bound to the rule set that produced it, not only
    /// to the binary version: the same build with a different corpus must
    /// re-scan.
    #[test]
    fn cache_entry_is_rejected_when_the_corpus_digest_differs() {
        let cache = tempdir().expect("cache dir");
        let target = tempdir().expect("target dir");
        fs::write(target.path().join("index.js"), "console.log(1);\n").unwrap();
        let result = crate::scanner::run_scan(target.path(), None, None);
        save_to_cache_in(cache.path(), target.path(), &result).expect("save");
        assert!(load_cached_in(cache.path(), target.path()).is_some());

        let entry_file = fs::read_dir(cache.path())
            .unwrap()
            .flatten()
            .find(|e| e.path().extension().is_some_and(|x| x == "json"))
            .unwrap()
            .path();
        let mut entry: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&entry_file).unwrap()).unwrap();
        entry["corpus_digest"] = serde_json::json!("sha256:stale");
        fs::write(&entry_file, entry.to_string()).unwrap();
        assert!(
            load_cached_in(cache.path(), target.path()).is_none(),
            "an entry from another corpus must not be served"
        );
    }

    #[test]
    fn directory_hash_changes_for_same_size_same_mtime_content_change() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("sample.js");
        fs::write(&file, "console.log(1);\n").expect("write clean file");
        let set_fixed_mtime = || {
            fs::File::options()
                .write(true)
                .open(&file)
                .and_then(|f| {
                    f.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
                })
                .expect("set mtime");
        };
        set_fixed_mtime();

        let before = compute_directory_hash(dir.path()).expect("hash before");
        fs::write(&file, "eval('alert')  \n").expect("write same-size malicious file");
        set_fixed_mtime();

        let after = compute_directory_hash(dir.path()).expect("hash after");
        assert_ne!(before, after);
    }
}
