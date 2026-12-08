use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};

use fs2::FileExt;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};

use crate::crypto::{extract_token_expiry_ms, random_guid32};
use crate::error::{McloudError, Result};
use crate::models::RouteEntry;

pub const DEFAULT_APP_VERSION: &str = "4.3.3.20261113";
pub const DEFAULT_USER_BASE_URL: &str = "https://user-njs.yun.139.com";
pub const DEFAULT_PERSONAL_BASE_URL: &str = "https://personal-kd-njs.yun.139.com";
pub const DEFAULT_SEARCH_BASE_URL: &str = "https://search-njs.yun.139.com";
pub const DEFAULT_FAMILY_BASE_URL: &str = "https://group.yun.139.com";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub account: String,
    pub token: String,
    pub user_domain_id: String,
    #[serde(default = "default_cutover")]
    pub cutover_status: i32,
    #[serde(default)]
    pub routers: Vec<RouteEntry>,
    pub machine_id: String,
    pub device_info: String,
    #[serde(default = "default_app_version")]
    pub app_version: String,
    #[serde(default)]
    pub token_get_time_ms: i64,
    #[serde(default = "default_token_valid_secs")]
    pub token_valid_secs: i64,
    #[serde(default)]
    pub source: Option<String>,
}

fn default_cutover() -> i32 {
    1
}

fn default_app_version() -> String {
    DEFAULT_APP_VERSION.to_string()
}

fn default_token_valid_secs() -> i64 {
    2_592_000
}

impl Session {
    pub fn validate(&self) -> Result<()> {
        if self.account.trim().is_empty() {
            return Err(McloudError::InvalidSession("account is empty".into()));
        }
        if self.token.trim().is_empty() {
            return Err(McloudError::InvalidSession("token is empty".into()));
        }
        if self.user_domain_id.trim().is_empty() {
            return Err(McloudError::InvalidSession(
                "user_domain_id is empty".into(),
            ));
        }
        if self.cutover_status != 1 {
            return Err(McloudError::InvalidSession(format!(
                "unsupported legacy cutover_status={} (only PDS cutover_status=1 is supported)",
                self.cutover_status
            )));
        }
        Ok(())
    }

    pub fn masked_account(&self) -> String {
        let chars: Vec<char> = self.account.chars().collect();
        if chars.len() >= 7 {
            let head: String = chars[..3].iter().collect();
            let tail: String = chars[chars.len() - 4..].iter().collect();
            format!("{head}****{tail}")
        } else {
            "***".to_string()
        }
    }

    /// Best-known token expiration timestamp (Unix ms):
    /// prefers the authoritative timestamp embedded in desktop `token` (`part[3]`),
    /// falling back to `token_get_time_ms + token_valid_secs * 1000`.
    pub fn token_expiry_ms(&self) -> Option<i64> {
        if let Some(ms) = extract_token_expiry_ms(&self.token) {
            return Some(ms);
        }
        if self.token_get_time_ms > 0 && self.token_valid_secs > 0 {
            return self
                .token_get_time_ms
                .checked_add(self.token_valid_secs.saturating_mul(1000));
        }
        None
    }

    /// Resolve a service base URL from the account routing table.
    pub fn resolve_base_url(&self, mod_name: &str, strip_suffix: &str, fallback: &str) -> String {
        if let Some(entry) = self
            .routers
            .iter()
            .find(|r| r.mod_name == mod_name && !r.https_url.trim().is_empty())
        {
            let trimmed = strip_route_suffix(entry.https_url.trim(), strip_suffix);
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
        fallback.to_string()
    }

    pub fn personal_base_url(&self) -> String {
        self.resolve_base_url("personal", "hcy", DEFAULT_PERSONAL_BASE_URL)
    }

    pub fn user_base_url(&self) -> String {
        self.resolve_base_url("user", "user", DEFAULT_USER_BASE_URL)
    }

    pub fn search_base_url(&self) -> String {
        self.resolve_base_url("search", "search", DEFAULT_SEARCH_BASE_URL)
    }

    pub fn family_base_url(&self) -> String {
        self.resolve_base_url("family", "hcy/family/adapter", DEFAULT_FAMILY_BASE_URL)
    }
}

/// Strip a trailing route suffix (e.g. `"/hcy"`) from a service URL.
pub fn strip_route_suffix(url: &str, suffix: &str) -> String {
    let url = url.trim_end_matches('/');
    if suffix.is_empty() {
        return url.to_string();
    }
    let with_slash = format!("/{suffix}");
    if let Some(stripped) = url.strip_suffix(&with_slash) {
        stripped.to_string()
    } else {
        url.to_string()
    }
}

/// Synthesize a purely random, non-identifying PC `machine_id` and generic `device_info`.
/// Never collects hardware serials, hostnames, usernames, or MAC addresses.
pub fn synthesize_device_identity(app_version: &str) -> (String, String) {
    let machine_id = format!("{}-ENDIN", random_guid32());
    let device_info = format!(
        "||13|{app_version}|PC|QkYtMjAyMDAzMTAxNjQ3|{machine_id}|| Linux x86_64|1920X1080|Q2hpbmVzZSAoU2ltcGxpZmllZCk=|||"
    );
    (machine_id, device_info)
}

/// Default portable session JSON location (`~/.config/mcloud-cli/session.json`).
pub fn default_session_path() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return PathBuf::from(xdg).join("mcloud-cli").join("session.json");
        }
    }
    if let Some(home) = dirs::home_dir() {
        return home
            .join(".config")
            .join("mcloud-cli")
            .join("session.json");
    }
    PathBuf::from("session.json")
}

/// Candidate desktop `accountdb.db` locations on macOS and Linux.
pub fn default_desktop_db_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(home) = dirs::home_dir() {
        #[cfg(target_os = "macos")]
        {
            out.push(
                home.join("Library")
                    .join("Application Support")
                    .join("mCloud")
                    .join("accountdb.db"),
            );
            out.push(
                home.join("Library")
                    .join("Application Support")
                    .join("mcloud")
                    .join("accountdb.db"),
            );
        }
        #[cfg(not(target_os = "macos"))]
        {
            out.push(home.join(".config").join("mCloud").join("accountdb.db"));
            out.push(home.join(".config").join("mcloud").join("accountdb.db"));
            out.push(PathBuf::from("/opt/apps/com.cmic.mcloud/files/accountdb.db"));
        }
    }
    out
}

/// Safely load the active logged-in session from a desktop `accountdb.db` file.
/// Copies the DB (plus `-wal` and `-shm` if present) into a private temporary directory
/// so we never hold locks on or mutate a running desktop app's SQLite database.
/// Generates a fresh synthetic non-identifying device identity rather than copying local machine identifiers.
pub fn load_from_accountdb(db_path: &Path) -> Result<Session> {
    if !db_path.exists() {
        return Err(McloudError::SessionNotFound(format!(
            "accountdb.db not found at {}",
            db_path.display()
        )));
    }

    let tmp_dir = tempfile::Builder::new()
        .prefix("mcloud-cli-db-")
        .tempdir()?;

    let db_copy = tmp_dir.path().join("accountdb.db");
    fs::copy(db_path, &db_copy)?;

    for suffix in ["-wal", "-shm"] {
        let mut src_os = db_path.as_os_str().to_os_string();
        src_os.push(suffix);
        let src_sidecar = PathBuf::from(src_os);
        if src_sidecar.exists() {
            let dst_sidecar = tmp_dir.path().join(format!("accountdb.db{suffix}"));
            let _ = fs::copy(&src_sidecar, &dst_sidecar);
        }
    }

    let conn = Connection::open_with_flags(&db_copy, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let mut stmt = conn.prepare(
        "SELECT account, token, userDomainId, cutoverStatus, originalRouter, \
                tokenGetTime, tokenValidTime \
         FROM t_account \
         WHERE token IS NOT NULL AND token != '' AND accountState = 0 \
         ORDER BY accountID DESC \
         LIMIT 1",
    )?;

    let mut rows = stmt.query([])?;
    let row = rows.next()?.ok_or_else(|| {
        McloudError::SessionNotFound(format!(
            "no active logged-in account (accountState=0 with non-empty token) in {}",
            db_path.display()
        ))
    })?;

    let account: String = row.get(0)?;
    let token: String = row.get(1)?;
    let user_domain_id: String = row.get(2)?;
    let cutover_status: i32 = row.get(3)?;
    let router_raw: Option<String> = row.get(4)?;
    let token_get_time_ms: i64 = row.get::<_, Option<i64>>(5)?.unwrap_or(0);
    let token_valid_secs: i64 = row.get::<_, Option<i64>>(6)?.unwrap_or(2_592_000);

    let routers: Vec<RouteEntry> = router_raw
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    let (machine_id, device_info) = synthesize_device_identity(DEFAULT_APP_VERSION);

    let session = Session {
        account,
        token,
        user_domain_id,
        cutover_status,
        routers,
        machine_id,
        device_info,
        app_version: DEFAULT_APP_VERSION.to_string(),
        token_get_time_ms,
        token_valid_secs,
        source: Some("accountdb".to_string()),
    };
    session.validate()?;
    Ok(session)
}

pub fn load_from_json(path: &Path) -> Result<Session> {
    if !path.exists() {
        return Err(McloudError::SessionNotFound(format!(
            "session file not found at {}",
            path.display()
        )));
    }
    let content = fs::read_to_string(path)?;
    let mut session: Session = serde_json::from_str(&content)?;
    if session.source.is_none() {
        session.source = Some(format!("json:{}", path.display()));
    }
    session.validate()?;
    Ok(session)
}

/// Persist session JSON atomically with cross-process locking (`fs2`) and restrictive `0600` permissions on Unix.
pub fn save_to_json(session: &Session, path: &Path) -> Result<()> {
    session.validate()?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let lock_path = {
        let mut os = path.as_os_str().to_os_string();
        os.push(".lock");
        PathBuf::from(os)
    };
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)?;
    lock_file.lock_exclusive()?;

    let result = (|| -> Result<()> {
        let json = serde_json::to_string_pretty(session)?;
        let tmp = tempfile::Builder::new()
            .prefix(".mcloud-session-")
            .tempfile_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600))?;
        }
        fs::write(tmp.path(), json.as_bytes())?;
        tmp.persist(path).map_err(|e| McloudError::Io(e.error))?;
        Ok(())
    })();

    let _ = lock_file.unlock();
    let _ = fs::remove_file(&lock_path);
    result
}

/// Resolve session in priority order:
/// 1. Explicit `--session` / `MCLOUD_SESSION` path (supports `.json` or `.db`)
/// 2. Default portable session JSON (`~/.config/mcloud-cli/session.json`)
/// 3. Local desktop app `accountdb.db` auto-detection (macOS or Linux)
pub fn load_session(explicit_path: Option<&Path>) -> Result<Session> {
    if let Some(p) = explicit_path {
        if p.extension().and_then(|s| s.to_str()) == Some("db") {
            return load_from_accountdb(p);
        }
        return load_from_json(p);
    }

    let default_json = default_session_path();
    if default_json.exists() {
        return load_from_json(&default_json);
    }

    for candidate in default_desktop_db_candidates() {
        if candidate.exists() {
            return load_from_accountdb(&candidate);
        }
    }

    Err(McloudError::SessionNotFound(format!(
        "no session found at {} and no local desktop accountdb.db detected. \
         Run `mcloud login sms` / `mcloud login qr` / `mcloud login token`, \
         or export from desktop with `mcloud session export`.",
        default_json.display()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strip_route_suffix() {
        assert_eq!(
            strip_route_suffix("https://personal-kd-njs.yun.139.com/hcy", "hcy"),
            "https://personal-kd-njs.yun.139.com"
        );
        assert_eq!(
            strip_route_suffix(
                "https://group.yun.139.com/hcy/family/adapter",
                "hcy/family/adapter"
            ),
            "https://group.yun.139.com"
        );
        assert_eq!(
            strip_route_suffix("https://search-njs.yun.139.com/search/", "search"),
            "https://search-njs.yun.139.com"
        );
        assert_eq!(
            strip_route_suffix("https://personal-kd-njs.yun.139.com", "hcy"),
            "https://personal-kd-njs.yun.139.com"
        );
    }

    #[test]
    fn test_synthetic_identity_contains_no_local_host_data() {
        let (mid, dinfo) = synthesize_device_identity(DEFAULT_APP_VERSION);
        assert!(mid.ends_with("-ENDIN"));
        assert_eq!(mid.len(), 38);
        assert!(dinfo.contains(&mid));
        assert!(dinfo.contains("Linux x86_64"));
    }

    #[test]
    fn test_load_from_accountdb_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("accountdb.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE t_account (
                accountID INTEGER PRIMARY KEY AUTOINCREMENT,
                account TEXT,
                accountState INTEGER DEFAULT 0,
                token TEXT,
                tokenGetTime BIGINT DEFAULT 0,
                tokenValidTime BIGINT DEFAULT 0,
                userDomainId TEXT NOT NULL,
                cutoverStatus INTEGER DEFAULT 1,
                originalRouter TEXT
            );
            INSERT INTO t_account (account, accountState, token, tokenGetTime, tokenValidTime, userDomainId, cutoverStatus, originalRouter)
            VALUES ('13800138000', 0, 'test|1|abc|1799244891893|sig', 1700000000000, 2592000, '1234567890123456789', 1,
                    '[{"modName":"personal","httpsUrl":"https://personal-kd-njs.yun.139.com/hcy"}]');
            "#,
        )
        .unwrap();
        drop(conn);

        let session = load_from_accountdb(&db_path).unwrap();
        assert_eq!(session.account, "13800138000");
        assert_eq!(session.masked_account(), "138****8000");
        assert_eq!(session.token_expiry_ms(), Some(1_799_244_891_893));
        assert_eq!(
            session.personal_base_url(),
            "https://personal-kd-njs.yun.139.com"
        );

        let json_path = dir.path().join("session.json");
        save_to_json(&session, &json_path).unwrap();
        let loaded = load_from_json(&json_path).unwrap();
        assert_eq!(loaded.token, session.token);
    }
}
