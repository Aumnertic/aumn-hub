use std::{
    fs::{self, File},
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use jieba_rs::Jieba;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};

use crate::error::{Error, Result};

#[derive(Clone)]
pub struct Db {
    connection: Arc<Mutex<Connection>>,
    pub(crate) jieba: Arc<Jieba>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let mut connection = Connection::open(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        let journal: String =
            connection.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        if journal != "wal" {
            return Err(Error::internal("Hub database requires WAL support"));
        }
        connection.execute_batch("PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON;")?;

        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let version: i64 =
            transaction.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match version {
            0 => {
                transaction.execute_batch(include_str!("../migrations/0001_init.sql"))?;
                transaction.pragma_update(None, "user_version", 1)?;
            }
            1 => {}
            _ => {
                return Err(Error::internal(format!(
                    "Unsupported hub.db schema version {version}"
                )));
            }
        }
        transaction.commit()?;
        connection.set_prepared_statement_cache_capacity(48);
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            jieba: Arc::new(Jieba::new()),
        })
    }

    pub fn backup(database: &Path, destination: &Path) -> std::result::Result<(), String> {
        let conn = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|err| format!("open {} for backup: {err}", database.display()))?;
        conn.busy_timeout(Duration::from_secs(10))
            .map_err(|err| format!("configure backup timeout: {err}"))?;
        let parent = destination
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)
            .map_err(|err| format!("create backup dir {}: {err}", parent.display()))?;
        let staging = tempfile::Builder::new()
            .prefix(".snapshot-")
            .tempdir_in(parent)
            .map_err(|err| format!("create snapshot staging dir in {}: {err}", parent.display()))?;
        let target_path = staging.path().join("hub.db");
        let filename = target_path
            .to_str()
            .ok_or_else(|| "snapshot filename must be UTF-8".to_owned())?;
        conn.execute("VACUUM main INTO ?1", [filename])
            .map_err(|err| format!("VACUUM INTO {}: {err}", target_path.display()))?;
        fs::set_permissions(&target_path, fs::Permissions::from_mode(0o600))
            .map_err(|err| format!("chmod {}: {err}", target_path.display()))?;
        let check = Connection::open_with_flags(&target_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|err| format!("verify snapshot {}: {err}", target_path.display()))?;
        let mut stmt = check
            .prepare("PRAGMA quick_check")
            .map_err(|err| format!("prepare quick_check: {err}"))?;
        let rows: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .map_err(|err| format!("run quick_check: {err}"))?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(|err| format!("read quick_check: {err}"))?;
        if rows != ["ok"] {
            return Err("SQLite snapshot failed quick_check".into());
        }
        drop(stmt);
        drop(check);
        File::open(&target_path)
            .and_then(|file| file.sync_all())
            .map_err(|err| format!("sync snapshot {}: {err}", target_path.display()))?;
        fs::hard_link(&target_path, destination)
            .map_err(|err| format!("save {}: {err}", destination.display()))?;
        let _ = File::open(parent).and_then(|dir| dir.sync_all());
        Ok(())
    }

    pub(crate) async fn run<T, F>(&self, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &Jieba) -> Result<T> + Send + 'static,
    {
        let db = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut connection = db.connection.lock().map_err(Error::internal)?;
            operation(&mut connection, &db.jieba)
        })
        .await
        .map_err(Error::internal)?
    }
}
