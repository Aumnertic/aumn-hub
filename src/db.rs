use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use jieba_rs::Jieba;
use rusqlite::{Connection, TransactionBehavior};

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
