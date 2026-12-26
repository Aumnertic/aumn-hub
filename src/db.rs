use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use jieba_rs::Jieba;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};

use crate::{
    connectors_ext::rss_atom::FEED_WATERMARK_SCHEMA_SQL,
    edge_observability::{
        EdgeObservabilityRuntime, audit_ledger::EDGE_OBSERVABILITY_SCHEMA_SQL,
    },
    error::{Error, Result},
    idempotency::IDEMPOTENCY_SCHEMA_SQL,
    stream_broker::{
        backpressure::BackpressureController,
        consumer_group::STREAM_BROKER_SCHEMA_SQL,
        sequence_ring::SequenceRingBroker,
    },
};

/// Number of concurrent read-only WAL connections pooled per `Db` handle so FTS5 queries,
/// context reads, and backlog checks never stall behind active webhook write transactions.
const WAL_READER_POOL_SIZE: usize = 4;

#[derive(Clone)]
pub struct Db {
    writer: Arc<Mutex<Connection>>,
    readers: Arc<[Mutex<Connection>]>,
    reader_cursor: Arc<AtomicUsize>,
    pub(crate) jieba: Arc<Jieba>,
    sequence_broker: Arc<SequenceRingBroker>,
    backpressure: Arc<BackpressureController>,
    edge_obs: Arc<EdgeObservabilityRuntime>,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        let mut writer = Connection::open(path)?;
        configure_writer_pragmas(&writer)?;

        let transaction = writer.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
        ensure_auxiliary_schemas(&transaction)?;
        let initial_hw: i64 =
            transaction.query_row("SELECT COALESCE(MAX(id), 0) FROM inbox_events", [], |r| {
                r.get(0)
            })?;
        transaction.commit()?;
        writer.set_prepared_statement_cache_capacity(64);

        let is_in_memory = path == Path::new(":memory:") || path.as_os_str().is_empty();
        let mut readers = Vec::new();
        if !is_in_memory {
            let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            for _ in 0..WAL_READER_POOL_SIZE {
                if let Ok(reader) = Connection::open_with_flags(path, flags) {
                    if configure_reader_pragmas(&reader).is_ok() {
                        reader.set_prepared_statement_cache_capacity(48);
                        readers.push(Mutex::new(reader));
                    }
                }
            }
        }

        Ok(Self {
            writer: Arc::new(Mutex::new(writer)),
            readers: readers.into(),
            reader_cursor: Arc::new(AtomicUsize::new(0)),
            jieba: Arc::new(Jieba::new()),
            sequence_broker: Arc::new(SequenceRingBroker::new(initial_hw)),
            backpressure: Arc::new(BackpressureController::default()),
            edge_obs: Arc::new(EdgeObservabilityRuntime::new()),
        })
    }

    #[inline]
    pub fn sequence_broker(&self) -> &SequenceRingBroker {
        &self.sequence_broker
    }

    #[inline]
    pub fn stream_backpressure(&self) -> &BackpressureController {
        &self.backpressure
    }

    #[inline]
    pub fn edge_observability(&self) -> &EdgeObservabilityRuntime {
        &self.edge_obs
    }

    /// Pre-computes Jieba Chinese search segmentation outside any SQLite lock or write
    /// transaction so CPU tokenization never increases WAL write contention.
    pub fn segment_for_index(&self, text: &str) -> String {
        self.jieba
            .cut_for_search(text, true)
            .into_iter()
            .map(|token| token.word)
            .filter(|word| word.chars().any(char::is_alphanumeric))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Executes a read-only database query on the concurrent WAL reader pool (falling back
    /// transparently to the writer connection for `:memory:` instances).
    pub(crate) async fn run_read<T, F>(&self, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &Jieba) -> Result<T> + Send + 'static,
    {
        if self.readers.is_empty() {
            return self.run_write(operation).await;
        }
        let db = self.clone();
        let slot = self.reader_cursor.fetch_add(1, Ordering::Relaxed) % self.readers.len();
        tokio::task::spawn_blocking(move || {
            let mut connection = db.readers[slot].lock().map_err(Error::internal)?;
            operation(&mut connection, &db.jieba)
        })
        .await
        .map_err(Error::internal)?
    }

    /// Executes a serialized write transaction on the dedicated WAL writer connection.
    pub(crate) async fn run_write<T, F>(&self, operation: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection, &Jieba) -> Result<T> + Send + 'static,
    {
        let db = self.clone();
        tokio::task::spawn_blocking(move || {
            let mut connection = db.writer.lock().map_err(Error::internal)?;
            operation(&mut connection, &db.jieba)
        })
        .await
        .map_err(Error::internal)?
    }
}

fn configure_writer_pragmas(conn: &Connection) -> Result<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    let journal: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
    if !journal.eq_ignore_ascii_case("wal") && !journal.eq_ignore_ascii_case("memory") {
        return Err(Error::internal("Hub database requires WAL support"));
    }
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA wal_autocheckpoint = 1000;
         PRAGMA journal_size_limit = 67108864;
         PRAGMA temp_store = MEMORY;",
    )?;
    Ok(())
}

fn configure_reader_pragmas(conn: &Connection) -> rusqlite::Result<()> {
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch(
        "PRAGMA query_only = ON;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA temp_store = MEMORY;",
    )
}

fn ensure_auxiliary_schemas(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(IDEMPOTENCY_SCHEMA_SQL)?;
    conn.execute_batch(FEED_WATERMARK_SCHEMA_SQL)?;
    conn.execute_batch(crate::triage_engine::store::TRIAGE_SCHEMA_SQL)?;
    conn.execute_batch(STREAM_BROKER_SCHEMA_SQL)?;
    conn.execute_batch(crate::trilogy_bridge::cal_outbox_sync::TRILOGY_SCHEMA_SQL)?;
    conn.execute_batch(EDGE_OBSERVABILITY_SCHEMA_SQL)?;
    Ok(())
}
