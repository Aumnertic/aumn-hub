CREATE TABLE conversations (
  source          TEXT NOT NULL,
  conversation_id TEXT NOT NULL,
  chat_type       TEXT NOT NULL DEFAULT 'unknown'
                  CHECK (chat_type IN ('single', 'group', 'channel', 'system', 'unknown')),
  title           TEXT,
  alias           TEXT,
  policy          TEXT NOT NULL DEFAULT 'normal'
                  CHECK (policy IN ('mute', 'digest_only', 'normal', 'priority')),
  last_event_id   INTEGER,
  updated_at_ms   INTEGER NOT NULL,
  PRIMARY KEY (source, conversation_id)
);

CREATE TABLE inbox_events (
  id                 INTEGER PRIMARY KEY AUTOINCREMENT,
  source             TEXT NOT NULL,
  external_id        TEXT,
  conversation_id    TEXT,
  chat_type          TEXT NOT NULL DEFAULT 'unknown'
                     CHECK (chat_type IN ('single', 'group', 'channel', 'system', 'unknown')),
  conversation_title TEXT,
  sender_id          TEXT,
  sender_name        TEXT,
  title              TEXT,
  body               TEXT NOT NULL,
  segmented_text     TEXT NOT NULL DEFAULT '',
  occurred_at_ms     INTEGER,
  received_at_ms     INTEGER NOT NULL,
  meta_json          TEXT NOT NULL DEFAULT '{}',
  raw_json           TEXT NOT NULL
);

CREATE UNIQUE INDEX idx_inbox_idempotent ON inbox_events(source, external_id)
  WHERE external_id IS NOT NULL;
CREATE INDEX idx_inbox_conv_id ON inbox_events(source, conversation_id, id DESC)
  WHERE conversation_id IS NOT NULL;
CREATE INDEX idx_inbox_received_at ON inbox_events(received_at_ms DESC, id DESC);

CREATE VIRTUAL TABLE inbox_events_fts USING fts5(
  conversation_title,
  sender_name,
  segmented_text,
  content='inbox_events',
  content_rowid='id',
  tokenize='unicode61'
);

CREATE TRIGGER inbox_fts_insert AFTER INSERT ON inbox_events BEGIN
  INSERT INTO inbox_events_fts(rowid, conversation_title, sender_name, segmented_text)
  VALUES (new.id, new.conversation_title, new.sender_name, new.segmented_text);
END;

CREATE TRIGGER inbox_fts_delete AFTER DELETE ON inbox_events BEGIN
  INSERT INTO inbox_events_fts(inbox_events_fts, rowid, conversation_title, sender_name, segmented_text)
  VALUES ('delete', old.id, old.conversation_title, old.sender_name, old.segmented_text);
END;

CREATE TRIGGER inbox_fts_update AFTER UPDATE OF conversation_title, sender_name, segmented_text
ON inbox_events BEGIN
  INSERT INTO inbox_events_fts(inbox_events_fts, rowid, conversation_title, sender_name, segmented_text)
  VALUES ('delete', old.id, old.conversation_title, old.sender_name, old.segmented_text);
  INSERT INTO inbox_events_fts(rowid, conversation_title, sender_name, segmented_text)
  VALUES (new.id, new.conversation_title, new.sender_name, new.segmented_text);
END;

CREATE TABLE consumer_cursors (
  consumer_id   TEXT PRIMARY KEY,
  last_event_id INTEGER NOT NULL DEFAULT 0 CHECK (last_event_id >= 0),
  updated_at_ms INTEGER NOT NULL,
  meta_json     TEXT NOT NULL DEFAULT '{}'
);
