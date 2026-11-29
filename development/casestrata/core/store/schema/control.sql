-- db: control
-- control.sqlite: 작업 큐와 엔진 상태. 진실의 기준은 사건 DB이고 이 파일은 대기열이다. 표 4개.
CREATE TABLE engine_state (
  id             INTEGER PRIMARY KEY CHECK (id = 1),
  pid            INTEGER NOT NULL,
  boot_token     TEXT NOT NULL,
  engine_version TEXT NOT NULL,
  started_at     TEXT NOT NULL,
  heartbeat_at   TEXT NOT NULL
);

CREATE TABLE jobs (
  job_id           INTEGER PRIMARY KEY,
  job_uid          TEXT NOT NULL UNIQUE,
  type             TEXT NOT NULL CHECK (type IN ('register_root','ingest','reparse','reinterpret',
                     'rescan_rules','derive_graph','derive_candidates','export','verify_originals')),
  params_json      TEXT NOT NULL,
  requested_by     TEXT NOT NULL CHECK (requested_by IN ('human','ai')),
  approval_uid     TEXT,
  state            TEXT NOT NULL CHECK (state IN ('awaiting_human','queued','running','finished',
                     'failed','cancelled')),
  stage            TEXT CHECK (stage IN ('discover','leads','evidence','graph')),
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  attempts         INTEGER NOT NULL DEFAULT 0,
  result_json      TEXT,
  error_code       TEXT,
  error_detail     TEXT,
  created_at       TEXT NOT NULL,
  started_at       TEXT,
  finished_at      TEXT,
  CHECK (state = 'awaiting_human' OR requested_by = 'human' OR approval_uid IS NOT NULL
         OR type IN ('rescan_rules','derive_graph','derive_candidates'))
);
CREATE INDEX jobs_state ON jobs(state, job_id);

CREATE TABLE job_events (
  job_id  INTEGER NOT NULL REFERENCES jobs(job_id),
  seq     INTEGER NOT NULL,
  at      TEXT NOT NULL,
  level   TEXT NOT NULL CHECK (level IN ('info','warning','error')),
  message TEXT NOT NULL,
  PRIMARY KEY (job_id, seq)
) WITHOUT ROWID;

CREATE TABLE inflight_streams (
  job_id     INTEGER NOT NULL REFERENCES jobs(job_id),
  lineage    TEXT NOT NULL,
  worker_pid INTEGER NOT NULL,
  attempt    INTEGER NOT NULL,
  started_at TEXT NOT NULL,
  PRIMARY KEY (job_id, lineage)
) WITHOUT ROWID;
