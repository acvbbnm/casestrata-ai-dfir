# 부록 A. 스키마 DDL

- 사건 폴더의 세 DB를 만드는 SQL 그대로다(`casestrata/core/store/schema/*.sql`).
- 같은 SQL을 `tests/test_core_schema.py`가 실행해 가드 동작을 확인한다(설계 명세 7.5).
- 연결 설정(`journal_mode`, `foreign_keys`, `recursive_triggers`, `synchronous`, `cache_size`)은 DDL이 아니라 연결 팩토리가 건다(설계 명세 3.3).
- 이 DDL의 가드는 `foreign_keys=ON`과 `recursive_triggers=ON`인 연결에서 성립한다. 뒤의 설정이 없으면 `INSERT OR REPLACE`가 삭제 금지 트리거를 건너뛴다.

## A.1 `evidence.sqlite`

쓰기: 엔진만. 뷰어와 MCP는 `mode=ro`로 연다. 표 29개(FTS5 가상 표 포함).

```sql
-- db: evidence
-- evidence.sqlite: 엔진만 쓴다. 뷰어와 MCP는 mode=ro로 연다. 표 29개(FTS5 가상 표 포함).
-- meta 필수 키: schema_family='casestrata2.evidence', schema_version, case_uid, generation
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) WITHOUT ROWID;

-- 증거 루트는 사람만 등록한다(approval_uid). label이 계보 문자열의 시작점이고 절대 경로는 ID 재료가 아니다.
CREATE TABLE evidence_roots (
  root_id         INTEGER PRIMARY KEY,
  label           TEXT NOT NULL UNIQUE,
  kind            TEXT NOT NULL CHECK (kind IN ('dir','file','archive')),
  registered_path TEXT NOT NULL,
  approval_uid    TEXT NOT NULL,
  registered_at   TEXT NOT NULL,
  source_class    TEXT NOT NULL DEFAULT 'collection' CHECK (source_class IN ('collection','query_export'))
);

-- 파생 출처(외부 도구 산출물, EDR·SIEM 내보내기)는 원본 로그가 아니라 변환·질의 결과다.
-- 무엇을 어떤 조건으로 뽑았는지는 파일만으로 알 수 없어 사람이 선언한다(approval_uid).
-- 추가 전용이고, 같은 (root_id, rel_path)에서는 가장 늦은 행이 유효하다.
CREATE TABLE source_manifests (
  manifest_id    INTEGER PRIMARY KEY,
  root_id        INTEGER NOT NULL REFERENCES evidence_roots(root_id),
  rel_path       TEXT NOT NULL DEFAULT '',      -- 루트 기준 상대 경로. 빈 문자열이면 루트 전체
  product        TEXT NOT NULL,                 -- 내보낸 제품·도구와 버전
  query_text     TEXT,                          -- 내보낼 때 쓴 질의 원문(있으면 그대로)
  window_from_us INTEGER,
  window_to_us   INTEGER,
  hosts_json     TEXT NOT NULL,                 -- ["ws01", ...] 또는 ["*"]
  filter_kind    TEXT NOT NULL CHECK (filter_kind IN ('none','filtered','unknown')),
  exported_at    TEXT,
  exported_by    TEXT,
  approval_uid   TEXT NOT NULL,
  registered_at  TEXT NOT NULL,
  CHECK (json_valid(hosts_json)),
  CHECK (filter_kind <> 'none' OR (window_from_us IS NOT NULL AND window_to_us IS NOT NULL
         AND window_from_us <= window_to_us))
);
CREATE INDEX source_manifests_root ON source_manifests(root_id, rel_path, manifest_id DESC);
CREATE TRIGGER source_manifests_no_update BEFORE UPDATE ON source_manifests
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE source manifest'); END;
CREATE TRIGGER source_manifests_no_delete BEFORE DELETE ON source_manifests
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE source manifest'); END;

CREATE TABLE imports (
  import_id      INTEGER PRIMARY KEY,
  root_id        INTEGER NOT NULL REFERENCES evidence_roots(root_id),
  job_uid        TEXT NOT NULL UNIQUE,
  engine_version TEXT NOT NULL,
  norm_hash      BLOB NOT NULL,
  state          TEXT NOT NULL CHECK (state IN ('discovering','running','finished','cancelled','crashed')),
  started_at     TEXT NOT NULL,
  finished_at    TEXT
);

CREATE TABLE hosts (
  host_id     INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  fqdn        TEXT,
  tz_name     TEXT,
  tz_basis    TEXT CHECK (tz_basis IN ('host_config','user_override')),
  tz_evidence TEXT
);
INSERT INTO hosts (host_id, name) VALUES (0, '');

CREATE TABLE host_aliases (
  alias   TEXT PRIMARY KEY,
  host_id INTEGER NOT NULL REFERENCES hosts(host_id),
  basis   TEXT NOT NULL
) WITHOUT ROWID;

-- 스트림 원장. 발견 단계에서 pending으로 먼저 등록하고, 해시가 끝나면 stream_uid와 sha256을 채운다.
-- sealed=1인 스트림의 행만 조회에 보인다. artifact_guess는 파싱이 실패해도 남는 분류다.
CREATE TABLE streams (
  stream_id        INTEGER PRIMARY KEY,
  stream_uid       BLOB UNIQUE,                 -- 32B SHA-256(case_uid, lineage, sha256)
  root_id          INTEGER NOT NULL REFERENCES evidence_roots(root_id),
  parent_stream_id INTEGER REFERENCES streams(stream_id),
  duplicate_of     INTEGER REFERENCES streams(stream_id),  -- 내용이 같은 스트림은 한 번만 파싱한다
  lineage          TEXT NOT NULL,               -- root:<label>/<상대경로>!<멤버>!<멤버>
  byte_size        INTEGER,
  sha256           BLOB,                        -- 파서가 실제로 읽은 바이트의 해시
  artifact_guess   TEXT,
  origin           TEXT NOT NULL DEFAULT 'original'      -- 원본 로그인가, 도구가 변환·질의한 결과인가
                     CHECK (origin IN ('original','tool_output','query_export')),
  host_id          INTEGER NOT NULL DEFAULT 0 REFERENCES hosts(host_id),
  host_basis       TEXT,
  parser           TEXT,
  parser_version   TEXT,
  fidelity         TEXT CHECK (fidelity IN ('structured','raw_only')),
  state            TEXT NOT NULL CHECK (state IN ('pending','running','completed','partial','failed',
                     'unsupported','parser_missing','blocked','cancelled','rebuilding')),
  state_reason     TEXT,
  attempts         INTEGER NOT NULL DEFAULT 0,
  records_ok       INTEGER NOT NULL DEFAULT 0,
  records_failed   INTEGER NOT NULL DEFAULT 0,
  events_emitted   INTEGER NOT NULL DEFAULT 0,
  sealed           INTEGER NOT NULL DEFAULT 0 CHECK (sealed IN (0,1)),
  discovered_at    TEXT NOT NULL,
  finished_at      TEXT, sha1 BLOB CHECK (sha1 IS NULL OR length(sha1) = 20),
  CHECK (sealed = 0 OR state IN ('completed','partial')),
  CHECK (sealed = 0 OR (stream_uid IS NOT NULL AND sha256 IS NOT NULL))
);
CREATE INDEX streams_lineage ON streams(root_id, lineage);
CREATE INDEX streams_state   ON streams(state);
CREATE INDEX streams_open    ON streams(stream_id) WHERE sealed = 0;
-- 내용 해시로 스트림을 찾는다: 같은 내용을 이미 파싱한 스트림(duplicate_of의 대상), 해시로 묻는 조회.
CREATE INDEX streams_sha256 ON streams(sha256) WHERE sha256 IS NOT NULL;

-- sha1: 스풀이 SHA-256과 함께 계산한다(0006에서 추가, ALTER가 쓰는 모양 그대로). KAPE CopyLog의 SourceFileSha1과 대조한다.
CREATE TRIGGER streams_identity_frozen
BEFORE UPDATE OF stream_uid, root_id, lineage, sha256, sha1, byte_size ON streams
WHEN OLD.stream_uid IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE stream identity'); END;

-- 출처 종류는 봉인되거나 로그 단위에 연결된 뒤에는 바꿀 수 없다.
CREATE TRIGGER streams_origin_frozen
BEFORE UPDATE OF origin ON streams
WHEN OLD.sealed = 1 OR EXISTS (SELECT 1 FROM unit_streams WHERE stream_id = OLD.stream_id)
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE stream origin'); END;

-- 원장의 행은 지우지 않는다. INSERT OR REPLACE는 기존 행을 지우고 새로 넣는 동작이라 UPDATE 트리거를
-- 건너뛴다. 그 삭제에 이 트리거가 걸리게 하려고 연결 팩토리가 recursive_triggers=ON을 건다(본문 3.3).
CREATE TRIGGER streams_no_delete
BEFORE DELETE ON streams
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE stream ledger row'); END;

CREATE TABLE import_streams (
  import_id INTEGER NOT NULL REFERENCES imports(import_id),
  stream_id INTEGER NOT NULL REFERENCES streams(stream_id),
  outcome   TEXT NOT NULL CHECK (outcome IN ('processed','skipped_same_content')),
  PRIMARY KEY (import_id, stream_id)
) WITHOUT ROWID;

-- 경고는 레코드마다 한 행이 아니라 (스트림, 종류, 사유)로 집계한다.
CREATE TABLE ingest_warnings (
  warning_id  INTEGER PRIMARY KEY,
  stream_id   INTEGER NOT NULL REFERENCES streams(stream_id),
  kind        TEXT NOT NULL CHECK (kind IN ('extraction','recovery','timelining','normalization',
                'coverage','parser_missing','blocked','poison','source_changed','archive_budget')),
  severity    TEXT NOT NULL CHECK (severity IN ('info','degraded','blocking')),
  reason      TEXT NOT NULL,
  count       INTEGER NOT NULL DEFAULT 1,
  first_ref   TEXT,
  last_ref    TEXT,
  sample_json TEXT,
  UNIQUE (stream_id, kind, reason)
);

-- 로그 단위 = (호스트, 아티팩트, 채널, 수집 범위). 부재 판정과 커버리지의 기준이다. host_id 0은 호스트 미상.
-- coverage_basis: observed는 원본 로그에서 관측한 범위, declared는 사람이 선언한 내보내기 조건, none은 근거 없음.
-- 파생 출처 스트림은 observed 단위에 들어갈 수 없고(트리거), observed가 아닌 단위는 absent의 근거가 될 수 없다.
CREATE TABLE log_units (
  unit_id        INTEGER PRIMARY KEY,
  host_id        INTEGER NOT NULL DEFAULT 0 REFERENCES hosts(host_id),
  artifact       TEXT NOT NULL,
  channel        TEXT NOT NULL DEFAULT '',
  scope          TEXT NOT NULL DEFAULT 'live',
  first_us       INTEGER,
  last_us        INTEGER,
  event_count    INTEGER NOT NULL DEFAULT 0,
  coverage_basis TEXT NOT NULL DEFAULT 'observed' CHECK (coverage_basis IN ('observed','declared','none')),
  UNIQUE (host_id, artifact, channel, scope)
);

CREATE TRIGGER log_units_basis_frozen
BEFORE UPDATE OF coverage_basis ON log_units
WHEN (OLD.coverage_basis = 'observed') <> (NEW.coverage_basis = 'observed')
BEGIN SELECT RAISE(ABORT, 'E_ABSENT_POLICY observed and derived log units do not convert'); END;

-- 스트림이 연결된 로그 단위는 지울 수 없다(지웠다 다시 넣어 근거 종류를 바꾸는 길을 막는다).
CREATE TRIGGER log_units_no_delete_linked
BEFORE DELETE ON log_units
WHEN EXISTS (SELECT 1 FROM unit_streams WHERE unit_id = OLD.unit_id)
BEGIN SELECT RAISE(ABORT, 'E_ABSENT_POLICY log unit has streams'); END;

CREATE TABLE unit_streams (
  unit_id     INTEGER NOT NULL REFERENCES log_units(unit_id),
  stream_id   INTEGER NOT NULL REFERENCES streams(stream_id),
  first_us    INTEGER,
  last_us     INTEGER,
  records     INTEGER NOT NULL DEFAULT 0,
  manifest_id INTEGER REFERENCES source_manifests(manifest_id),  -- 이 스트림에 적용한 선언(파생 출처만)
  PRIMARY KEY (unit_id, stream_id)
) WITHOUT ROWID;

CREATE TRIGGER unit_streams_origin_match
BEFORE INSERT ON unit_streams
WHEN ((SELECT origin FROM streams WHERE stream_id = NEW.stream_id) = 'original')
  <> ((SELECT coverage_basis FROM log_units WHERE unit_id = NEW.unit_id) = 'observed')
BEGIN SELECT RAISE(ABORT, 'E_ABSENT_POLICY stream origin and log unit basis do not match'); END;

CREATE TRIGGER unit_streams_origin_match_update
BEFORE UPDATE OF unit_id, stream_id ON unit_streams
WHEN ((SELECT origin FROM streams WHERE stream_id = NEW.stream_id) = 'original')
  <> ((SELECT coverage_basis FROM log_units WHERE unit_id = NEW.unit_id) = 'observed')
BEGIN SELECT RAISE(ABORT, 'E_ABSENT_POLICY stream origin and log unit basis do not match'); END;

-- 압축 사전은 원문과 같은 파일에 둔다. 사전을 잃으면 원문을 풀 수 없기 때문이다. codec: 0 plain, 1 zlib, 2 zstd
CREATE TABLE codec_dicts (
  dict_id    INTEGER PRIMARY KEY,
  codec      INTEGER NOT NULL CHECK (codec IN (1,2)),
  artifact   TEXT NOT NULL,
  sha256     BLOB NOT NULL UNIQUE,
  dict       BLOB NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE records_raw (
  raw_id  INTEGER PRIMARY KEY,
  codec   INTEGER NOT NULL CHECK (codec IN (0,1,2)),
  dict_id INTEGER REFERENCES codec_dicts(dict_id),
  payload BLOB NOT NULL
);

-- 표준 이벤트. 식별 열(event_uid, stream_id, raw_id, record_ref, ts_field, ts_raw)은 바뀌지 않는다.
-- 시각 열은 Timeliner만, 정규화 열은 Normalizer만 쓴다. event_id는 내부 키이고 밖으로는 event_uid만 나간다.
CREATE TABLE events (
  event_id       INTEGER PRIMARY KEY,
  event_uid      BLOB NOT NULL,                 -- 16B SHA-256(stream_uid, record_ref, ts_field)[:16]. 시각 값은 재료가 아니다
  stream_id      INTEGER NOT NULL REFERENCES streams(stream_id),
  unit_id        INTEGER NOT NULL REFERENCES log_units(unit_id),
  raw_id         INTEGER NOT NULL REFERENCES records_raw(raw_id),  -- 한 레코드가 이벤트 여러 개를 내면 같은 raw_id를 가리킨다
  record_ref     TEXT NOT NULL,                 -- 원본 안의 위치(바이트 오프셋 우선)
  ts_field       TEXT NOT NULL,                 -- 이 이벤트를 만든 시각 필드 이름
  ts_us          INTEGER,                       -- 근거가 있는 UTC 마이크로초. 시간대 근거가 없으면 NULL
  ts_naive_us    INTEGER,                       -- 시간대 없는 벽시계 값. ts_us가 NULL일 때만 채운다
  ts_unc_us      INTEGER NOT NULL DEFAULT 0,    -- 시각 불확실 폭(±)
  ts_raw         TEXT,                          -- 원문 표기
  time_kind      TEXT NOT NULL CHECK (time_kind IN ('event','created','modified','accessed','changed',
                   'executed','first_seen','last_seen','collected','other')),
  tz_basis       TEXT NOT NULL CHECK (tz_basis IN ('explicit_offset','utc_by_format','host_config',
                   'user_override','external_tool','year_assumed','unknown')),
  tz_conf        TEXT NOT NULL CHECK (tz_conf IN ('exact','derived','assumed','ambiguous')),
  interp_rev     INTEGER NOT NULL DEFAULT 0,
  host_id        INTEGER REFERENCES hosts(host_id),
  artifact       TEXT NOT NULL,
  lane           TEXT NOT NULL,
  event_type     TEXT,
  event_code     TEXT,
  outcome        TEXT CHECK (outcome IN ('success','failure')),
  actor_account  TEXT,
  target_account TEXT,
  logon_type     INTEGER,
  session_id     TEXT,
  src_ip         TEXT,
  src_port       INTEGER,
  dst_ip         TEXT,
  dst_port       INTEGER,
  domain         TEXT,
  process_name   TEXT,
  process_path   TEXT,
  command_line   TEXT,
  pid            INTEGER,
  parent_pid     INTEGER,
  parent_name    TEXT,
  file_path      TEXT,
  file_hash      TEXT,
  registry_key   TEXT,
  summary        TEXT,
  attrs          TEXT,                          -- 필드 사전에 등록된 2차 속성만 담는 JSON
  CHECK (ts_us IS NULL OR ts_naive_us IS NULL),
  CHECK ((tz_conf = 'ambiguous') = (ts_us IS NULL)),
  CHECK (tz_basis <> 'unknown' OR ts_us IS NULL)
);
CREATE UNIQUE INDEX ev_uid ON events(event_uid);
CREATE INDEX ev_ts      ON events(ts_us) WHERE ts_us IS NOT NULL;
CREATE INDEX ev_naive   ON events(ts_naive_us) WHERE ts_us IS NULL;
CREATE INDEX ev_code    ON events(artifact, event_code, ts_us);
CREATE INDEX ev_unit    ON events(unit_id, ts_us);
CREATE INDEX ev_host    ON events(host_id, ts_us) WHERE host_id IS NOT NULL;
-- 계정과 프로그램 이름은 대소문자를 가리지 않고 찾는다(store/query.py). 색인도 같은 비교 규칙이어야 쓰인다
CREATE INDEX ev_actor   ON events(actor_account COLLATE NOCASE, ts_us) WHERE actor_account IS NOT NULL;
CREATE INDEX ev_target  ON events(target_account COLLATE NOCASE, ts_us) WHERE target_account IS NOT NULL;
CREATE INDEX ev_src     ON events(src_ip, ts_us) WHERE src_ip IS NOT NULL;
CREATE INDEX ev_dst     ON events(dst_ip, ts_us) WHERE dst_ip IS NOT NULL;
CREATE INDEX ev_proc    ON events(process_name COLLATE NOCASE, ts_us) WHERE process_name IS NOT NULL;
CREATE INDEX ev_type    ON events(event_type, ts_us) WHERE event_type IS NOT NULL;
CREATE INDEX ev_lane    ON events(lane, ts_us);
CREATE INDEX ev_session ON events(session_id, host_id) WHERE session_id IS NOT NULL;
CREATE INDEX ev_hash    ON events(file_hash) WHERE file_hash IS NOT NULL;
CREATE INDEX ev_stream  ON events(stream_id);
CREATE INDEX ev_raw     ON events(raw_id);
-- 아티팩트 하나의 행을 시간순으로, 한 장비의 세션을 시간순으로, UTC 시각 없는 행을 번호순으로(패치 4)
CREATE INDEX ev_artifact_ts ON events(artifact, ts_us);
CREATE INDEX ev_session_ts ON events(session_id, host_id, ts_us) WHERE session_id IS NOT NULL;
CREATE INDEX ev_untimed ON events(event_id) WHERE ts_us IS NULL;

CREATE TRIGGER events_identity_frozen
BEFORE UPDATE OF event_uid, stream_id, raw_id, record_ref, ts_field, ts_raw ON events
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE event identity'); END;

CREATE TRIGGER events_no_delete_sealed
BEFORE DELETE ON events
WHEN (SELECT sealed FROM streams WHERE stream_id = OLD.stream_id) = 1
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE sealed stream'); END;

CREATE TRIGGER records_raw_no_update
BEFORE UPDATE ON records_raw
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE raw payload'); END;

-- 압축 원문은 이 사전으로만 풀린다. 사전이 바뀌면 봉인된 원문을 읽을 수 없다.
CREATE TRIGGER codec_dicts_no_update
BEFORE UPDATE ON codec_dicts
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE codec dictionary'); END;

-- 봉인된 스트림의 이벤트가 가리키는 원문은 지울 수 없다. 봉인 전 정리는 이벤트를 먼저 지우므로 통과한다.
CREATE TRIGGER records_raw_no_delete_sealed
BEFORE DELETE ON records_raw
WHEN EXISTS (SELECT 1 FROM events e JOIN streams s ON s.stream_id = e.stream_id
             WHERE e.raw_id = OLD.raw_id AND s.sealed = 1)
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE raw payload'); END;

-- 원문 레코드의 값 전체를 색인한다(rowid = raw_id). detail=none이라 구문 검색은 후보를 원문으로 다시 확인한다.
CREATE VIRTUAL TABLE raw_fts USING fts5(
  text,
  content = '',
  contentless_delete = 1,
  detail = none,
  tokenize = 'unicode61'
);

CREATE TABLE unit_gaps (
  gap_id            INTEGER PRIMARY KEY,
  unit_id           INTEGER NOT NULL REFERENCES log_units(unit_id),
  start_us          INTEGER,
  end_us            INTEGER,
  kind              TEXT NOT NULL CHECK (kind IN ('record_id_jump','log_cleared','logging_stopped',
                      'time_jump','chunk_lost','rotation_missing')),
  evidence_event_id INTEGER REFERENCES events(event_id),
  detail            TEXT
);
CREATE INDEX unit_gaps_unit  ON unit_gaps(unit_id, start_us);
CREATE INDEX unit_gaps_event ON unit_gaps(evidence_event_id) WHERE evidence_event_id IS NOT NULL;
CREATE INDEX unit_gaps_cover ON unit_gaps(unit_id, kind, start_us, end_us);

-- 해석(시각, 정규화, 호스트 매핑)을 바꾼 작업의 기록. 과거 값 대신 매개변수를 남겨 재현할 수 있게 한다.
CREATE TABLE interp_revisions (
  rev          INTEGER PRIMARY KEY,
  kind         TEXT NOT NULL CHECK (kind IN ('host_tz_resolved','user_tz_override','renormalize',
                 'reparse','host_merge')),
  scope_json   TEXT NOT NULL,
  params_json  TEXT NOT NULL,
  norm_hash    BLOB NOT NULL,
  approval_uid TEXT,
  rows_changed INTEGER,
  started_at   TEXT NOT NULL,
  finished_at  TEXT
);

CREATE TABLE fs_sources (
  fs_source_id INTEGER PRIMARY KEY,
  stream_id    INTEGER NOT NULL UNIQUE REFERENCES streams(stream_id),
  kind         TEXT NOT NULL CHECK (kind IN ('mft','usn','mft_csv','usn_csv','bodyfile')),
  host_id      INTEGER NOT NULL DEFAULT 0 REFERENCES hosts(host_id),
  volume       TEXT,
  scope        TEXT NOT NULL DEFAULT 'live',
  tz_basis     TEXT NOT NULL
);

-- $MFT 행. $SI와 $FN 시각 8개를 열로 두고 $SI < $FN 여부는 적재할 때 계산한다. 인용 키는 fs:<fs_uid hex>.
CREATE TABLE fs_rows (
  fs_id           INTEGER PRIMARY KEY,
  fs_uid          BLOB NOT NULL,                -- 16B SHA-256(stream_uid, entry, sequence, ordinal)[:16]
  fs_source_id    INTEGER NOT NULL REFERENCES fs_sources(fs_source_id),
  entry           INTEGER NOT NULL,
  sequence        INTEGER NOT NULL,
  ordinal         INTEGER NOT NULL DEFAULT 0,
  parent_entry    INTEGER,
  parent_sequence INTEGER,
  name            TEXT NOT NULL,
  path            TEXT,
  in_use          INTEGER NOT NULL,
  is_dir          INTEGER NOT NULL,
  size            INTEGER,
  si_created_us   INTEGER,
  si_modified_us  INTEGER,
  si_changed_us   INTEGER,
  si_accessed_us  INTEGER,
  fn_created_us   INTEGER,
  fn_modified_us  INTEGER,
  fn_changed_us   INTEGER,
  fn_accessed_us  INTEGER,
  si_lt_fn        INTEGER NOT NULL DEFAULT 0,
  usec_zero       INTEGER NOT NULL DEFAULT 0,
  attrs           TEXT,
  UNIQUE (fs_source_id, entry, sequence, ordinal)
);
CREATE UNIQUE INDEX fs_uid ON fs_rows(fs_uid);
CREATE INDEX fs_name     ON fs_rows(name COLLATE NOCASE);
CREATE INDEX fs_created  ON fs_rows(si_created_us) WHERE si_created_us IS NOT NULL;
CREATE INDEX fs_modified ON fs_rows(si_modified_us) WHERE si_modified_us IS NOT NULL;
CREATE INDEX fs_parent   ON fs_rows(fs_source_id, parent_entry);
CREATE INDEX fs_stomp    ON fs_rows(fs_source_id, si_created_us) WHERE si_lt_fn = 1;

CREATE TABLE usn_rows (
  usn_id          INTEGER PRIMARY KEY,
  usn_uid         BLOB NOT NULL,
  fs_source_id    INTEGER NOT NULL REFERENCES fs_sources(fs_source_id),
  usn             INTEGER NOT NULL,
  ts_us           INTEGER NOT NULL,
  entry           INTEGER NOT NULL,
  sequence        INTEGER NOT NULL,
  parent_entry    INTEGER,
  parent_sequence INTEGER,
  name            TEXT,
  reason_mask     INTEGER NOT NULL,
  attr_mask       INTEGER,
  UNIQUE (fs_source_id, usn)
);
CREATE UNIQUE INDEX usn_uid ON usn_rows(usn_uid);
CREATE INDEX usn_ts    ON usn_rows(ts_us);
CREATE INDEX usn_entry ON usn_rows(fs_source_id, entry, sequence);
CREATE INDEX usn_name  ON usn_rows(name COLLATE NOCASE);

-- 파일 행의 봉인 여부는 fs_sources.stream_id를 거쳐 본다. 그 연결을 다른 스트림으로 돌리면
-- 봉인된 스트림의 행을 지울 수 있게 되므로 연결 자체를 고정한다.
CREATE TRIGGER fs_sources_identity_frozen
BEFORE UPDATE OF fs_source_id, stream_id ON fs_sources
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE fs source identity'); END;

CREATE TRIGGER fs_sources_no_delete_sealed
BEFORE DELETE ON fs_sources
WHEN (SELECT sealed FROM streams WHERE stream_id = OLD.stream_id) = 1
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE sealed stream'); END;

-- 파일 행과 USN 행도 이벤트와 같은 규칙이다: 식별 열은 고정, 봉인된 스트림의 행은 지울 수 없다.
CREATE TRIGGER fs_rows_identity_frozen
BEFORE UPDATE OF fs_uid, fs_source_id, entry, sequence, ordinal ON fs_rows
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE fs row identity'); END;

CREATE TRIGGER fs_rows_no_delete_sealed
BEFORE DELETE ON fs_rows
WHEN (SELECT s.sealed FROM fs_sources f JOIN streams s ON s.stream_id = f.stream_id
      WHERE f.fs_source_id = OLD.fs_source_id) = 1
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE sealed stream'); END;

CREATE TRIGGER usn_rows_identity_frozen
BEFORE UPDATE OF usn_uid, fs_source_id, usn ON usn_rows
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE usn row identity'); END;

CREATE TRIGGER usn_rows_no_delete_sealed
BEFORE DELETE ON usn_rows
WHEN (SELECT s.sealed FROM fs_sources f JOIN streams s ON s.stream_id = f.stream_id
      WHERE f.fs_source_id = OLD.fs_source_id) = 1
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE sealed stream'); END;

CREATE TABLE nodes (
  node_id INTEGER PRIMARY KEY,
  kind    TEXT NOT NULL,
  key     TEXT NOT NULL,
  display TEXT,
  props   TEXT,
  UNIQUE (kind, key)
);

CREATE TABLE edges (
  edge_id        INTEGER PRIMARY KEY,
  src            INTEGER NOT NULL REFERENCES nodes(node_id),
  dst            INTEGER NOT NULL REFERENCES nodes(node_id),
  type           TEXT NOT NULL,
  basis          TEXT NOT NULL CHECK (basis IN ('direct_reference','cross_artifact_corroboration','temporal_hypothesis')),
  first_us       INTEGER,
  last_us        INTEGER,
  event_count    INTEGER NOT NULL,
  UNIQUE (src, dst, type, basis)
);
CREATE INDEX edges_dst ON edges(dst);

CREATE TABLE edge_events (
  edge_id  INTEGER NOT NULL REFERENCES edges(edge_id),
  event_id INTEGER NOT NULL REFERENCES events(event_id),
  PRIMARY KEY (edge_id, event_id)
) WITHOUT ROWID;
CREATE INDEX edge_events_event ON edge_events(event_id);

CREATE TABLE rulesets (
  ruleset_id INTEGER PRIMARY KEY,
  source     TEXT NOT NULL,
  license    TEXT NOT NULL,
  sha256     BLOB NOT NULL UNIQUE,
  loaded_at  TEXT NOT NULL
);

-- tags: Sigma 규칙의 태그(JSON 배열 글자, attack.t1059.001 등). 없으면 NULL(0008에서 추가, ALTER가 쓰는 모양 그대로).
CREATE TABLE rules (
  rule_id     INTEGER PRIMARY KEY,
  ruleset_id  INTEGER NOT NULL REFERENCES rulesets(ruleset_id),
  rule_uid    TEXT NOT NULL,
  title       TEXT NOT NULL,
  level       TEXT,
  author      TEXT,
  state       TEXT NOT NULL CHECK (state IN ('active','skipped')),
  skip_reason TEXT, tags TEXT,
  UNIQUE (ruleset_id, rule_uid),
  CHECK (state = 'active' OR skip_reason IS NOT NULL)
);

-- 외부 도구 실행 기록(0008). 사람이 경로를 정해 둔 도구(Hayabusa, EZ 도구, Plaso)를 원본의 사본에 돌린 것이다.
-- 출력은 input_stream_id를 부모로 하는 tool_output 스트림(output_stream_id)으로 들어간다: 리드와 "있음"에는 쓰고
-- "없음"의 근거로는 쓰지 않는다(unit_streams 트리거). 분석 DB의 tool_runs(AI 도구 호출 기록)와는 다른 표다.
CREATE TABLE external_tool_runs (
  tool_run_id      INTEGER PRIMARY KEY,
  job_uid          TEXT NOT NULL,
  tool             TEXT NOT NULL,
  tool_version     TEXT,
  tool_sha256      BLOB NOT NULL CHECK (length(tool_sha256) = 32),
  args_json        TEXT NOT NULL,
  input_stream_id  INTEGER NOT NULL REFERENCES streams(stream_id),
  input_sha256     BLOB NOT NULL CHECK (length(input_sha256) = 32),
  output_stream_id INTEGER REFERENCES streams(stream_id),
  output_sha256    BLOB CHECK (output_sha256 IS NULL OR length(output_sha256) = 32),
  exit_code        INTEGER,
  started_at       TEXT NOT NULL,
  finished_at      TEXT
);
CREATE INDEX external_tool_runs_input ON external_tool_runs(input_stream_id);

CREATE TABLE detections (
  detection_id INTEGER PRIMARY KEY,
  rule_id      INTEGER NOT NULL REFERENCES rules(rule_id),
  event_id     INTEGER NOT NULL REFERENCES events(event_id),
  matched      TEXT,
  UNIQUE (rule_id, event_id)
);
CREATE INDEX detections_event ON detections(event_id);

CREATE TABLE candidates (
  candidate_id   INTEGER PRIMARY KEY,
  candidate_uid  TEXT NOT NULL UNIQUE,
  kind           TEXT NOT NULL,
  target         TEXT NOT NULL,
  why            TEXT NOT NULL,
  score          REAL,
  first_seen_gen INTEGER NOT NULL,
  computed_gen   INTEGER NOT NULL,
  active         INTEGER NOT NULL DEFAULT 1,
  UNIQUE (kind, target)
);

CREATE TABLE derive_runs (
  derive_id    INTEGER PRIMARY KEY,
  kind         TEXT NOT NULL CHECK (kind IN ('rules','graph','candidates','anomaly')),
  generation   INTEGER NOT NULL,
  input_sha256 BLOB,
  state        TEXT NOT NULL CHECK (state IN ('running','finished','failed','cancelled')),
  rows_scanned INTEGER NOT NULL DEFAULT 0,
  rows_total   INTEGER,
  started_at   TEXT NOT NULL,
  finished_at  TEXT
);
```

## A.2 `analysis.sqlite`

쓰기: 뷰어(사람)와 MCP(AI). 엔진은 읽기만 한다. 표 29개.

```sql
-- db: analysis
-- analysis.sqlite: 뷰어(사람)와 MCP(AI)가 쓴다. 엔진은 읽기만 한다. 표 29개.
-- meta 필수 키: schema_family='casestrata2.analysis', schema_version, case_uid
-- 증거 참조는 정수 키가 아니라 인용 문자열(ev:, fs:, usn:)로 한다. 두 DB 사이에는 FK가 없다.
-- 사람 판정은 approvals의 행으로만 성립한다. 다른 표의 adopted_by, adopted_at은 표시용 사본이다.
-- 추가 전용 표는 수정 금지와 삭제 금지 트리거를 둘 다 가진다. INSERT OR REPLACE는 삭제 후 삽입이라
-- 삭제 트리거로 막는데, 그 삭제에 트리거가 걸리려면 연결에 recursive_triggers=ON이 있어야 한다(본문 3.3).
CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE seal_keys (
  key_id     INTEGER PRIMARY KEY,
  kdf        TEXT NOT NULL CHECK (kdf = 'scrypt'),
  kdf_params TEXT NOT NULL,
  salt       BLOB NOT NULL,
  verifier   BLOB NOT NULL,
  created_at TEXT NOT NULL,
  retired_at TEXT
);

-- 사람 판정은 전부 이 표의 행으로만 존재한다. mac = HMAC-SHA256(봉인 키, 정규형(mac를 뺀 모든 열, prev_mac 포함)).
CREATE TABLE approvals (
  seq            INTEGER PRIMARY KEY,           -- 1부터 빈틈 없이 증가
  approval_uid   TEXT NOT NULL UNIQUE,
  key_id         INTEGER NOT NULL REFERENCES seal_keys(key_id),
  target_kind    TEXT NOT NULL CHECK (target_kind IN ('hypothesis','expectation','candidate','pin',
                   'annotation','chain','chain_step','chain_link','report','evidence_root',
                   'source_manifest','ingest_request','reinterpretation','allowlist','seal_key',
                   'actor','review_note')),
  target_id      TEXT NOT NULL,
  decision       TEXT NOT NULL CHECK (decision IN ('accept','reject','needs_more','adopt','unrelated',
                   'seal','authorize','revoke','rekey','apply','dismiss')),
  note           TEXT,
  digest_version INTEGER NOT NULL,
  digest_input   TEXT NOT NULL,
  sealed_digest  BLOB NOT NULL,
  policy_hash    BLOB NOT NULL,
  approver       TEXT NOT NULL,
  approved_at    TEXT NOT NULL,
  prev_mac       BLOB NOT NULL,
  mac            BLOB NOT NULL
);
CREATE INDEX approvals_target ON approvals(target_kind, target_id, seq DESC);

CREATE TRIGGER approvals_no_update BEFORE UPDATE ON approvals
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE approvals'); END;
CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE approvals'); END;
CREATE TRIGGER approvals_gapless BEFORE INSERT ON approvals
WHEN NEW.seq <> (SELECT COALESCE(MAX(seq), 0) + 1 FROM approvals)
BEGIN SELECT RAISE(ABORT, 'E_SEAL_CHAIN seq must be gapless'); END;

CREATE TABLE report_snapshots (
  snapshot_id      INTEGER PRIMARY KEY,
  template_id      TEXT NOT NULL,
  sha256           BLOB NOT NULL UNIQUE,
  codec            INTEGER NOT NULL CHECK (codec IN (0,1,2)),
  body             BLOB NOT NULL,
  renderer_version TEXT NOT NULL,
  generation       INTEGER NOT NULL,
  created_at       TEXT NOT NULL
);
CREATE TRIGGER report_snapshots_no_update BEFORE UPDATE ON report_snapshots
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE report snapshot'); END;
CREATE TRIGGER report_snapshots_no_delete BEFORE DELETE ON report_snapshots
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE report snapshot'); END;

CREATE TABLE agent_sessions (
  session_id TEXT PRIMARY KEY,
  client     TEXT NOT NULL,
  transport  TEXT NOT NULL CHECK (transport IN ('stdio','http')),
  started_at TEXT NOT NULL,
  ended_at   TEXT
) WITHOUT ROWID;

CREATE TABLE tool_runs (
  run_id       INTEGER PRIMARY KEY,
  session_id   TEXT REFERENCES agent_sessions(session_id),
  actor        TEXT NOT NULL CHECK (actor IN ('ai','human')),
  tool_name    TEXT NOT NULL,
  params_json  TEXT NOT NULL,
  generation   INTEGER NOT NULL,
  total        INTEGER,
  total_kind   TEXT CHECK (total_kind IN ('exact','lower_bound','unknown')),
  scan_complete INTEGER CHECK (scan_complete IN (0,1)),
  error_code   TEXT,
  started_at   TEXT NOT NULL,
  finished_at  TEXT
);
CREATE INDEX tool_runs_session ON tool_runs(session_id, run_id);

CREATE TABLE focus_state (
  slot       TEXT PRIMARY KEY CHECK (slot IN ('human','ai')),
  payload    TEXT NOT NULL,
  updated_at TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE inv_hypotheses (
  hypothesis_id INTEGER PRIMARY KEY,
  hypothesis_uid TEXT NOT NULL UNIQUE,
  session_id    TEXT REFERENCES agent_sessions(session_id),
  parent_id     INTEGER REFERENCES inv_hypotheses(hypothesis_id),
  title         TEXT NOT NULL,
  statement     TEXT NOT NULL,
  rev           INTEGER NOT NULL DEFAULT 1,
  status        TEXT NOT NULL CHECK (status IN ('open','supported','refuted','inconclusive')),
  status_reason TEXT,
  origin        TEXT NOT NULL CHECK (origin IN ('ai','human')),
  created_at    TEXT NOT NULL,
  updated_at    TEXT NOT NULL
);

-- 기대 증거의 정의는 바꾸지 않고, 검사 결과는 inv_expectation_runs에 쌓는다.
CREATE TABLE inv_expectations (
  expectation_id  INTEGER PRIMARY KEY,
  expectation_uid TEXT NOT NULL UNIQUE,
  hypothesis_id   INTEGER NOT NULL REFERENCES inv_hypotheses(hypothesis_id),
  description     TEXT NOT NULL,
  polarity        TEXT NOT NULL CHECK (polarity IN ('expect_present','expect_absent')),
  template_id     TEXT,
  params_json     TEXT NOT NULL,
  predicate_json  TEXT,
  origin          TEXT NOT NULL CHECK (origin IN ('ai','human')),
  created_at      TEXT NOT NULL,
  CHECK (template_id IS NOT NULL OR predicate_json IS NOT NULL)
);
CREATE TRIGGER inv_expectations_no_update BEFORE UPDATE ON inv_expectations
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE expectation definition'); END;
CREATE TRIGGER inv_expectations_no_delete BEFORE DELETE ON inv_expectations
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE expectation definition'); END;

CREATE TABLE inv_expectation_runs (
  run_id         INTEGER PRIMARY KEY,
  expectation_id INTEGER NOT NULL REFERENCES inv_expectations(expectation_id),
  result         TEXT NOT NULL CHECK (result IN ('present','absent','unverifiable')),
  reasons_json   TEXT NOT NULL,                 -- 구조화된 사유 배열(본문 9.6). 자유 문장이 아니다
  hits_total     INTEGER NOT NULL,
  scan_complete  INTEGER NOT NULL CHECK (scan_complete IN (0,1)),
  coverage_basis TEXT NOT NULL CHECK (coverage_basis IN ('observed','declared','none')),
  coverage_json  TEXT NOT NULL,
  policy_hash    BLOB NOT NULL,
  policy_origin  TEXT NOT NULL CHECK (policy_origin IN ('builtin','custom')),
  generation     INTEGER NOT NULL,
  checked_at     TEXT NOT NULL,
  CHECK (json_valid(reasons_json) AND json_type(reasons_json) = 'array'),
  CHECK (result <> 'unverifiable' OR json_array_length(reasons_json) > 0),
  CHECK (result <> 'absent' OR (hits_total = 0 AND scan_complete = 1 AND coverage_basis = 'observed'))
);
CREATE INDEX inv_expectation_runs_exp ON inv_expectation_runs(expectation_id, run_id DESC);
CREATE TRIGGER inv_expectation_runs_absent_needs_template BEFORE INSERT ON inv_expectation_runs
WHEN NEW.result = 'absent'
 AND (SELECT template_id FROM inv_expectations WHERE expectation_id = NEW.expectation_id) IS NULL
BEGIN SELECT RAISE(ABORT, 'E_ABSENT_POLICY absent requires a server template'); END;
CREATE TRIGGER inv_expectation_runs_no_update BEFORE UPDATE ON inv_expectation_runs
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE expectation run'); END;
CREATE TRIGGER inv_expectation_runs_no_delete BEFORE DELETE ON inv_expectation_runs
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE expectation run'); END;

CREATE TABLE inv_citations (
  citation_id INTEGER PRIMARY KEY,
  target_kind TEXT NOT NULL,
  target_id   TEXT NOT NULL,
  cite        TEXT NOT NULL,
  cite_rev    INTEGER NOT NULL,
  stance      TEXT NOT NULL CHECK (stance IN ('supports','refutes','context')),
  note        TEXT,
  origin      TEXT NOT NULL CHECK (origin IN ('ai','human')),
  created_at  TEXT NOT NULL,
  CHECK (cite GLOB 'ev:*' OR cite GLOB 'fs:*' OR cite GLOB 'usn:*')
);
CREATE INDEX inv_citations_target ON inv_citations(target_kind, target_id);
CREATE INDEX inv_citations_cite   ON inv_citations(cite);

CREATE TABLE inv_reviews (
  review_id    INTEGER PRIMARY KEY,
  approval_uid TEXT NOT NULL UNIQUE REFERENCES approvals(approval_uid),
  target_kind  TEXT NOT NULL,
  target_id    TEXT NOT NULL,
  verdict      TEXT NOT NULL CHECK (verdict IN ('accept','reject','needs_more')),
  note         TEXT,
  created_at   TEXT NOT NULL
);
CREATE INDEX inv_reviews_target ON inv_reviews(target_kind, target_id, review_id DESC);

-- 수사 분기점의 선택지와 이유. 추가 전용.
CREATE TABLE inv_decisions (
  decision_id   INTEGER PRIMARY KEY,
  session_id    TEXT REFERENCES agent_sessions(session_id),
  step_num      INTEGER,
  hypothesis_id INTEGER REFERENCES inv_hypotheses(hypothesis_id),
  question      TEXT NOT NULL,
  options_json  TEXT NOT NULL,
  chosen        TEXT NOT NULL,
  rationale     TEXT NOT NULL,
  origin        TEXT NOT NULL CHECK (origin IN ('ai','human')),
  created_at    TEXT NOT NULL
);
CREATE INDEX inv_decisions_hyp ON inv_decisions(hypothesis_id);
CREATE TRIGGER inv_decisions_no_update BEFORE UPDATE ON inv_decisions
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE decision record'); END;
CREATE TRIGGER inv_decisions_no_delete BEFORE DELETE ON inv_decisions
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE decision record'); END;

-- AI나 사람이 적은 확인 불가 공백. reason 어휘는 9.3의 사유 코드와 같고, coverage_json은 9.6의 사유 항목 구조다.
CREATE TABLE inv_gaps (
  gap_id        INTEGER PRIMARY KEY,
  hypothesis_id INTEGER REFERENCES inv_hypotheses(hypothesis_id),
  description   TEXT NOT NULL,
  reason        TEXT NOT NULL CHECK (reason IN ('not_collected','log_not_retained','log_gap','log_cleared',
                  'incomplete_ingest','parser_gap','event_not_logged','ambiguous_time','scan_incomplete',
                  'derived_source','out_of_scope','other')),
  coverage_json TEXT NOT NULL CHECK (json_valid(coverage_json)),
  origin        TEXT NOT NULL CHECK (origin IN ('ai','human')),
  session_id    TEXT REFERENCES agent_sessions(session_id),
  created_at    TEXT NOT NULL
);
CREATE INDEX inv_gaps_hyp ON inv_gaps(hypothesis_id);
CREATE TRIGGER inv_gaps_no_update BEFORE UPDATE ON inv_gaps
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE gap record'); END;
CREATE TRIGGER inv_gaps_no_delete BEFORE DELETE ON inv_gaps
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE gap record'); END;

-- 체인 검증과 재검증 기록. origin의 system은 뷰어·MCP 프로세스 안의 결정론 검사기다. 추가 전용.
CREATE TABLE inv_checks (
  check_id    INTEGER PRIMARY KEY,
  target_kind TEXT NOT NULL,
  target_id   TEXT NOT NULL,
  check_kind  TEXT NOT NULL,
  result      TEXT NOT NULL CHECK (result IN ('pass','warn','fail')),
  detail      TEXT,
  cites_json  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(cites_json)),
  origin      TEXT NOT NULL CHECK (origin IN ('system','ai','human')),
  session_id  TEXT REFERENCES agent_sessions(session_id),
  generation  INTEGER NOT NULL,
  created_at  TEXT NOT NULL
);
CREATE INDEX inv_checks_target ON inv_checks(target_kind, target_id, check_id DESC);
CREATE TRIGGER inv_checks_no_update BEFORE UPDATE ON inv_checks
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE check record'); END;
CREATE TRIGGER inv_checks_no_delete BEFORE DELETE ON inv_checks
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE check record'); END;

-- 남은 후보의 사람 처리. candidates는 증거 DB의 파생 표라 candidate_uid 문자열로 가리킨다.
-- approvals.decision과의 대응: linked=accept, unrelated=unrelated, more=needs_more.
CREATE TABLE candidate_reviews (
  review_id     INTEGER PRIMARY KEY,
  approval_uid  TEXT NOT NULL UNIQUE REFERENCES approvals(approval_uid),
  candidate_uid TEXT NOT NULL,
  decision      TEXT NOT NULL CHECK (decision IN ('linked','unrelated','more')),
  reason        TEXT,
  linked_to     TEXT,
  created_at    TEXT NOT NULL,
  CHECK (decision <> 'unrelated' OR (reason IS NOT NULL AND reason <> ''))
);
CREATE INDEX candidate_reviews_cand ON candidate_reviews(candidate_uid, review_id DESC);

-- AI의 연결 제안. 후보를 처리하지는 못한다. 추가 전용.
CREATE TABLE candidate_proposals (
  proposal_id   INTEGER PRIMARY KEY,
  candidate_uid TEXT NOT NULL,
  proposal      TEXT NOT NULL,
  link_key      TEXT,
  cites_json    TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(cites_json)),
  session_id    TEXT REFERENCES agent_sessions(session_id),
  created_at    TEXT NOT NULL
);
CREATE INDEX candidate_proposals_cand ON candidate_proposals(candidate_uid, proposal_id DESC);
CREATE TRIGGER candidate_proposals_no_update BEFORE UPDATE ON candidate_proposals
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE candidate proposal'); END;
CREATE TRIGGER candidate_proposals_no_delete BEFORE DELETE ON candidate_proposals
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE candidate proposal'); END;

-- 수사 보드. rev는 본문이 바뀌면 증가하고 승인 다이제스트의 재료다.
CREATE TABLE pins (
  pin_id     INTEGER PRIMARY KEY,
  pin_uid    TEXT NOT NULL UNIQUE,
  cite       TEXT NOT NULL,
  cite_rev   INTEGER NOT NULL,
  title      TEXT NOT NULL,
  tag        TEXT,
  note       TEXT,
  rev        INTEGER NOT NULL DEFAULT 1,
  origin     TEXT NOT NULL CHECK (origin IN ('ai','human')),
  adopted_by TEXT,
  adopted_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  CHECK (cite GLOB 'ev:*' OR cite GLOB 'fs:*' OR cite GLOB 'usn:*')
);
CREATE INDEX pins_cite ON pins(cite);

CREATE TABLE annotations (
  annotation_id  INTEGER PRIMARY KEY,
  annotation_uid TEXT NOT NULL UNIQUE,
  cite           TEXT NOT NULL,
  kind           TEXT NOT NULL CHECK (kind IN ('comment','tag','ioc')),
  tag            TEXT,
  comment        TEXT,
  ioc_type       TEXT,
  ioc_value      TEXT,
  author         TEXT NOT NULL,
  origin         TEXT NOT NULL CHECK (origin IN ('ai','human')),
  adopted_by     TEXT,
  adopted_at     TEXT,
  created_at     TEXT NOT NULL,
  CHECK (cite GLOB 'ev:*' OR cite GLOB 'fs:*' OR cite GLOB 'usn:*'),
  CHECK (kind <> 'ioc' OR (ioc_type IS NOT NULL AND ioc_value IS NOT NULL))
);
CREATE INDEX annotations_cite ON annotations(cite);

CREATE TABLE saved_searches (
  search_id   INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  params_json TEXT NOT NULL CHECK (json_valid(params_json)),
  author      TEXT NOT NULL,
  created_at  TEXT NOT NULL
);

CREATE TABLE causal_chains (
  chain_id    INTEGER PRIMARY KEY,
  chain_uid   TEXT NOT NULL UNIQUE,
  name        TEXT NOT NULL,
  description TEXT,
  rev         INTEGER NOT NULL DEFAULT 1,
  origin      TEXT NOT NULL CHECK (origin IN ('ai','human')),
  adopted_by  TEXT,
  adopted_at  TEXT,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

-- technique: MITRE ATT&CK 기법 ID(0004에서 추가, ALTER가 쓰는 모양 그대로).
CREATE TABLE chain_steps (
  step_id    INTEGER PRIMARY KEY,
  step_uid   TEXT NOT NULL UNIQUE,
  chain_id   INTEGER NOT NULL REFERENCES causal_chains(chain_id) ON DELETE CASCADE,
  position   INTEGER NOT NULL,
  stage      TEXT,
  cite       TEXT NOT NULL,
  cite_rev   INTEGER NOT NULL,
  title      TEXT NOT NULL,
  summary    TEXT,
  rev        INTEGER NOT NULL DEFAULT 1,
  origin     TEXT NOT NULL CHECK (origin IN ('ai','human')),
  adopted_by TEXT,
  adopted_at TEXT, technique TEXT
  CHECK (technique IS NULL OR technique GLOB 'T[0-9][0-9][0-9][0-9]'
         OR technique GLOB 'T[0-9][0-9][0-9][0-9].[0-9][0-9][0-9]'),
  CHECK (cite GLOB 'ev:*' OR cite GLOB 'fs:*' OR cite GLOB 'usn:*')
);
CREATE INDEX chain_steps_chain ON chain_steps(chain_id, position);

-- 근거 등급과 사유가 없는 인과 연결은 만들 수 없다.
CREATE TABLE chain_links (
  link_id      INTEGER PRIMARY KEY,
  link_uid     TEXT NOT NULL UNIQUE,
  chain_id     INTEGER NOT NULL REFERENCES causal_chains(chain_id) ON DELETE CASCADE,
  from_step_id INTEGER NOT NULL REFERENCES chain_steps(step_id) ON DELETE CASCADE,
  to_step_id   INTEGER NOT NULL REFERENCES chain_steps(step_id) ON DELETE CASCADE,
  basis        TEXT NOT NULL CHECK (basis IN ('direct_reference','cross_artifact_corroboration',
                 'temporal_hypothesis')),
  rationale    TEXT NOT NULL CHECK (rationale <> ''),
  rev          INTEGER NOT NULL DEFAULT 1,
  origin       TEXT NOT NULL CHECK (origin IN ('ai','human')),
  adopted_by   TEXT,
  adopted_at   TEXT,
  CHECK (from_step_id <> to_step_id)
);
CREATE INDEX chain_links_chain ON chain_links(chain_id);
CREATE INDEX chain_links_from  ON chain_links(from_step_id);
CREATE INDEX chain_links_to    ON chain_links(to_step_id);

-- 킬체인 단계와 추론 원장(가설, 판단, 인용)의 양방향 연결.
CREATE TABLE chain_step_refs (
  ref_id      INTEGER PRIMARY KEY,
  step_id     INTEGER NOT NULL REFERENCES chain_steps(step_id) ON DELETE CASCADE,
  target_kind TEXT NOT NULL,
  target_id   TEXT NOT NULL,
  note        TEXT,
  origin      TEXT NOT NULL CHECK (origin IN ('ai','human')),
  created_at  TEXT NOT NULL,
  UNIQUE (step_id, target_kind, target_id)
);
CREATE INDEX chain_step_refs_target ON chain_step_refs(target_kind, target_id);

-- 사건 메모리: 핵심 자산, 플레이북, 위협 모델 가정, 정상 예외(allowlist).
-- 정상 예외는 남은 후보를 지우는 효과가 있으므로 사람 승인이 있어야 한다.
CREATE TABLE case_memory (
  memory_id    INTEGER PRIMARY KEY,
  entry_type   TEXT NOT NULL,
  key_text     TEXT NOT NULL,
  value_json   TEXT NOT NULL CHECK (json_valid(value_json)),
  note         TEXT,
  origin       TEXT NOT NULL CHECK (origin IN ('ai','human')),
  approval_uid TEXT REFERENCES approvals(approval_uid),
  created_at   TEXT NOT NULL,
  UNIQUE (entry_type, key_text),
  CHECK (entry_type <> 'allowlist' OR approval_uid IS NOT NULL)
);

-- 보고서 절의 버전 이력. 추가 전용. 잠금 절(auto_gaps_candidates)은 저장하지 않고 렌더링할 때 집계한다.
-- negative_claims_json은 "흔적 없음" 주장이 근거로 삼은 absent 검사 결과의 목록이다(본문 9.4).
CREATE TABLE report_sections (
  section_row_id       INTEGER PRIMARY KEY,
  template_id          TEXT NOT NULL,
  section_id           TEXT NOT NULL CHECK (section_id <> 'auto_gaps_candidates'),
  version              INTEGER NOT NULL,
  title                TEXT NOT NULL,
  body                 TEXT NOT NULL,
  negative_claims_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(negative_claims_json)),
  origin               TEXT NOT NULL CHECK (origin IN ('ai','human')),
  author               TEXT NOT NULL,
  created_at           TEXT NOT NULL,
  UNIQUE (template_id, section_id, version)
);
CREATE TRIGGER report_sections_no_update BEFORE UPDATE ON report_sections
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE report section version'); END;
CREATE TRIGGER report_sections_no_delete BEFORE DELETE ON report_sections
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE report section version'); END;

-- 외부 정적 분석·역분석 결과의 앵커. 대상 파일의 SHA-256이 없으면 받지 않는다.
CREATE TABLE static_findings (
  finding_id    INTEGER PRIMARY KEY,
  finding_uid   TEXT NOT NULL UNIQUE,
  source_tool   TEXT NOT NULL,
  target_name   TEXT,
  target_path   TEXT,
  target_sha256 TEXT NOT NULL CHECK (length(target_sha256) = 64),
  finding_type  TEXT NOT NULL,
  severity      TEXT,
  summary       TEXT NOT NULL,
  iocs_json     TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(iocs_json)),
  details_json  TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(details_json)),
  origin        TEXT NOT NULL CHECK (origin IN ('ai','human')),
  created_at    TEXT NOT NULL
);
CREATE INDEX static_findings_sha ON static_findings(target_sha256);

-- 공격 영역별 커버리지 상태.
CREATE TABLE coverage_matrix (
  domain            TEXT PRIMARY KEY,
  status            TEXT NOT NULL,
  cites_json        TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(cites_json)),
  query_proofs_json TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(query_proofs_json)),
  note              TEXT,
  origin            TEXT NOT NULL CHECK (origin IN ('ai','human')),
  updated_at        TEXT NOT NULL
) WITHOUT ROWID;

-- Skeptic 반증 감사의 스냅숏. 추가 전용.
CREATE TABLE audit_reports (
  audit_id           INTEGER PRIMARY KEY,
  chain_uid          TEXT,
  verdict            TEXT NOT NULL,
  passed_checks_json TEXT NOT NULL CHECK (json_valid(passed_checks_json)),
  blockers_json      TEXT NOT NULL CHECK (json_valid(blockers_json)),
  warnings_json      TEXT NOT NULL CHECK (json_valid(warnings_json)),
  generation         INTEGER NOT NULL,
  created_at         TEXT NOT NULL
);
CREATE TRIGGER audit_reports_no_update BEFORE UPDATE ON audit_reports
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE audit report'); END;
CREATE TRIGGER audit_reports_no_delete BEFORE DELETE ON audit_reports
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE audit report'); END;

-- 수사 지도의 재료(Phase E). AI 탐색 단계, 공격자 구분, AI 교차 검토 의견.
CREATE TABLE explore_steps (
  step_id     INTEGER PRIMARY KEY,
  session_id  TEXT REFERENCES agent_sessions(session_id),
  run_id      INTEGER NOT NULL UNIQUE REFERENCES tool_runs(run_id),
  tool_name   TEXT NOT NULL,
  from_refs   TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(from_refs) AND json_type(from_refs) = 'array'),
  because     TEXT,
  found_refs  TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(found_refs) AND json_type(found_refs) = 'array'),
  found_count INTEGER NOT NULL CHECK (found_count >= 0),
  dead_end    INTEGER NOT NULL CHECK (dead_end IN (0,1)),
  created_at  TEXT NOT NULL
);
CREATE INDEX explore_steps_session ON explore_steps(session_id, step_id);
CREATE TRIGGER explore_steps_no_update BEFORE UPDATE ON explore_steps
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE explore step'); END;
CREATE TRIGGER explore_steps_no_delete BEFORE DELETE ON explore_steps
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE explore step'); END;

CREATE TABLE actors (
  actor_id   INTEGER PRIMARY KEY,
  actor_uid  TEXT NOT NULL UNIQUE,
  name       TEXT NOT NULL,
  color      INTEGER NOT NULL DEFAULT 0 CHECK (color BETWEEN 0 AND 9),
  rationale  TEXT,
  rev        INTEGER NOT NULL DEFAULT 1,
  origin     TEXT NOT NULL CHECK (origin IN ('ai','human')),
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE actor_members (
  member_id  INTEGER PRIMARY KEY,
  actor_id   INTEGER NOT NULL REFERENCES actors(actor_id) ON DELETE CASCADE,
  ref        TEXT NOT NULL CHECK (length(ref) BETWEEN 3 AND 300),
  origin     TEXT NOT NULL CHECK (origin IN ('ai','human')),
  created_at TEXT NOT NULL,
  UNIQUE (actor_id, ref)
);
CREATE INDEX actor_members_ref ON actor_members(ref);

CREATE TABLE review_notes (
  note_id    INTEGER PRIMARY KEY,
  note_uid   TEXT NOT NULL UNIQUE,
  session_id TEXT REFERENCES agent_sessions(session_id),
  target_ref TEXT,
  kind       TEXT NOT NULL CHECK (kind IN ('missing_candidate','weak_link','contradiction','other')),
  body       TEXT NOT NULL,
  cites      TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(cites) AND json_type(cites) = 'array'),
  created_at TEXT NOT NULL
);
CREATE TRIGGER review_notes_no_update BEFORE UPDATE ON review_notes
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE review note'); END;
CREATE TRIGGER review_notes_no_delete BEFORE DELETE ON review_notes
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE review note'); END;
```

## A.3 `control.sqlite`

작업 큐와 엔진 상태. 진실의 기준은 사건 DB이고 이 파일은 대기열이다. 표 4개.

```sql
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
```
