-- db: analysis
-- Phase E(설계 docs/design/PHASE_E_PLAN.md): 수사 지도의 재료.
-- explore_steps: MCP 도구 호출마다 AI가 어디서 출발해(from_refs) 왜(because) 무엇을 찾았나(found_refs).
-- actors, actor_members: 공격자 구분. AI가 제안하고 사람이 승인 체인으로 채택한다.
-- review_notes: AI가 분석가의 결론에 다는 교차 검토 의견. 처리(반영·무시)는 승인 체인이다.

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

-- approvals: 대상 종류에 actor(공격자 채택)와 review_note(교차 검토 의견 처리), 결정에 apply·dismiss를 더한다.
-- CHECK는 ALTER로 바꿀 수 없어 표를 다시 만든다. 이름을 바꾸지 않고(다른 표의 참조가 그대로 남게)
-- 사본에 옮긴 뒤 같은 이름으로 다시 만든다. 체인의 행은 한 바이트도 바뀌지 않는다.
CREATE TABLE approvals_copy AS SELECT * FROM approvals;
DROP TABLE approvals;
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
INSERT INTO approvals SELECT * FROM approvals_copy ORDER BY seq;
DROP TABLE approvals_copy;
CREATE INDEX approvals_target ON approvals(target_kind, target_id, seq DESC);
CREATE TRIGGER approvals_no_update BEFORE UPDATE ON approvals
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE approvals'); END;
CREATE TRIGGER approvals_no_delete BEFORE DELETE ON approvals
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE approvals'); END;
CREATE TRIGGER approvals_gapless BEFORE INSERT ON approvals
WHEN NEW.seq <> (SELECT COALESCE(MAX(seq), 0) + 1 FROM approvals)
BEGIN SELECT RAISE(ABORT, 'E_SEAL_CHAIN seq must be gapless'); END;
