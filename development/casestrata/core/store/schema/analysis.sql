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
