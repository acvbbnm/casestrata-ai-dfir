-- db: evidence
-- 규칙의 태그와 외부 도구 실행 기록(2026-12-01, 고도화 Phase 3-2).
-- tags: Sigma 규칙이 적은 태그(`attack.t1059.001` 같은 ATT&CK 표기)를 JSON 배열 글자로 둔다. 없으면 NULL이다.
-- external_tool_runs: 사람이 경로를 정해 둔 외부 도구(Hayabusa, EZ 도구, Plaso)를 원본의 사본에 돌린 기록이다.
-- 도구의 판과 실행 파일 해시, 넘긴 인자, 입력과 출력의 해시, 종료 코드를 남긴다. 출력은 입력 스트림을
-- 부모로 하는 tool_output 스트림으로 들어간다. 분석 DB의 tool_runs(AI 도구 호출 기록)와는 다른 표다.

ALTER TABLE rules ADD COLUMN tags TEXT;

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
