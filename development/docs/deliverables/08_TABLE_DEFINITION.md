# 테이블 정의서

## 1. 읽는 법

- 표마다 물리명(SQL 이름), 논리명, 역할을 적고, 컬럼을 정의 순서대로 나열한다.
- 키: `PK` 기본 키, `FK` 외래 키(참조 표와 열), `UK` 한 열짜리 유일 제약. 여러 열의 유일 제약은 표 아래 "표 제약"에 적는다.
- Null: `N`은 NOT NULL(값 필수), `Y`는 Null 허용. 기본값은 SQL 그대로다.
- 제약·코드값: 컬럼에 걸린 CHECK를 SQL 그대로 옮긴다. `IN (...)` 목록이 그 컬럼의 코드값이다.
- 시각 컬럼 `*_us`는 1970-01-01 UTC부터의 마이크로초다. `*_at`은 ISO 8601 문자열이다.
- 추가 전용 표(승인, 검사 결과, 의견 등)의 수정·삭제 금지와 봉인 뒤 변경 금지는 트리거로 강제한다. 트리거 목록은 설계 명세 부록(`docs/spec/05a_SCHEMA_DDL.md`)에 있다.

사건 폴더 하나에 DB 3개, 표 66개가 있다(FTS5 내부 표 4개는 셈에서 뺀다).

## 2. evidence.sqlite (증거 DB)

쓰는 주체: 엔진만. 뷰어와 MCP는 읽기 전용으로 연다. 표 29개.

### `meta` 메타 정보

역할: 스키마 계열과 버전, `case_uid`, `generation`

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `key` | 키 | TEXT | PK UK | N |  |  |
| 2 | `value` | 값 | TEXT |  | N |  |  |

### `evidence_roots` 증거 루트

역할: 사람이 등록한 증거 루트. 라벨이 계보 문자열의 시작점이다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `root_id` | 루트 번호 | INTEGER | PK | N |  |  |
| 2 | `label` | 라벨 | TEXT | UK | N |  |  |
| 3 | `kind` | 종류 | TEXT |  | N |  | `kind IN ('dir','file','archive')` |
| 4 | `registered_path` | 등록 경로 | TEXT |  | N |  |  |
| 5 | `approval_uid` | 승인 ID | TEXT |  | N |  |  |
| 6 | `registered_at` | 등록 시각 | TEXT |  | N |  |  |
| 7 | `source_class` | 출처 종류 | TEXT |  | N | `'collection'` | `source_class IN ('collection','query_export')` |

### `source_manifests` 내보내기 조건 선언

역할: 파생 출처의 내보내기 조건 선언(제품, 질의, 기간, 호스트, 필터 유무)

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `manifest_id` | 선언 번호 | INTEGER | PK | N |  |  |
| 2 | `root_id` | 루트 번호 | INTEGER | FK → `evidence_roots(root_id)` | N |  |  |
| 3 | `rel_path` | 상대 경로 | TEXT |  | N | `''` |  |
| 4 | `product` | 제품 | TEXT |  | N |  |  |
| 5 | `query_text` | 질의문 | TEXT |  | Y |  |  |
| 6 | `window_from_us` | 검사 창 시작(UTC µs) | INTEGER |  | Y |  |  |
| 7 | `window_to_us` | 검사 창 끝(UTC µs) | INTEGER |  | Y |  |  |
| 8 | `hosts_json` | 호스트 목록(JSON) | TEXT |  | N |  |  |
| 9 | `filter_kind` | 필터 종류 | TEXT |  | N |  | `filter_kind IN ('none','filtered','unknown')` |
| 10 | `exported_at` | 내보낸 시각 | TEXT |  | Y |  |  |
| 11 | `exported_by` | 내보낸 도구 | TEXT |  | Y |  |  |
| 12 | `approval_uid` | 승인 ID | TEXT |  | N |  |  |
| 13 | `registered_at` | 등록 시각 | TEXT |  | N |  |  |

표 제약:

- `CHECK (json_valid(hosts_json))`
- `CHECK (filter_kind <> 'none' OR (window_from_us IS NOT NULL AND window_to_us IS NOT NULL AND window_from_us <= window_to_us))`

### `imports` 적재 실행

역할: 적재 실행 한 번. 엔진 버전과 정규화 설정 해시를 남긴다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `import_id` | 적재 실행 번호 | INTEGER | PK | N |  |  |
| 2 | `root_id` | 루트 번호 | INTEGER | FK → `evidence_roots(root_id)` | N |  |  |
| 3 | `job_uid` | 작업 ID | TEXT | UK | N |  |  |
| 4 | `engine_version` | 엔진 판 | TEXT |  | N |  |  |
| 5 | `norm_hash` | 정규화 설정 해시 | BLOB |  | N |  |  |
| 6 | `state` | 상태 | TEXT |  | N |  | `state IN ('discovering','running','finished','cancelled','crashed')` |
| 7 | `started_at` | 시작 시각 | TEXT |  | N |  |  |
| 8 | `finished_at` | 끝난 시각 | TEXT |  | Y |  |  |

### `hosts` 호스트

역할: 정규화한 호스트. 시간대 이름과 그 근거

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `host_id` | 호스트 번호 | INTEGER | PK | N |  |  |
| 2 | `name` | 이름 | TEXT | UK | N |  |  |
| 3 | `fqdn` | 정규 도메인 이름 | TEXT |  | Y |  |  |
| 4 | `tz_name` | 시간대 이름 | TEXT |  | Y |  |  |
| 5 | `tz_basis` | 시간대 근거 | TEXT |  | Y |  | `tz_basis IN ('host_config','user_override')` |
| 6 | `tz_evidence` | 시간대 근거 출처 | TEXT |  | Y |  |  |

### `host_aliases` 호스트 별칭

역할: 별칭과 FQDN의 대응, 근거

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `alias` | 별칭 | TEXT | PK UK | N |  |  |
| 2 | `host_id` | 호스트 번호 | INTEGER | FK → `hosts(host_id)` | N |  |  |
| 3 | `basis` | 근거 등급 | TEXT |  | N |  |  |

### `streams` 스트림 원장

역할: 스트림 원장. 발견 즉시 `pending`으로 올라온다. 해시, 계보, 출처 종류, 상태, 봉인 여부

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `stream_id` | 스트림 번호 | INTEGER | PK | N |  |  |
| 2 | `stream_uid` | 스트림 ID | BLOB | UK | Y |  |  |
| 3 | `root_id` | 루트 번호 | INTEGER | FK → `evidence_roots(root_id)` | N |  |  |
| 4 | `parent_stream_id` | 상위 스트림 번호 | INTEGER | FK → `streams(stream_id)` | Y |  |  |
| 5 | `duplicate_of` | 같은 내용의 스트림 | INTEGER | FK → `streams(stream_id)` | Y |  |  |
| 6 | `lineage` | 계보 | TEXT |  | N |  |  |
| 7 | `byte_size` | 바이트 크기 | INTEGER |  | Y |  |  |
| 8 | `sha256` | SHA-256 | BLOB |  | Y |  |  |
| 9 | `artifact_guess` | 추정 아티팩트 | TEXT |  | Y |  |  |
| 10 | `origin` | 출처 | TEXT |  | N | `'original'` | `origin IN ('original','tool_output','query_export')` |
| 11 | `host_id` | 호스트 번호 | INTEGER | FK → `hosts(host_id)` | N | `0` |  |
| 12 | `host_basis` | 호스트 근거 | TEXT |  | Y |  |  |
| 13 | `parser` | 파서 | TEXT |  | Y |  |  |
| 14 | `parser_version` | 파서 판 | TEXT |  | Y |  |  |
| 15 | `fidelity` | 보존 수준 | TEXT |  | Y |  | `fidelity IN ('structured','raw_only')` |
| 16 | `state` | 상태 | TEXT |  | N |  | `state IN ('pending','running','completed','partial','failed', 'unsupported','parser_missing','blocked','cancelled','rebuilding')` |
| 17 | `state_reason` | 상태 사유 | TEXT |  | Y |  |  |
| 18 | `attempts` | 시도 횟수 | INTEGER |  | N | `0` |  |
| 19 | `records_ok` | 성공 레코드 수 | INTEGER |  | N | `0` |  |
| 20 | `records_failed` | 실패 레코드 수 | INTEGER |  | N | `0` |  |
| 21 | `events_emitted` | 낸 이벤트 수 | INTEGER |  | N | `0` |  |
| 22 | `sealed` | 봉인 여부 | INTEGER |  | N | `0` | `sealed IN (0,1)` |
| 23 | `discovered_at` | 발견 시각 | TEXT |  | N |  |  |
| 24 | `finished_at` | 끝난 시각 | TEXT |  | Y |  |  |
| 25 | `sha1` | SHA-1 | BLOB |  | Y |  | `sha1 IS NULL OR length(sha1) = 20` |

표 제약:

- `CHECK (sealed = 0 OR state IN ('completed','partial'))`
- `CHECK (sealed = 0 OR (stream_uid IS NOT NULL AND sha256 IS NOT NULL))`

### `import_streams` 적재-스트림 연결

역할: 적재 실행과 스트림의 다대다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `import_id` | 적재 실행 번호 | INTEGER | PK FK → `imports(import_id)` | N |  |  |
| 2 | `stream_id` | 스트림 번호 | INTEGER | PK FK → `streams(stream_id)` | N |  |  |
| 3 | `outcome` | 결과(성공·실패) | TEXT |  | N |  | `outcome IN ('processed','skipped_same_content')` |

### `ingest_warnings` 적재 경고

역할: (스트림, 종류, 사유)로 집계한 경고. 건수, 첫·끝 위치, 표본

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `warning_id` | 경고 번호 | INTEGER | PK | N |  |  |
| 2 | `stream_id` | 스트림 번호 | INTEGER | FK → `streams(stream_id)` | N |  |  |
| 3 | `kind` | 종류 | TEXT |  | N |  | `kind IN ('extraction','recovery','timelining','normalization', 'coverage','parser_missing','blocked','poison','source_changed','archive_budget')` |
| 4 | `severity` | 심각도 | TEXT |  | N |  | `severity IN ('info','degraded','blocking')` |
| 5 | `reason` | 사유 | TEXT |  | N |  |  |
| 6 | `count` | 건수 | INTEGER |  | N | `1` |  |
| 7 | `first_ref` | 첫 위치 | TEXT |  | Y |  |  |
| 8 | `last_ref` | 끝 위치 | TEXT |  | Y |  |  |
| 9 | `sample_json` | 표본(JSON) | TEXT |  | Y |  |  |

표 제약:

- `UNIQUE (stream_id, kind, reason)`

### `log_units` 로그 단위

역할: 로그 단위 = (호스트, 아티팩트, 채널, 수집 범위). 부재 판정과 커버리지의 기준

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `unit_id` | 로그 단위 번호 | INTEGER | PK | N |  |  |
| 2 | `host_id` | 호스트 번호 | INTEGER | FK → `hosts(host_id)` | N | `0` |  |
| 3 | `artifact` | 아티팩트 종류 | TEXT |  | N |  |  |
| 4 | `channel` | 채널 | TEXT |  | N | `''` |  |
| 5 | `scope` | 범위 | TEXT |  | N | `'live'` |  |
| 6 | `first_us` | 첫 시각(UTC µs) | INTEGER |  | Y |  |  |
| 7 | `last_us` | 끝 시각(UTC µs) | INTEGER |  | Y |  |  |
| 8 | `event_count` | 이벤트 수 | INTEGER |  | N | `0` |  |
| 9 | `coverage_basis` | 커버리지 근거 | TEXT |  | N | `'observed'` | `coverage_basis IN ('observed','declared','none')` |

표 제약:

- `UNIQUE (host_id, artifact, channel, scope)`

### `unit_streams` 로그 단위-스트림 연결

역할: 로그 단위와 스트림의 다대다. 스트림별 첫·끝 시각과 건수, 적용된 선언

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `unit_id` | 로그 단위 번호 | INTEGER | PK FK → `log_units(unit_id)` | N |  |  |
| 2 | `stream_id` | 스트림 번호 | INTEGER | PK FK → `streams(stream_id)` | N |  |  |
| 3 | `first_us` | 첫 시각(UTC µs) | INTEGER |  | Y |  |  |
| 4 | `last_us` | 끝 시각(UTC µs) | INTEGER |  | Y |  |  |
| 5 | `records` | 레코드 수 | INTEGER |  | N | `0` |  |
| 6 | `manifest_id` | 선언 번호 | INTEGER | FK → `source_manifests(manifest_id)` | Y |  |  |

### `codec_dicts` 압축 사전

역할: 아티팩트별 압축 사전. 사전을 잃으면 원문을 풀 수 없어 같은 파일에 둔다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `dict_id` | 사전 번호 | INTEGER | PK | N |  |  |
| 2 | `codec` | 압축 방식 | INTEGER |  | N |  | `codec IN (1,2)` |
| 3 | `artifact` | 아티팩트 종류 | TEXT |  | N |  |  |
| 4 | `sha256` | SHA-256 | BLOB | UK | N |  |  |
| 5 | `dict` | 사전 바이트 | BLOB |  | N |  |  |
| 6 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

### `records_raw` 원문 레코드

역할: 압축한 원문. 표 스캔이 원문을 건너뛰게 이벤트와 분리한다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `raw_id` | 원문 번호 | INTEGER | PK | N |  |  |
| 2 | `codec` | 압축 방식 | INTEGER |  | N |  | `codec IN (0,1,2)` |
| 3 | `dict_id` | 사전 번호 | INTEGER | FK → `codec_dicts(dict_id)` | Y |  |  |
| 4 | `payload` | 내용(JSON) | BLOB |  | N |  |  |

### `events` 표준 이벤트

역할: 표준 이벤트. 식별 열, 시각 열 5개, 정규화 컬럼 25개, 등록된 2차 속성(`attrs`)

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `event_id` | 이벤트 번호 | INTEGER | PK | N |  |  |
| 2 | `event_uid` | 이벤트 ID | BLOB | UK | N |  |  |
| 3 | `stream_id` | 스트림 번호 | INTEGER | FK → `streams(stream_id)` | N |  |  |
| 4 | `unit_id` | 로그 단위 번호 | INTEGER | FK → `log_units(unit_id)` | N |  |  |
| 5 | `raw_id` | 원문 번호 | INTEGER | FK → `records_raw(raw_id)` | N |  |  |
| 6 | `record_ref` | 레코드 위치 | TEXT |  | N |  |  |
| 7 | `ts_field` | 시각 필드 이름 | TEXT |  | N |  |  |
| 8 | `ts_us` | 시각(UTC µs) | INTEGER |  | Y |  |  |
| 9 | `ts_naive_us` | 벽시계 시각(µs) | INTEGER |  | Y |  |  |
| 10 | `ts_unc_us` | 시각 불확실 폭(µs) | INTEGER |  | N | `0` |  |
| 11 | `ts_raw` | 원본 시각 문자열 | TEXT |  | Y |  |  |
| 12 | `time_kind` | 시각 종류 | TEXT |  | N |  | `time_kind IN ('event','created','modified','accessed','changed', 'executed','first_seen','last_seen','collected','other')` |
| 13 | `tz_basis` | 시간대 근거 | TEXT |  | N |  | `tz_basis IN ('explicit_offset','utc_by_format','host_config', 'user_override','external_tool','year_assumed','unknown')` |
| 14 | `tz_conf` | 시각 신뢰도 | TEXT |  | N |  | `tz_conf IN ('exact','derived','assumed','ambiguous')` |
| 15 | `interp_rev` | 재해석 판 | INTEGER |  | N | `0` |  |
| 16 | `host_id` | 호스트 번호 | INTEGER | FK → `hosts(host_id)` | Y |  |  |
| 17 | `artifact` | 아티팩트 종류 | TEXT |  | N |  |  |
| 18 | `lane` | 활동 레인 | TEXT |  | N |  |  |
| 19 | `event_type` | 이벤트 유형 | TEXT |  | Y |  |  |
| 20 | `event_code` | 이벤트 코드 | TEXT |  | Y |  |  |
| 21 | `outcome` | 결과(성공·실패) | TEXT |  | Y |  | `outcome IN ('success','failure')` |
| 22 | `actor_account` | 행위자 계정 | TEXT |  | Y |  |  |
| 23 | `target_account` | 대상 계정 | TEXT |  | Y |  |  |
| 24 | `logon_type` | 로그온 유형 | INTEGER |  | Y |  |  |
| 25 | `session_id` | 세션 ID | TEXT |  | Y |  |  |
| 26 | `src_ip` | 출발지 IP | TEXT |  | Y |  |  |
| 27 | `src_port` | 출발지 포트 | INTEGER |  | Y |  |  |
| 28 | `dst_ip` | 목적지 IP | TEXT |  | Y |  |  |
| 29 | `dst_port` | 목적지 포트 | INTEGER |  | Y |  |  |
| 30 | `domain` | 도메인·대상 서버 | TEXT |  | Y |  |  |
| 31 | `process_name` | 프로세스 이름 | TEXT |  | Y |  |  |
| 32 | `process_path` | 프로세스 경로 | TEXT |  | Y |  |  |
| 33 | `command_line` | 명령줄 | TEXT |  | Y |  |  |
| 34 | `pid` | 프로세스 ID | INTEGER |  | Y |  |  |
| 35 | `parent_pid` | 부모 PID | INTEGER |  | Y |  |  |
| 36 | `parent_name` | 부모 프로세스 이름 | TEXT |  | Y |  |  |
| 37 | `file_path` | 파일 경로 | TEXT |  | Y |  |  |
| 38 | `file_hash` | 파일 해시 | TEXT |  | Y |  |  |
| 39 | `registry_key` | 레지스트리 키 | TEXT |  | Y |  |  |
| 40 | `summary` | 요약 | TEXT |  | Y |  |  |
| 41 | `attrs` | 2차 속성(JSON) | TEXT |  | Y |  |  |

표 제약:

- `CHECK (ts_us IS NULL OR ts_naive_us IS NULL)`
- `CHECK ((tz_conf = 'ambiguous') = (ts_us IS NULL))`
- `CHECK (tz_basis <> 'unknown' OR ts_us IS NULL)`

### `raw_fts` 원문 전문 색인

역할: 원문 값 전체의 전문 색인(FTS5, `detail=none`, contentless)

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `text` | 텍스트 | FTS5 |  | Y |  |  |

### `unit_gaps` 로그 공백

역할: 로그 단위 안의 공백. 번호 건너뜀, 로그 삭제, 기록 중지, 청크 손실, 회전 누락, 시간 건너뜀

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `gap_id` | 공백 번호 | INTEGER | PK | N |  |  |
| 2 | `unit_id` | 로그 단위 번호 | INTEGER | FK → `log_units(unit_id)` | N |  |  |
| 3 | `start_us` | 시작 시각(UTC µs) | INTEGER |  | Y |  |  |
| 4 | `end_us` | 끝 시각(UTC µs) | INTEGER |  | Y |  |  |
| 5 | `kind` | 종류 | TEXT |  | N |  | `kind IN ('record_id_jump','log_cleared','logging_stopped', 'time_jump','chunk_lost','rotation_missing')` |
| 6 | `evidence_event_id` | 근거 이벤트 번호 | INTEGER | FK → `events(event_id)` | Y |  |  |
| 7 | `detail` | 상세 | TEXT |  | Y |  |  |

### `interp_revisions` 재해석 기록

역할: 재해석 작업의 기록. 과거 값 대신 매개변수를 남긴다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `rev` | 판 | INTEGER | PK | N |  |  |
| 2 | `kind` | 종류 | TEXT |  | N |  | `kind IN ('host_tz_resolved','user_tz_override','renormalize', 'reparse','host_merge')` |
| 3 | `scope_json` | 범위(JSON) | TEXT |  | N |  |  |
| 4 | `params_json` | 매개변수(JSON) | TEXT |  | N |  |  |
| 5 | `norm_hash` | 정규화 설정 해시 | BLOB |  | N |  |  |
| 6 | `approval_uid` | 승인 ID | TEXT |  | Y |  |  |
| 7 | `rows_changed` | 바뀐 행 수 | INTEGER |  | Y |  |  |
| 8 | `started_at` | 시작 시각 | TEXT |  | N |  |  |
| 9 | `finished_at` | 끝난 시각 | TEXT |  | Y |  |  |

### `fs_sources` 파일시스템 출처

역할: `$MFT`·`$J` 스트림 하나의 볼륨, 호스트, 수집 범위

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `fs_source_id` | 파일시스템 출처 번호 | INTEGER | PK | N |  |  |
| 2 | `stream_id` | 스트림 번호 | INTEGER | FK UK → `streams(stream_id)` | N |  |  |
| 3 | `kind` | 종류 | TEXT |  | N |  | `kind IN ('mft','usn','mft_csv','usn_csv','bodyfile')` |
| 4 | `host_id` | 호스트 번호 | INTEGER | FK → `hosts(host_id)` | N | `0` |  |
| 5 | `volume` | 볼륨 | TEXT |  | Y |  |  |
| 6 | `scope` | 범위 | TEXT |  | N | `'live'` |  |
| 7 | `tz_basis` | 시간대 근거 | TEXT |  | N |  |  |

### `fs_rows` $MFT 행

역할: `$MFT` 행. `$SI`와 `$FN` 시각 8개, `$SI < $FN` 여부, 소수부 0 여부

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `fs_id` | 파일 행 번호 | INTEGER | PK | N |  |  |
| 2 | `fs_uid` | 파일 행 ID | BLOB | UK | N |  |  |
| 3 | `fs_source_id` | 파일시스템 출처 번호 | INTEGER | FK → `fs_sources(fs_source_id)` | N |  |  |
| 4 | `entry` | MFT 엔트리 | INTEGER |  | N |  |  |
| 5 | `sequence` | MFT 시퀀스 | INTEGER |  | N |  |  |
| 6 | `ordinal` | 순번 | INTEGER |  | N | `0` |  |
| 7 | `parent_entry` | 부모 엔트리 | INTEGER |  | Y |  |  |
| 8 | `parent_sequence` | 부모 시퀀스 | INTEGER |  | Y |  |  |
| 9 | `name` | 이름 | TEXT |  | N |  |  |
| 10 | `path` | 경로 | TEXT |  | Y |  |  |
| 11 | `in_use` | 사용 중 여부 | INTEGER |  | N |  |  |
| 12 | `is_dir` | 폴더 여부 | INTEGER |  | N |  |  |
| 13 | `size` | 크기 | INTEGER |  | Y |  |  |
| 14 | `si_created_us` | $SI 생성 시각 | INTEGER |  | Y |  |  |
| 15 | `si_modified_us` | $SI 수정 시각 | INTEGER |  | Y |  |  |
| 16 | `si_changed_us` | $SI 메타 변경 시각 | INTEGER |  | Y |  |  |
| 17 | `si_accessed_us` | $SI 접근 시각 | INTEGER |  | Y |  |  |
| 18 | `fn_created_us` | $FN 생성 시각 | INTEGER |  | Y |  |  |
| 19 | `fn_modified_us` | $FN 수정 시각 | INTEGER |  | Y |  |  |
| 20 | `fn_changed_us` | $FN 메타 변경 시각 | INTEGER |  | Y |  |  |
| 21 | `fn_accessed_us` | $FN 접근 시각 | INTEGER |  | Y |  |  |
| 22 | `si_lt_fn` | $SI<$FN 여부 | INTEGER |  | N | `0` |  |
| 23 | `usec_zero` | 초 미만 0 여부 | INTEGER |  | N | `0` |  |
| 24 | `attrs` | 2차 속성(JSON) | TEXT |  | Y |  |  |

표 제약:

- `UNIQUE (fs_source_id, entry, sequence, ordinal)`

### `usn_rows` $J 변경 기록

역할: `$J` 변경 기록

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `usn_id` | USN 행 번호 | INTEGER | PK | N |  |  |
| 2 | `usn_uid` | USN 행 ID | BLOB | UK | N |  |  |
| 3 | `fs_source_id` | 파일시스템 출처 번호 | INTEGER | FK → `fs_sources(fs_source_id)` | N |  |  |
| 4 | `usn` | USN 오프셋 | INTEGER |  | N |  |  |
| 5 | `ts_us` | 시각(UTC µs) | INTEGER |  | N |  |  |
| 6 | `entry` | MFT 엔트리 | INTEGER |  | N |  |  |
| 7 | `sequence` | MFT 시퀀스 | INTEGER |  | N |  |  |
| 8 | `parent_entry` | 부모 엔트리 | INTEGER |  | Y |  |  |
| 9 | `parent_sequence` | 부모 시퀀스 | INTEGER |  | Y |  |  |
| 10 | `name` | 이름 | TEXT |  | Y |  |  |
| 11 | `reason_mask` | 사유 비트 | INTEGER |  | N |  |  |
| 12 | `attr_mask` | 속성 비트 | INTEGER |  | Y |  |  |

표 제약:

- `UNIQUE (fs_source_id, usn)`

### `nodes` 그래프 개체

역할: 그래프의 개체(호스트, 계정, 파일, IP 등)

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `node_id` | 개체 번호 | INTEGER | PK | N |  |  |
| 2 | `kind` | 종류 | TEXT |  | N |  |  |
| 3 | `key` | 키 | TEXT |  | N |  |  |
| 4 | `display` | 표시 이름 | TEXT |  | Y |  |  |
| 5 | `props` | 속성(JSON) | TEXT |  | Y |  |  |

표 제약:

- `UNIQUE (kind, key)`

### `edges` 그래프 관계

역할: (출발, 도착, 종류, 근거 등급)으로 집계한 관계

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `edge_id` | 관계 번호 | INTEGER | PK | N |  |  |
| 2 | `src` | 출발 개체 | INTEGER | FK → `nodes(node_id)` | N |  |  |
| 3 | `dst` | 도착 개체 | INTEGER | FK → `nodes(node_id)` | N |  |  |
| 4 | `type` | 유형 | TEXT |  | N |  |  |
| 5 | `basis` | 근거 등급 | TEXT |  | N |  | `basis IN ('direct_reference','cross_artifact_corroboration','temporal_hypothesis')` |
| 6 | `first_us` | 첫 시각(UTC µs) | INTEGER |  | Y |  |  |
| 7 | `last_us` | 끝 시각(UTC µs) | INTEGER |  | Y |  |  |
| 8 | `event_count` | 이벤트 수 | INTEGER |  | N |  |  |

표 제약:

- `UNIQUE (src, dst, type, basis)`

### `edge_events` 관계 근거 이벤트

역할: 엣지의 근거 이벤트

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `edge_id` | 관계 번호 | INTEGER | PK FK → `edges(edge_id)` | N |  |  |
| 2 | `event_id` | 이벤트 번호 | INTEGER | PK FK → `events(event_id)` | N |  |  |

### `rulesets` 규칙셋

역할: 불러온 규칙셋과 규칙. 라이선스, 상태(활성, 건너뜀)와 건너뛴 사유

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `ruleset_id` | 규칙셋 번호 | INTEGER | PK | N |  |  |
| 2 | `source` | 출처 | TEXT |  | N |  |  |
| 3 | `license` | 라이선스 | TEXT |  | N |  |  |
| 4 | `sha256` | SHA-256 | BLOB | UK | N |  |  |
| 5 | `loaded_at` | 엔진이 마지막으로 쓴 시각 | TEXT |  | N |  |  |

### `rules` 규칙

역할: 불러온 규칙셋과 규칙. 라이선스, 상태(활성, 건너뜀)와 건너뛴 사유

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `rule_id` | 규칙 번호 | INTEGER | PK | N |  |  |
| 2 | `ruleset_id` | 규칙셋 번호 | INTEGER | FK → `rulesets(ruleset_id)` | N |  |  |
| 3 | `rule_uid` | 규칙 ID | TEXT |  | N |  |  |
| 4 | `title` | 제목 | TEXT |  | N |  |  |
| 5 | `level` | 수준 | TEXT |  | Y |  |  |
| 6 | `author` | 작성 주체 | TEXT |  | Y |  |  |
| 7 | `state` | 상태 | TEXT |  | N |  | `state IN ('active','skipped')` |
| 8 | `skip_reason` | 건너뛴 사유 | TEXT |  | Y |  |  |
| 9 | `tags` | 태그(JSON 배열) | TEXT |  | Y |  |  |

표 제약:

- `UNIQUE (ruleset_id, rule_uid)`
- `CHECK (state = 'active' OR skip_reason IS NOT NULL)`

### `external_tool_runs` 외부 도구 실행 기록

역할: 사람이 요청해 엔진이 돌린 외부 도구의 실행 기록(2026-12-01, 결정 기록 006). 도구 판, 실행 파일 해시, 인자, 입력·출력 스트림과 해시, 종료 코드

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `tool_run_id` | 외부 도구 실행 번호 | INTEGER | PK | N |  |  |
| 2 | `job_uid` | 작업 ID | TEXT |  | N |  |  |
| 3 | `tool` | 외부 도구 이름 | TEXT |  | N |  |  |
| 4 | `tool_version` | 도구가 말한 판 | TEXT |  | Y |  |  |
| 5 | `tool_sha256` | 실행 파일 SHA-256 | BLOB |  | N |  | `length(tool_sha256) = 32` |
| 6 | `args_json` | 인자(JSON, 경로는 자리 이름) | TEXT |  | N |  |  |
| 7 | `input_stream_id` | 입력 스트림 번호 | INTEGER | FK → `streams(stream_id)` | N |  |  |
| 8 | `input_sha256` | 입력 SHA-256 | BLOB |  | N |  | `length(input_sha256) = 32` |
| 9 | `output_stream_id` | 출력 스트림 번호 | INTEGER | FK → `streams(stream_id)` | Y |  |  |
| 10 | `output_sha256` | 출력 SHA-256 | BLOB |  | Y |  | `output_sha256 IS NULL OR length(output_sha256) = 32` |
| 11 | `exit_code` | 종료 코드 | INTEGER |  | Y |  |  |
| 12 | `started_at` | 시작 시각 | TEXT |  | N |  |  |
| 13 | `finished_at` | 끝난 시각 | TEXT |  | Y |  |  |

### `detections` 탐지 후보

역할: 규칙에 걸린 탐지 후보

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `detection_id` | 탐지 번호 | INTEGER | PK | N |  |  |
| 2 | `rule_id` | 규칙 번호 | INTEGER | FK → `rules(rule_id)` | N |  |  |
| 3 | `event_id` | 이벤트 번호 | INTEGER | FK → `events(event_id)` | N |  |  |
| 4 | `matched` | 일치 여부 | TEXT |  | Y |  |  |

표 제약:

- `UNIQUE (rule_id, event_id)`

### `candidates` 남은 후보

역할: 남은 후보 5종

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `candidate_id` | 후보 번호 | INTEGER | PK | N |  |  |
| 2 | `candidate_uid` | 후보 ID | TEXT | UK | N |  |  |
| 3 | `kind` | 종류 | TEXT |  | N |  |  |
| 4 | `target` | 대상 | TEXT |  | N |  |  |
| 5 | `why` | 이유 | TEXT |  | N |  |  |
| 6 | `score` | 점수 | REAL |  | Y |  |  |
| 7 | `first_seen_gen` | 처음 본 세대 | INTEGER |  | N |  |  |
| 8 | `computed_gen` | 계산한 세대 | INTEGER |  | N |  |  |
| 9 | `active` | 활성 여부 | INTEGER |  | N | `1` |  |

표 제약:

- `UNIQUE (kind, target)`

### `derive_runs` 파생 실행

역할: 파생 실행의 기록. 입력 세대, 훑은 행 수

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `derive_id` | 파생 실행 번호 | INTEGER | PK | N |  |  |
| 2 | `kind` | 종류 | TEXT |  | N |  | `kind IN ('rules','graph','candidates','anomaly')` |
| 3 | `generation` | 세대 | INTEGER |  | N |  |  |
| 4 | `input_sha256` | 입력 SHA-256 | BLOB |  | Y |  |  |
| 5 | `state` | 상태 | TEXT |  | N |  | `state IN ('running','finished','failed','cancelled')` |
| 6 | `rows_scanned` | 훑은 행 수 | INTEGER |  | N | `0` |  |
| 7 | `rows_total` | 전체 행 수 | INTEGER |  | Y |  |  |
| 8 | `started_at` | 시작 시각 | TEXT |  | N |  |  |
| 9 | `finished_at` | 끝난 시각 | TEXT |  | Y |  |  |

## 3. analysis.sqlite (분석 DB)

쓰는 주체: 뷰어(사람 판정)와 MCP(AI 표만). 엔진은 읽기만 한다. 표 33개.

### `meta` 메타 정보

역할: 스키마 계열과 버전, `case_uid`, `generation`

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `key` | 키 | TEXT | PK UK | N |  |  |
| 2 | `value` | 값 | TEXT |  | N |  |  |

### `seal_keys` 봉인 키

역할: 봉인 키의 KDF 매개변수, salt, 검증값. 암호구와 키는 저장하지 않는다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `key_id` | 봉인 키 번호 | INTEGER | PK | N |  |  |
| 2 | `kdf` | 키 유도 함수 | TEXT |  | N |  | `kdf = 'scrypt'` |
| 3 | `kdf_params` | 키 유도 매개변수 | TEXT |  | N |  |  |
| 4 | `salt` | 솔트 | BLOB |  | N |  |  |
| 5 | `verifier` | 검증값 | BLOB |  | N |  |  |
| 6 | `created_at` | 생성 시각 | TEXT |  | N |  |  |
| 7 | `retired_at` | 은퇴 시각 | TEXT |  | Y |  |  |

### `approvals` 승인 체인

역할: 사람 판정의 원장. 번호, 대상, 결정, 다이제스트 재료와 값, 직전 MAC, MAC

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `seq` | 체인 번호 | INTEGER | PK | N |  |  |
| 2 | `approval_uid` | 승인 ID | TEXT | UK | N |  |  |
| 3 | `key_id` | 봉인 키 번호 | INTEGER | FK → `seal_keys(key_id)` | N |  |  |
| 4 | `target_kind` | 대상 종류 | TEXT |  | N |  | `target_kind IN ('hypothesis','expectation','candidate','pin', 'annotation','chain','chain_step','chain_link','report','evidence_root', 'source_manifest','ingest_request','reinterpretation','allowlist','seal_key', 'actor','review_note')` |
| 5 | `target_id` | 대상 ID | TEXT |  | N |  |  |
| 6 | `decision` | 결정 | TEXT |  | N |  | `decision IN ('accept','reject','needs_more','adopt','unrelated', 'seal','authorize','revoke','rekey','apply','dismiss')` |
| 7 | `note` | 메모·이유 | TEXT |  | Y |  |  |
| 8 | `digest_version` | 다이제스트 형식 판 | INTEGER |  | N |  |  |
| 9 | `digest_input` | 다이제스트 재료 | TEXT |  | N |  |  |
| 10 | `sealed_digest` | 봉인 다이제스트 | BLOB |  | N |  |  |
| 11 | `policy_hash` | 정책 해시 | BLOB |  | N |  |  |
| 12 | `approver` | 승인자 | TEXT |  | N |  |  |
| 13 | `approved_at` | 승인 시각 | TEXT |  | N |  |  |
| 14 | `prev_mac` | 직전 MAC | BLOB |  | N |  |  |
| 15 | `mac` | 메시지 인증 코드 | BLOB |  | N |  |  |

### `report_snapshots` 보고서 스냅숏

역할: 봉인한 보고서의 전체 내용(정규형 JSON)

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `snapshot_id` | 스냅숏 번호 | INTEGER | PK | N |  |  |
| 2 | `template_id` | 템플릿 ID | TEXT |  | N |  |  |
| 3 | `sha256` | SHA-256 | BLOB | UK | N |  |  |
| 4 | `codec` | 압축 방식 | INTEGER |  | N |  | `codec IN (0,1,2)` |
| 5 | `body` | 본문 | BLOB |  | N |  |  |
| 6 | `renderer_version` | 렌더러 판 | TEXT |  | N |  |  |
| 7 | `generation` | 세대 | INTEGER |  | N |  |  |
| 8 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

### `agent_sessions` AI 세션

역할: MCP 세션. 클라이언트와 전송 방식

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `session_id` | 세션 ID | TEXT | PK UK | N |  |  |
| 2 | `client` | 클라이언트 이름 | TEXT |  | N |  |  |
| 3 | `transport` | 전송 방식 | TEXT |  | N |  | `transport IN ('stdio','http')` |
| 4 | `started_at` | 시작 시각 | TEXT |  | N |  |  |
| 5 | `ended_at` | 끝난 시각 | TEXT |  | Y |  |  |

### `tool_runs` 도구 호출 기록

역할: MCP와 사람의 조회 기록. 총건수의 종류, 스캔 완료 여부, 세대

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `run_id` | 검사 번호 | INTEGER | PK | N |  |  |
| 2 | `session_id` | 세션 ID | TEXT | FK → `agent_sessions(session_id)` | Y |  |  |
| 3 | `actor` | 행위자 | TEXT |  | N |  | `actor IN ('ai','human')` |
| 4 | `tool_name` | 도구 이름 | TEXT |  | N |  |  |
| 5 | `params_json` | 매개변수(JSON) | TEXT |  | N |  |  |
| 6 | `generation` | 세대 | INTEGER |  | N |  |  |
| 7 | `total` | 전체 수 | INTEGER |  | Y |  |  |
| 8 | `total_kind` | 전체 수 종류 | TEXT |  | Y |  | `total_kind IN ('exact','lower_bound','unknown')` |
| 9 | `scan_complete` | 스캔 완료 여부 | INTEGER |  | Y |  | `scan_complete IN (0,1)` |
| 10 | `error_code` | 에러 코드 | TEXT |  | Y |  |  |
| 11 | `started_at` | 시작 시각 | TEXT |  | N |  |  |
| 12 | `finished_at` | 끝난 시각 | TEXT |  | Y |  |  |

### `focus_state` 공유 시야

역할: 공유 시야. 사람 슬롯과 AI 슬롯 각 1행

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `slot` | 칸(사람·AI) | TEXT | PK UK | N |  | `slot IN ('human','ai')` |
| 2 | `payload` | 내용(JSON) | TEXT |  | N |  |  |
| 3 | `updated_at` | 갱신 시각 | TEXT |  | N |  |  |

### `inv_hypotheses` 가설

역할: 경쟁 가설 트리. 본문이 바뀌면 `rev` 증가

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `hypothesis_id` | 가설 번호 | INTEGER | PK | N |  |  |
| 2 | `hypothesis_uid` | 가설 ID | TEXT | UK | N |  |  |
| 3 | `session_id` | 세션 ID | TEXT | FK → `agent_sessions(session_id)` | Y |  |  |
| 4 | `parent_id` | 상위 번호 | INTEGER | FK → `inv_hypotheses(hypothesis_id)` | Y |  |  |
| 5 | `title` | 제목 | TEXT |  | N |  |  |
| 6 | `statement` | 주장 | TEXT |  | N |  |  |
| 7 | `rev` | 판 | INTEGER |  | N | `1` |  |
| 8 | `status` | 상태 | TEXT |  | N |  | `status IN ('open','supported','refuted','inconclusive')` |
| 9 | `status_reason` | 상태 사유 | TEXT |  | Y |  |  |
| 10 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 11 | `created_at` | 생성 시각 | TEXT |  | N |  |  |
| 12 | `updated_at` | 갱신 시각 | TEXT |  | N |  |  |

### `inv_expectations` 기대 증거

역할: 기대 증거의 정의. 서버 템플릿 ID나 자유 술어

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `expectation_id` | 기대 증거 번호 | INTEGER | PK | N |  |  |
| 2 | `expectation_uid` | 기대 증거 ID | TEXT | UK | N |  |  |
| 3 | `hypothesis_id` | 가설 번호 | INTEGER | FK → `inv_hypotheses(hypothesis_id)` | N |  |  |
| 4 | `description` | 설명 | TEXT |  | N |  |  |
| 5 | `polarity` | 방향(있어야/없어야) | TEXT |  | N |  | `polarity IN ('expect_present','expect_absent')` |
| 6 | `template_id` | 템플릿 ID | TEXT |  | Y |  |  |
| 7 | `params_json` | 매개변수(JSON) | TEXT |  | N |  |  |
| 8 | `predicate_json` | 술어(JSON) | TEXT |  | Y |  |  |
| 9 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 10 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

표 제약:

- `CHECK (template_id IS NOT NULL OR predicate_json IS NOT NULL)`

### `inv_expectation_runs` 기대 증거 검사 결과

역할: 기대 증거 검사 결과. 구조화된 사유, 근거 단위의 `coverage_basis`, 정책 해시

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `run_id` | 검사 번호 | INTEGER | PK | N |  |  |
| 2 | `expectation_id` | 기대 증거 번호 | INTEGER | FK → `inv_expectations(expectation_id)` | N |  |  |
| 3 | `result` | 결과 | TEXT |  | N |  | `result IN ('present','absent','unverifiable')` |
| 4 | `reasons_json` | 사유 목록(JSON) | TEXT |  | N |  |  |
| 5 | `hits_total` | 일치 건수 | INTEGER |  | N |  |  |
| 6 | `scan_complete` | 스캔 완료 여부 | INTEGER |  | N |  | `scan_complete IN (0,1)` |
| 7 | `coverage_basis` | 커버리지 근거 | TEXT |  | N |  | `coverage_basis IN ('observed','declared','none')` |
| 8 | `coverage_json` | 커버리지(JSON) | TEXT |  | N |  |  |
| 9 | `policy_hash` | 정책 해시 | BLOB |  | N |  |  |
| 10 | `policy_origin` | 정책 출처 | TEXT |  | N |  | `policy_origin IN ('builtin','custom')` |
| 11 | `generation` | 세대 | INTEGER |  | N |  |  |
| 12 | `checked_at` | 검증 시각 | TEXT |  | N |  |  |

표 제약:

- `CHECK (json_valid(reasons_json) AND json_type(reasons_json) = 'array')`
- `CHECK (result <> 'unverifiable' OR json_array_length(reasons_json) > 0)`
- `CHECK (result <> 'absent' OR (hits_total = 0 AND scan_complete = 1 AND coverage_basis = 'observed'))`

### `inv_citations` 인용

역할: 가설, 판단, 절에 붙은 인용과 입장(지지, 반박, 맥락)

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `citation_id` | 인용 번호 | INTEGER | PK | N |  |  |
| 2 | `target_kind` | 대상 종류 | TEXT |  | N |  |  |
| 3 | `target_id` | 대상 ID | TEXT |  | N |  |  |
| 4 | `cite` | 인용 키 | TEXT |  | N |  |  |
| 5 | `cite_rev` | 인용 대상 판 | INTEGER |  | N |  |  |
| 6 | `stance` | 입장(지지·반박·맥락) | TEXT |  | N |  | `stance IN ('supports','refutes','context')` |
| 7 | `note` | 메모·이유 | TEXT |  | Y |  |  |
| 8 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 9 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

표 제약:

- `CHECK (cite GLOB 'ev:*' OR cite GLOB 'fs:*' OR cite GLOB 'usn:*')`

### `inv_reviews` 판정 표시

역할: 가설과 근거에 대한 판정의 표시용 행

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `review_id` | 판정 번호 | INTEGER | PK | N |  |  |
| 2 | `approval_uid` | 승인 ID | TEXT | FK UK → `approvals(approval_uid)` | N |  |  |
| 3 | `target_kind` | 대상 종류 | TEXT |  | N |  |  |
| 4 | `target_id` | 대상 ID | TEXT |  | N |  |  |
| 5 | `verdict` | 판정 결과 | TEXT |  | N |  | `verdict IN ('accept','reject','needs_more')` |
| 6 | `note` | 메모·이유 | TEXT |  | Y |  |  |
| 7 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

### `inv_decisions` 분기 판단

역할: 수사 분기점의 선택지와 이유

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `decision_id` | 판단 번호 | INTEGER | PK | N |  |  |
| 2 | `session_id` | 세션 ID | TEXT | FK → `agent_sessions(session_id)` | Y |  |  |
| 3 | `step_num` | 단계 순번 | INTEGER |  | Y |  |  |
| 4 | `hypothesis_id` | 가설 번호 | INTEGER | FK → `inv_hypotheses(hypothesis_id)` | Y |  |  |
| 5 | `question` | 질문 | TEXT |  | N |  |  |
| 6 | `options_json` | 선택지(JSON) | TEXT |  | N |  |  |
| 7 | `chosen` | 선택한 안 | TEXT |  | N |  |  |
| 8 | `rationale` | 근거·이유 | TEXT |  | N |  |  |
| 9 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 10 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

### `inv_gaps` 확인 불가 공백

역할: AI나 사람이 적은 확인 불가 공백

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `gap_id` | 공백 번호 | INTEGER | PK | N |  |  |
| 2 | `hypothesis_id` | 가설 번호 | INTEGER | FK → `inv_hypotheses(hypothesis_id)` | Y |  |  |
| 3 | `description` | 설명 | TEXT |  | N |  |  |
| 4 | `reason` | 사유 | TEXT |  | N |  | `reason IN ('not_collected','log_not_retained','log_gap','log_cleared', 'incomplete_ingest','parser_gap','event_not_logged','ambiguous_time','scan_incomplete', 'derived_source','out_of_scope','other')` |
| 5 | `coverage_json` | 커버리지(JSON) | TEXT |  | N |  | `json_valid(coverage_json)` |
| 6 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 7 | `session_id` | 세션 ID | TEXT | FK → `agent_sessions(session_id)` | Y |  |  |
| 8 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

### `inv_checks` 체인 검증 기록

역할: 체인 검증과 재검증의 기록

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `check_id` | 검증 번호 | INTEGER | PK | N |  |  |
| 2 | `target_kind` | 대상 종류 | TEXT |  | N |  |  |
| 3 | `target_id` | 대상 ID | TEXT |  | N |  |  |
| 4 | `check_kind` | 검증 종류 | TEXT |  | N |  |  |
| 5 | `result` | 결과 | TEXT |  | N |  | `result IN ('pass','warn','fail')` |
| 6 | `detail` | 상세 | TEXT |  | Y |  |  |
| 7 | `cites_json` | 인용 키 목록(JSON) | TEXT |  | N | `'[]'` | `json_valid(cites_json)` |
| 8 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('system','ai','human')` |
| 9 | `session_id` | 세션 ID | TEXT | FK → `agent_sessions(session_id)` | Y |  |  |
| 10 | `generation` | 세대 | INTEGER |  | N |  |  |
| 11 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

### `candidate_reviews` 후보 처리 표시

역할: 남은 후보 처리의 표시용 행

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `review_id` | 판정 번호 | INTEGER | PK | N |  |  |
| 2 | `approval_uid` | 승인 ID | TEXT | FK UK → `approvals(approval_uid)` | N |  |  |
| 3 | `candidate_uid` | 후보 ID | TEXT |  | N |  |  |
| 4 | `decision` | 결정 | TEXT |  | N |  | `decision IN ('linked','unrelated','more')` |
| 5 | `reason` | 사유 | TEXT |  | Y |  |  |
| 6 | `linked_to` | 연결 대상 | TEXT |  | Y |  |  |
| 7 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

표 제약:

- `CHECK (decision <> 'unrelated' OR (reason IS NOT NULL AND reason <> ''))`

### `candidate_proposals` 후보 연결 제안

역할: AI의 후보 연결 제안

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `proposal_id` | 제안 번호 | INTEGER | PK | N |  |  |
| 2 | `candidate_uid` | 후보 ID | TEXT |  | N |  |  |
| 3 | `proposal` | 제안 본문 | TEXT |  | N |  |  |
| 4 | `link_key` | 연결 키 | TEXT |  | Y |  |  |
| 5 | `cites_json` | 인용 키 목록(JSON) | TEXT |  | N | `'[]'` | `json_valid(cites_json)` |
| 6 | `session_id` | 세션 ID | TEXT | FK → `agent_sessions(session_id)` | Y |  |  |
| 7 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

### `pins` 증거 핀

역할: 증거 핀

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `pin_id` | 핀 번호 | INTEGER | PK | N |  |  |
| 2 | `pin_uid` | 핀 ID | TEXT | UK | N |  |  |
| 3 | `cite` | 인용 키 | TEXT |  | N |  |  |
| 4 | `cite_rev` | 인용 대상 판 | INTEGER |  | N |  |  |
| 5 | `title` | 제목 | TEXT |  | N |  |  |
| 6 | `tag` | 태그 | TEXT |  | Y |  |  |
| 7 | `note` | 메모·이유 | TEXT |  | Y |  |  |
| 8 | `rev` | 판 | INTEGER |  | N | `1` |  |
| 9 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 10 | `adopted_by` | 채택자(표시용) | TEXT |  | Y |  |  |
| 11 | `adopted_at` | 채택 시각(표시용) | TEXT |  | Y |  |  |
| 12 | `created_at` | 생성 시각 | TEXT |  | N |  |  |
| 13 | `updated_at` | 갱신 시각 | TEXT |  | N |  |  |

표 제약:

- `CHECK (cite GLOB 'ev:*' OR cite GLOB 'fs:*' OR cite GLOB 'usn:*')`

### `annotations` 메모·태그·IOC

역할: 메모, 태그, IOC

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `annotation_id` | 메모 번호 | INTEGER | PK | N |  |  |
| 2 | `annotation_uid` | 메모 ID | TEXT | UK | N |  |  |
| 3 | `cite` | 인용 키 | TEXT |  | N |  |  |
| 4 | `kind` | 종류 | TEXT |  | N |  | `kind IN ('comment','tag','ioc')` |
| 5 | `tag` | 태그 | TEXT |  | Y |  |  |
| 6 | `comment` | 메모 | TEXT |  | Y |  |  |
| 7 | `ioc_type` | IOC 종류 | TEXT |  | Y |  |  |
| 8 | `ioc_value` | IOC 값 | TEXT |  | Y |  |  |
| 9 | `author` | 작성 주체 | TEXT |  | N |  |  |
| 10 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 11 | `adopted_by` | 채택자(표시용) | TEXT |  | Y |  |  |
| 12 | `adopted_at` | 채택 시각(표시용) | TEXT |  | Y |  |  |
| 13 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

표 제약:

- `CHECK (cite GLOB 'ev:*' OR cite GLOB 'fs:*' OR cite GLOB 'usn:*')`
- `CHECK (kind <> 'ioc' OR (ioc_type IS NOT NULL AND ioc_value IS NOT NULL))`

### `saved_searches` 저장 검색

역할: 저장한 검색 조건

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `search_id` | 검색 번호 | INTEGER | PK | N |  |  |
| 2 | `name` | 이름 | TEXT | UK | N |  |  |
| 3 | `params_json` | 매개변수(JSON) | TEXT |  | N |  | `json_valid(params_json)` |
| 4 | `author` | 작성 주체 | TEXT |  | N |  |  |
| 5 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

### `causal_chains` 킬체인

역할: 킬체인. AI 초안과 사람이 채택한 체인을 출처로 구분

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `chain_id` | 킬체인 번호 | INTEGER | PK | N |  |  |
| 2 | `chain_uid` | 킬체인 ID | TEXT | UK | N |  |  |
| 3 | `name` | 이름 | TEXT |  | N |  |  |
| 4 | `description` | 설명 | TEXT |  | Y |  |  |
| 5 | `rev` | 판 | INTEGER |  | N | `1` |  |
| 6 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 7 | `adopted_by` | 채택자(표시용) | TEXT |  | Y |  |  |
| 8 | `adopted_at` | 채택 시각(표시용) | TEXT |  | Y |  |  |
| 9 | `created_at` | 생성 시각 | TEXT |  | N |  |  |
| 10 | `updated_at` | 갱신 시각 | TEXT |  | N |  |  |

### `chain_steps` 킬체인 단계

역할: 체인의 단계. 증거 인용에 묶인다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `step_id` | 단계 번호 | INTEGER | PK | N |  |  |
| 2 | `step_uid` | 단계 ID | TEXT | UK | N |  |  |
| 3 | `chain_id` | 킬체인 번호 | INTEGER | FK → `causal_chains(chain_id)` | N |  |  |
| 4 | `position` | 순서 | INTEGER |  | N |  |  |
| 5 | `stage` | 단계 | TEXT |  | Y |  |  |
| 6 | `cite` | 인용 키 | TEXT |  | N |  |  |
| 7 | `cite_rev` | 인용 대상 판 | INTEGER |  | N |  |  |
| 8 | `title` | 제목 | TEXT |  | N |  |  |
| 9 | `summary` | 요약 | TEXT |  | Y |  |  |
| 10 | `rev` | 판 | INTEGER |  | N | `1` |  |
| 11 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 12 | `adopted_by` | 채택자(표시용) | TEXT |  | Y |  |  |
| 13 | `adopted_at` | 채택 시각(표시용) | TEXT |  | Y |  |  |
| 14 | `technique` | ATT&CK 기법 ID | TEXT |  | Y |  | `technique IS NULL OR technique GLOB 'T[0-9][0-9][0-9][0-9]' OR technique GLOB 'T[0-9][0-9][0-9][0-9].[0-9][0-9][0-9]'` |

표 제약:

- `CHECK (cite GLOB 'ev:*' OR cite GLOB 'fs:*' OR cite GLOB 'usn:*')`

### `chain_links` 인과 연결

역할: 단계 사이의 인과 연결

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `link_id` | 연결 번호 | INTEGER | PK | N |  |  |
| 2 | `link_uid` | 연결 ID | TEXT | UK | N |  |  |
| 3 | `chain_id` | 킬체인 번호 | INTEGER | FK → `causal_chains(chain_id)` | N |  |  |
| 4 | `from_step_id` | 앞 단계 번호 | INTEGER | FK → `chain_steps(step_id)` | N |  |  |
| 5 | `to_step_id` | 뒤 단계 번호 | INTEGER | FK → `chain_steps(step_id)` | N |  |  |
| 6 | `basis` | 근거 등급 | TEXT |  | N |  | `basis IN ('direct_reference','cross_artifact_corroboration', 'temporal_hypothesis')` |
| 7 | `rationale` | 근거·이유 | TEXT |  | N |  | `rationale <> ''` |
| 8 | `rev` | 판 | INTEGER |  | N | `1` |  |
| 9 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 10 | `adopted_by` | 채택자(표시용) | TEXT |  | Y |  |  |
| 11 | `adopted_at` | 채택 시각(표시용) | TEXT |  | Y |  |  |

표 제약:

- `CHECK (from_step_id <> to_step_id)`

### `chain_step_refs` 단계-추론 연결

역할: 단계와 추론 원장(가설, 판단, 인용)의 연결

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `ref_id` | 참조 번호 | INTEGER | PK | N |  |  |
| 2 | `step_id` | 단계 번호 | INTEGER | FK → `chain_steps(step_id)` | N |  |  |
| 3 | `target_kind` | 대상 종류 | TEXT |  | N |  |  |
| 4 | `target_id` | 대상 ID | TEXT |  | N |  |  |
| 5 | `note` | 메모·이유 | TEXT |  | Y |  |  |
| 6 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 7 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

표 제약:

- `UNIQUE (step_id, target_kind, target_id)`

### `case_memory` 사건 메모리

역할: 사건 메모리: 핵심 자산, 플레이북, 위협 모델 가정, 정상 예외

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `memory_id` | 메모리 번호 | INTEGER | PK | N |  |  |
| 2 | `entry_type` | 항목 종류 | TEXT |  | N |  |  |
| 3 | `key_text` | 키 문자열 | TEXT |  | N |  |  |
| 4 | `value_json` | 값(JSON) | TEXT |  | N |  | `json_valid(value_json)` |
| 5 | `note` | 메모·이유 | TEXT |  | Y |  |  |
| 6 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 7 | `approval_uid` | 승인 ID | TEXT | FK → `approvals(approval_uid)` | Y |  |  |
| 8 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

표 제약:

- `UNIQUE (entry_type, key_text)`
- `CHECK (entry_type <> 'allowlist' OR approval_uid IS NOT NULL)`

### `report_sections` 보고서 절

역할: 보고서 절의 버전 이력. 부정 주장의 근거 목록

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `section_row_id` | 절 행 번호 | INTEGER | PK | N |  |  |
| 2 | `template_id` | 템플릿 ID | TEXT |  | N |  |  |
| 3 | `section_id` | 절 ID | TEXT |  | N |  | `section_id <> 'auto_gaps_candidates'` |
| 4 | `version` | 판 | INTEGER |  | N |  |  |
| 5 | `title` | 제목 | TEXT |  | N |  |  |
| 6 | `body` | 본문 | TEXT |  | N |  |  |
| 7 | `negative_claims_json` | 부정 주장 근거(JSON) | TEXT |  | N | `'[]'` | `json_valid(negative_claims_json)` |
| 8 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 9 | `author` | 작성 주체 | TEXT |  | N |  |  |
| 10 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

표 제약:

- `UNIQUE (template_id, section_id, version)`

### `static_findings` 정적 분석 결과

역할: 외부 정적 분석과 역분석 결과의 앵커. 표와 뷰어의 읽기 경로만 있고, 쓰는 도구는 아직 없다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `finding_id` | 결과 번호 | INTEGER | PK | N |  |  |
| 2 | `finding_uid` | 결과 ID | TEXT | UK | N |  |  |
| 3 | `source_tool` | 출처 도구 | TEXT |  | N |  |  |
| 4 | `target_name` | 대상 이름 | TEXT |  | Y |  |  |
| 5 | `target_path` | 대상 경로 | TEXT |  | Y |  |  |
| 6 | `target_sha256` | 대상 SHA-256 | TEXT |  | N |  | `length(target_sha256) = 64` |
| 7 | `finding_type` | 결과 종류 | TEXT |  | N |  |  |
| 8 | `severity` | 심각도 | TEXT |  | Y |  |  |
| 9 | `summary` | 요약 | TEXT |  | N |  |  |
| 10 | `iocs_json` | IOC 목록(JSON) | TEXT |  | N | `'[]'` | `json_valid(iocs_json)` |
| 11 | `details_json` | 상세(JSON) | TEXT |  | N | `'{}'` | `json_valid(details_json)` |
| 12 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 13 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

### `coverage_matrix` 공격 영역 커버리지

역할: 공격 영역별 커버리지 상태. 표와 뷰어의 읽기 경로만 있고, 쓰는 도구는 아직 없다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `domain` | 도메인·대상 서버 | TEXT | PK UK | N |  |  |
| 2 | `status` | 상태 | TEXT |  | N |  |  |
| 3 | `cites_json` | 인용 키 목록(JSON) | TEXT |  | N | `'[]'` | `json_valid(cites_json)` |
| 4 | `query_proofs_json` | 질의 증명(JSON) | TEXT |  | N | `'[]'` | `json_valid(query_proofs_json)` |
| 5 | `note` | 메모·이유 | TEXT |  | Y |  |  |
| 6 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 7 | `updated_at` | 갱신 시각 | TEXT |  | N |  |  |

### `audit_reports` 반증 감사 보고

역할: Skeptic 반증 감사의 스냅숏. 감사를 돌리는 코드는 아직 없다(표와 뷰어의 읽기 경로만 있다)

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `audit_id` | 감사 번호 | INTEGER | PK | N |  |  |
| 2 | `chain_uid` | 킬체인 ID | TEXT |  | Y |  |  |
| 3 | `verdict` | 판정 결과 | TEXT |  | N |  |  |
| 4 | `passed_checks_json` | 통과한 조건(JSON) | TEXT |  | N |  | `json_valid(passed_checks_json)` |
| 5 | `blockers_json` | 막는 요인(JSON) | TEXT |  | N |  | `json_valid(blockers_json)` |
| 6 | `warnings_json` | 경고(JSON) | TEXT |  | N |  | `json_valid(warnings_json)` |
| 7 | `generation` | 세대 | INTEGER |  | N |  |  |
| 8 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

### `explore_steps` AI 탐색 단계

역할: AI 탐색 단계. 도구 호출마다 출발 단서, 이유, 찾은 단서, 막다른 길 여부(Phase E 수사 지도의 재료)

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `step_id` | 단계 번호 | INTEGER | PK | N |  |  |
| 2 | `session_id` | 세션 ID | TEXT | FK → `agent_sessions(session_id)` | Y |  |  |
| 3 | `run_id` | 검사 번호 | INTEGER | FK UK → `tool_runs(run_id)` | N |  |  |
| 4 | `tool_name` | 도구 이름 | TEXT |  | N |  |  |
| 5 | `from_refs` | 출발 단서(JSON) | TEXT |  | N | `'[]'` | `json_valid(from_refs) AND json_type(from_refs) = 'array'` |
| 6 | `because` | 이유 | TEXT |  | Y |  |  |
| 7 | `found_refs` | 찾은 단서(JSON) | TEXT |  | N | `'[]'` | `json_valid(found_refs) AND json_type(found_refs) = 'array'` |
| 8 | `found_count` | 찾은 수 | INTEGER |  | N |  | `found_count >= 0` |
| 9 | `dead_end` | 막다른 길 여부 | INTEGER |  | N |  | `dead_end IN (0,1)` |
| 10 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

### `actors` 공격자

역할: 공격자 구분. AI 제안과 사람이 만든 것을 출처로 구분하고, 확정은 승인 체인이다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `actor_id` | 공격자 번호 | INTEGER | PK | N |  |  |
| 2 | `actor_uid` | 공격자 ID | TEXT | UK | N |  |  |
| 3 | `name` | 이름 | TEXT |  | N |  |  |
| 4 | `color` | 색 슬롯 | INTEGER |  | N | `0` | `color BETWEEN 0 AND 9` |
| 5 | `rationale` | 근거·이유 | TEXT |  | Y |  |  |
| 6 | `rev` | 판 | INTEGER |  | N | `1` |  |
| 7 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 8 | `created_at` | 생성 시각 | TEXT |  | N |  |  |
| 9 | `updated_at` | 갱신 시각 | TEXT |  | N |  |  |

### `actor_members` 공격자 구성원

역할: 공격자에 속한 점(인용 키, 체인 단계, 핀, 가설의 참조)

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `member_id` | 구성원 번호 | INTEGER | PK | N |  |  |
| 2 | `actor_id` | 공격자 번호 | INTEGER | FK → `actors(actor_id)` | N |  |  |
| 3 | `ref` | 참조 | TEXT |  | N |  | `length(ref) BETWEEN 3 AND 300` |
| 4 | `origin` | 출처 | TEXT |  | N |  | `origin IN ('ai','human')` |
| 5 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

표 제약:

- `UNIQUE (actor_id, ref)`

### `review_notes` AI 교차 검토 의견

역할: AI의 교차 검토 의견(빠진 후보, 약한 연결, 어긋나는 증거)

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `note_id` | 의견 번호 | INTEGER | PK | N |  |  |
| 2 | `note_uid` | 의견 ID | TEXT | UK | N |  |  |
| 3 | `session_id` | 세션 ID | TEXT | FK → `agent_sessions(session_id)` | Y |  |  |
| 4 | `target_ref` | 대상 참조 | TEXT |  | Y |  |  |
| 5 | `kind` | 종류 | TEXT |  | N |  | `kind IN ('missing_candidate','weak_link','contradiction','other')` |
| 6 | `body` | 본문 | TEXT |  | N |  |  |
| 7 | `cites` | 인용 키 목록 | TEXT |  | N | `'[]'` | `json_valid(cites) AND json_type(cites) = 'array'` |
| 8 | `created_at` | 생성 시각 | TEXT |  | N |  |  |

## 4. control.sqlite (제어 DB)

쓰는 주체: 뷰어·MCP·CLI(작업 요청), 엔진(상태 전이). 표 4개.

### `engine_state` 엔진 상태

역할: 화면 표시용 엔진 상태. 단일성 판정은 `engine.lock` 파일 락이 한다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `id` | 번호 | INTEGER | PK | N |  | `id = 1` |
| 2 | `pid` | 프로세스 ID | INTEGER |  | N |  |  |
| 3 | `boot_token` | 기동 토큰 | TEXT |  | N |  |  |
| 4 | `engine_version` | 엔진 판 | TEXT |  | N |  |  |
| 5 | `started_at` | 시작 시각 | TEXT |  | N |  |  |
| 6 | `heartbeat_at` | 생존 신호 시각 | TEXT |  | N |  |  |

### `jobs` 작업 큐

역할: 작업 큐. 종류, 요청자, 승인 ID, 상태, 단계

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `job_id` | 작업 번호 | INTEGER | PK | N |  |  |
| 2 | `job_uid` | 작업 ID | TEXT | UK | N |  |  |
| 3 | `type` | 유형 | TEXT |  | N |  | `type IN ('register_root','ingest','reparse','reinterpret', 'rescan_rules','derive_graph','derive_candidates','export','verify_originals')` |
| 4 | `params_json` | 매개변수(JSON) | TEXT |  | N |  |  |
| 5 | `requested_by` | 요청자 | TEXT |  | N |  | `requested_by IN ('human','ai')` |
| 6 | `approval_uid` | 승인 ID | TEXT |  | Y |  |  |
| 7 | `state` | 상태 | TEXT |  | N |  | `state IN ('awaiting_human','queued','running','finished', 'failed','cancelled')` |
| 8 | `stage` | 단계 | TEXT |  | Y |  | `stage IN ('discover','leads','evidence','graph')` |
| 9 | `cancel_requested` | 취소 요청 여부 | INTEGER |  | N | `0` |  |
| 10 | `attempts` | 시도 횟수 | INTEGER |  | N | `0` |  |
| 11 | `result_json` | 결과(JSON) | TEXT |  | Y |  |  |
| 12 | `error_code` | 에러 코드 | TEXT |  | Y |  |  |
| 13 | `error_detail` | 에러 상세 | TEXT |  | Y |  |  |
| 14 | `created_at` | 생성 시각 | TEXT |  | N |  |  |
| 15 | `started_at` | 시작 시각 | TEXT |  | Y |  |  |
| 16 | `finished_at` | 끝난 시각 | TEXT |  | Y |  |  |

표 제약:

- `CHECK (state = 'awaiting_human' OR requested_by = 'human' OR approval_uid IS NOT NULL OR type IN ('rescan_rules','derive_graph','derive_candidates'))`

### `job_events` 작업 진행 로그

역할: 작업 진행 로그

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `job_id` | 작업 번호 | INTEGER | PK FK → `jobs(job_id)` | N |  |  |
| 2 | `seq` | 체인 번호 | INTEGER | PK | N |  |  |
| 3 | `at` | 시각 | TEXT |  | N |  |  |
| 4 | `level` | 수준 | TEXT |  | N |  | `level IN ('info','warning','error')` |
| 5 | `message` | 메시지 | TEXT |  | N |  |  |

### `inflight_streams` 처리 중 스트림

역할: 지금 워커가 처리 중인 스트림. 엔진이 죽었다 살아나면 정리 대상이 된다

| # | 컬럼(물리) | 논리명 | 타입 | 키 | Null | 기본값 | 제약·코드값 |
|---|---|---|---|---|---|---|---|
| 1 | `job_id` | 작업 번호 | INTEGER | PK FK → `jobs(job_id)` | N |  |  |
| 2 | `lineage` | 계보 | TEXT | PK | N |  |  |
| 3 | `worker_pid` | 워커 PID | INTEGER |  | N |  |  |
| 4 | `attempt` | 시도 차수 | INTEGER |  | N |  |  |
| 5 | `started_at` | 시작 시각 | TEXT |  | N |  |  |

