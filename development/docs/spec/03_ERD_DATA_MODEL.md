# CaseStrata 데이터 모델과 ERD

- 지위: CaseStrata의 데이터 모델 문서다. 이전 프로젝트 Evidence Atlas의 ERD를 대체한다.
- 원본: 스키마의 원본은 `casestrata/core/store/schema/*.sql`이다. 이 문서의 그림과 부록 A는 그 파일에서 만든다.
- 검증: 같은 SQL을 `tests/test_core_schema.py`가 실행한다.
- 함께 읽는 문서: [05_DESIGN_SPEC.md](05_DESIGN_SPEC.md) 4장(식별자와 불변 등급), 7장(저장 스키마)

---

## 1. 물리 구성

사건 하나는 폴더 하나이고 그 안에 SQLite 파일 세 개가 있다. 표는 모두 66개다.

| 파일 | 표 | 담는 것 | 쓰는 주체 | 내구성 설정 |
|---|---|---|---|---|
| `evidence.sqlite` | 29 | 증거 계보, 표준 이벤트, 원문, 전문 색인, 파일시스템 색인, 파생 그래프와 탐지 | 엔진만 | WAL, `synchronous=NORMAL` (원본에서 다시 만들 수 있다) |
| `analysis.sqlite` | 33 | 가설, 인용, 보드, 보고서, 승인 체인, 공유 시야 | 뷰어(사람)와 MCP(AI) | WAL, `synchronous=FULL` (사람 판정은 정전에도 남아야 한다) |
| `control.sqlite` | 4 | 작업 큐, 엔진 상태 | 엔진, 뷰어, MCP | WAL, `synchronous=NORMAL` |

![그림 1. 프로세스와 데이터베이스 접근 권한. 빨강은 사람 경로, 파랑은 AI 경로, 점선은 읽기 전용이다.](diagrams/arch_processes.svg)

파일을 나눈 이유는 셋이다.

1. 증거 DB를 뷰어와 MCP가 읽기 전용 연결로 열 수 있다. 원본 계보 표를 고칠 수 있는 프로세스가 엔진 하나로 줄어든다.
2. 대용량 적재가 증거 DB를 붙잡고 있어도 사람의 판정 클릭이 잠금으로 실패하지 않는다.
3. 증거 DB는 원본에서 다시 만들 수 있고 분석 DB는 그럴 수 없다. 내구성 설정과 마이그레이션 정책을 따로 가져간다.

대가도 있다. 두 DB 사이에는 외래키를 걸 수 없고, 백업 단위가 파일이 아니라 폴더가 된다.

---

## 2. 공통 규칙

### 2.1 식별자와 인용

| 종류 | 계산 | 밖으로 나가는 표기 |
|---|---|---|
| 스트림 | SHA-256("cs2-stream", `case_uid`, 계보, 내용 SHA-256) | `st:<hex>` |
| 이벤트 | SHA-256("cs2-event", `stream_uid`, 레코드 위치, 시각 필드 이름)의 앞 16바이트 | `ev:<32 hex>` |
| 파일 행 | SHA-256("cs2-fs", `stream_uid`, entry, sequence, ordinal)의 앞 16바이트 | `fs:<32 hex>` |
| USN 행 | SHA-256("cs2-usn", `stream_uid`, USN 오프셋)의 앞 16바이트 | `usn:<32 hex>` |

- 시각 값, 파서 버전, 정규화 결과는 ID의 재료가 아니다. 시간대 보정이나 매핑 수정 뒤에도 같은 레코드는 같은 ID를 가진다.
- 정수 PK(`event_id`, `stream_id` 등)는 한 DB 안의 조인 키다. API, MCP, 보고서, 반출물에는 나가지 않는다.
- 행마다 `case_id`를 두지 않는다. 사건은 파일로 나뉘고 `meta.case_uid`가 식별자다.

### 2.2 두 DB 사이의 참조

분석 DB는 증거를 정수 키가 아니라 인용 문자열(`cite`)로 가리킨다. 외래키가 없으므로 실존은 세 곳에서 지킨다.

- 쓸 때: 분석 DB 연결에 증거 DB를 읽기 전용으로 붙여(ATTACH) 실존을 확인한다. 없으면 `E_CITE_NOT_FOUND`.
- 형식: `cite`가 `ev:`, `fs:`, `usn:`으로 시작하지 않으면 DB가 거부한다(CHECK).
- 사후: 고아 인용을 찾는 `casestrata doctor`는 아직 없는 명령이다. 재파싱으로 사라진 대상을 가리키는 인용이 있으면 그 인용을 포함한 승인은 stale이 된다.

인용에는 `cite_rev`가 같이 저장된다. 인용할 당시 그 이벤트의 해석 개정 번호(`interp_rev`)다. 나중에 시각이 재해석되면 번호가 달라지고 승인이 stale이 된다.

### 2.3 불변 등급

| 등급 | 대상 | 규칙 | DB가 강제하는 것 |
|---|---|---|---|
| 사실 | 스트림의 식별·해시 열, 이벤트의 식별 열, 원문, 파일 행의 식별 열 | 봉인 뒤 변경과 삭제 불가 | `streams_identity_frozen`, `streams_origin_frozen`, `streams_no_delete`, `events_identity_frozen`, `events_no_delete_sealed`, `records_raw_no_update`, `records_raw_no_delete_sealed`, `fs_sources_identity_frozen`, `fs_sources_no_delete_sealed`, `fs_rows_identity_frozen`, `fs_rows_no_delete_sealed`, `usn_rows_identity_frozen`, `usn_rows_no_delete_sealed` |
| 해석 | 이벤트의 시각 열과 정규화 열, 호스트 매핑 | 엔진의 재해석 작업만 바꾼다. 작업마다 `interp_revisions`에 한 행 | 코드 경계와 기록 |
| 파생 | 그래프, 탐지, 남은 후보 | 언제든 지우고 다시 만든다 | `derive_runs`에 입력 세대 기록 |
| 판단 | 승인, 검사 결과, 검증 기록, 보고서 절과 스냅숏, 내보내기 조건 선언 | 추가 전용 | 표마다 수정 금지와 삭제 금지 트리거, 승인은 HMAC 체인 |

`INSERT OR REPLACE`는 기존 행을 지우고 새로 넣는 동작이라 수정 금지 트리거를 건너뛴다. 삭제 금지 트리거가 그 삭제를 막는데, SQLite는 `recursive_triggers=ON`인 연결에서만 그 삭제에 트리거를 건다. 그래서 연결 팩토리가 모든 연결에 이 설정을 건다(`schema.REQUIRED_PRAGMAS`).

트리거는 코드의 실수를 막는 장치다. 파일을 직접 고치는 로컬 에이전트는 트리거를 지울 수 있고, 그 경우는 승인 체인 검증(`verify-seals`)과 원본 대조로 드러난다(`verify-originals` 명령은 아직 없다. 지금은 원본을 새 사건에 다시 적재해 비교한다).

### 2.4 세대

`evidence.sqlite`의 `meta.generation`은 스트림이 봉인되거나 풀릴 때, 재해석 작업이 끝날 때, 내보내기 조건 선언이 바뀔 때 1 증가한다. 조회 응답, 조회 기록(`tool_runs`), 검사 결과, 검증 기록, 감사 보고가 이 값을 싣는다.

---

## 3. `evidence.sqlite` (29개)

### 3.1 계보와 적재

![그림 2. 증거 DB: 계보와 적재](diagrams/erd_evidence_lineage.svg)

| 표 | 역할 | 등급 | 핵심 제약 |
|---|---|---|---|
| `meta` | 스키마 계열과 버전, `case_uid`, `generation` | 해석 | 연결할 때 기대한 `case_uid`와 다르면 `E_CASE_MISMATCH` |
| `evidence_roots` | 사람이 등록한 증거 루트. 라벨이 계보 문자열의 시작점이다 | 사실 | `approval_uid` 필수. `source_class`는 수집본이거나 질의 결과 내보내기 |
| `source_manifests` | 파생 출처의 내보내기 조건 선언(제품, 질의, 기간, 호스트, 필터 유무) | 판단 | 추가 전용. "필터 없음"은 기간이 있어야 한다(CHECK) |
| `imports` | 적재 실행 한 번. 엔진 버전과 정규화 설정 해시를 남긴다 | 사실 | |
| `streams` | 스트림 원장. 발견 즉시 `pending`으로 올라온다. 해시, 계보, 출처 종류, 상태, 봉인 여부 | 사실 | 해시 없는 봉인 불가, `completed`·`partial`만 봉인 가능(CHECK). 식별 열은 값이 정해진 뒤, 출처 종류는 봉인되거나 로그 단위에 연결된 뒤 고정. 행 삭제 불가(트리거) |
| `import_streams` | 적재 실행과 스트림의 다대다 | 사실 | |
| `ingest_warnings` | (스트림, 종류, 사유)로 집계한 경고. 건수, 첫·끝 위치, 표본 | 사실 | `UNIQUE(stream_id, kind, reason)`. 심각도는 `info`, `degraded`, `blocking` |
| `external_tool_runs` | 사람이 요청해 엔진이 돌린 외부 도구의 실행 기록(2026-12-01, 결정 기록 006). 도구 판, 실행 파일 해시, 인자, 입력·출력 스트림과 해시, 종료 코드 | 사실 | 해시는 32바이트(CHECK). 출력 스트림은 `tool_output`이고 입력 스트림이 부모다 |

### 3.2 호스트와 커버리지

![그림 3. 증거 DB: 호스트와 커버리지](diagrams/erd_evidence_coverage.svg)

| 표 | 역할 | 등급 | 핵심 제약 |
|---|---|---|---|
| `hosts` | 정규화한 호스트. 시간대 이름과 그 근거 | 해석 | `host_id` 0은 호스트 미상 |
| `host_aliases` | 별칭과 FQDN의 대응, 근거 | 해석 | |
| `log_units` | 로그 단위 = (호스트, 아티팩트, 채널, 수집 범위). 부재 판정과 커버리지의 기준 | 해석 | `coverage_basis`는 `observed`, `declared`, `none`. `observed`와 나머지는 서로 바뀌지 않고, 스트림이 연결된 단위는 지울 수 없다(트리거) |
| `unit_streams` | 로그 단위와 스트림의 다대다. 스트림별 첫·끝 시각과 건수, 적용된 선언 | 해석 | 파생 출처 스트림은 `observed` 단위에 들어가지 못한다. INSERT와 UPDATE 양쪽에서 막는다(트리거) |
| `unit_gaps` | 로그 단위 안의 공백. 번호 건너뜀, 로그 삭제, 기록 중지, 청크 손실, 회전 누락, 시간 건너뜀 | 해석 | 근거 이벤트를 가리킬 수 있다 |

### 3.3 이벤트와 원문

![그림 4. 증거 DB: 이벤트와 원문](diagrams/erd_evidence_events.svg)

| 표 | 역할 | 등급 | 핵심 제약 |
|---|---|---|---|
| `events` | 표준 이벤트. 식별 열, 시각 열 5개, 정규화 컬럼 25개, 등록된 2차 속성(`attrs`) | 사실 + 해석 | naive 시각은 UTC 열에 들어갈 수 없다(CHECK 3개). 식별 열 고정, 봉인된 스트림의 행 삭제 불가(트리거). 색인 15개 |
| `records_raw` | 압축한 원문. 표 스캔이 원문을 건너뛰게 이벤트와 분리한다 | 사실 | 수정 불가. 봉인된 이벤트가 가리키는 원문은 삭제 불가(트리거) |
| `codec_dicts` | 아티팩트별 압축 사전. 사전을 잃으면 원문을 풀 수 없어 같은 파일에 둔다 | 사실 | |
| `raw_fts` | 원문 값 전체의 전문 색인(FTS5, `detail=none`, contentless) | 파생 | rowid가 `raw_id`다 |
| `interp_revisions` | 재해석 작업의 기록. 과거 값 대신 매개변수를 남긴다 | 판단 | |

한 원문 레코드가 시각 필드 여러 개를 가지면(LNK 등) 필드마다 이벤트가 하나씩 생기고 `raw_id`는 같다.

### 3.4 파일시스템 색인

![그림 5. 증거 DB: 파일시스템 색인](diagrams/erd_evidence_filesystem.svg)

| 표 | 역할 | 등급 | 핵심 제약 |
|---|---|---|---|
| `fs_sources` | `$MFT`·`$J` 스트림 하나의 볼륨, 호스트, 수집 범위 | 사실 | 스트림당 1행. 스트림 연결은 고정이고 봉인 뒤 삭제 불가(트리거). 파일 행의 봉인 여부를 이 연결로 판단하기 때문이다 |
| `fs_rows` | `$MFT` 행. `$SI`와 `$FN` 시각 8개, `$SI < $FN` 여부, 소수부 0 여부 | 사실 | 인용 키 `fs:`. 식별 열 고정, 봉인 뒤 삭제 불가(트리거). MFT 레코드 원문은 넣지 않는다(원본에서 다시 읽는다) |
| `usn_rows` | `$J` 변경 기록 | 사실 | 인용 키 `usn:`. 식별 열 고정, 봉인 뒤 삭제 불가(트리거) |

### 3.5 파생: 그래프, 탐지, 남은 후보

![그림 6. 증거 DB: 파생](diagrams/erd_evidence_derived.svg)

| 표 | 역할 | 등급 | 핵심 제약 |
|---|---|---|---|
| `nodes` | 그래프의 개체(호스트, 계정, 파일, IP 등) | 파생 | |
| `edges` | (출발, 도착, 종류, 근거 등급)으로 집계한 관계 | 파생 | |
| `edge_events` | 엣지의 근거 이벤트 | 파생 | 엣지마다 근거 이벤트가 실존한다 |
| `rulesets`, `rules` | 불러온 규칙셋과 규칙. 라이선스, 상태(활성, 건너뜀)와 건너뛴 사유 | 파생 | |
| `detections` | 규칙에 걸린 탐지 후보 | 파생 | 확정이 아니라 후보다 |
| `candidates` | 남은 후보 5종 | 파생 | `candidate_uid`가 결정론이라 다시 계산해도 사람의 처리가 남는다 |
| `derive_runs` | 파생 실행의 기록. 입력 세대, 훑은 행 수 | 파생 | |

---

## 4. `analysis.sqlite` (33개)

### 4.1 승인 체인과 사람 판정

![그림 7. 분석 DB: 승인 체인과 사람 판정](diagrams/erd_analysis_approval.svg)

| 표 | 역할 | 쓰는 주체 | 핵심 제약 |
|---|---|---|---|
| `seal_keys` | 봉인 키의 KDF 매개변수, salt, 검증값. 암호구와 키는 저장하지 않는다 | 뷰어 | |
| `approvals` | 사람 판정의 원장. 번호, 대상, 결정, 다이제스트 재료와 값, 직전 MAC, MAC | 뷰어(잠금 해제) | 번호는 빈틈없이 증가(트리거). 수정과 삭제 불가(트리거). `mac`은 디스크에 없는 키의 HMAC |
| `inv_reviews` | 가설과 근거에 대한 판정의 표시용 행 | 뷰어 | `approval_uid` 필수(FK) |
| `candidate_reviews` | 남은 후보 처리의 표시용 행 | 뷰어 | `approval_uid` 필수. `unrelated`는 사유 필수(CHECK) |
| `case_memory` | 사건 메모리: 핵심 자산, 플레이북, 위협 모델 가정, 정상 예외 | 뷰어, MCP | 정상 예외(`allowlist`)는 `approval_uid` 필수(CHECK) |
| `report_snapshots` | 봉인한 보고서의 전체 내용(정규형 JSON) | 뷰어 | 수정 불가(트리거). 해시 유일 |

사람 판정은 `approvals`의 행으로만 성립한다. 다른 표의 `adopted_by`, `adopted_at`, `verdict`는 화면에 빨리 보여 주려는 사본이고, 체인과 다르면 체인이 이긴다.

`approvals.decision`과 화면 어휘의 대응: 가설 판정은 `accept`, `reject`, `needs_more`. 보드 채택은 `adopt`. 후보 처리는 `linked`가 `accept`, `unrelated`가 `unrelated`, `more`가 `needs_more`. 보고서 봉인은 `seal`. 증거 루트 등록, 선언, 재해석, 정상 예외 등록, AI 적재 요청 승인은 `authorize`. 철회는 `revoke`, 암호구 교체는 `rekey`.

### 4.2 AI 추론 원장

![그림 8. 분석 DB: AI 추론 원장](diagrams/erd_analysis_reasoning.svg)

| 표 | 역할 | 쓰는 주체 | 핵심 제약 |
|---|---|---|---|
| `agent_sessions` | MCP 세션. 클라이언트와 전송 방식 | MCP | |
| `inv_hypotheses` | 경쟁 가설 트리. 본문이 바뀌면 `rev` 증가 | MCP, 뷰어 | AI가 적는 상태는 제안이고 확정은 승인 체인이다 |
| `inv_expectations` | 기대 증거의 정의. 서버 템플릿 ID나 자유 술어 | MCP, 뷰어 | 정의는 바꿀 수 없다(트리거) |
| `inv_expectation_runs` | 기대 증거 검사 결과. 구조화된 사유, 근거 단위의 `coverage_basis`, 정책 해시 | MCP, 뷰어 | 추가 전용. `absent`는 템플릿, 완료된 스캔, 0건, `observed`가 모두 있어야 한다(CHECK와 트리거). `unverifiable`은 사유가 있어야 한다 |
| `inv_decisions` | 수사 분기점의 선택지와 이유 | MCP, 뷰어 | 추가 전용 |
| `inv_gaps` | AI나 사람이 적은 확인 불가 공백 | MCP, 뷰어 | 추가 전용. 사유 어휘 고정 |
| `inv_checks` | 체인 검증과 재검증의 기록 | 검사기, MCP | 추가 전용 |
| `inv_citations` | 가설, 판단, 절에 붙은 인용과 입장(지지, 반박, 맥락) | MCP, 뷰어 | 인용 형식(CHECK) |
| `tool_runs` | MCP와 사람의 조회 기록. 총건수의 종류, 스캔 완료 여부, 세대 | MCP, 뷰어 | |
| `focus_state` | 공유 시야. 사람 슬롯과 AI 슬롯 각 1행 | 뷰어, MCP | |
| `explore_steps` | AI 탐색 단계. 도구 호출마다 출발 단서, 이유, 찾은 단서, 막다른 길 여부(Phase E 수사 지도의 재료) | MCP | 추가 전용(트리거). 도구 호출 하나에 한 행 |
| `actors` | 공격자 구분. AI 제안과 사람이 만든 것을 출처로 구분하고, 확정은 승인 체인이다 | MCP, 뷰어 | 색은 팔레트 번호 0~9 |
| `actor_members` | 공격자에 속한 점(인용 키, 체인 단계, 핀, 가설의 참조) | MCP, 뷰어 | 공격자별로 참조 유일 |
| `review_notes` | AI의 교차 검토 의견(빠진 후보, 약한 연결, 어긋나는 증거) | MCP | 추가 전용(트리거). 처리(반영·무시)는 승인 체인 |

### 4.3 수사 보드

![그림 9. 분석 DB: 수사 보드](diagrams/erd_analysis_board.svg)

| 표 | 역할 | 쓰는 주체 | 핵심 제약 |
|---|---|---|---|
| `causal_chains` | 킬체인. AI 초안과 사람이 채택한 체인을 출처로 구분 | MCP, 뷰어 | |
| `chain_steps` | 체인의 단계. 증거 인용에 묶인다 | MCP, 뷰어 | 인용 형식(CHECK). 체인을 지우면 같이 지워진다 |
| `chain_links` | 단계 사이의 인과 연결 | MCP, 뷰어 | 근거 등급 3종 중 하나와 사유 필수, 자기 자신 연결 불가(CHECK) |
| `chain_step_refs` | 단계와 추론 원장(가설, 판단, 인용)의 연결 | MCP, 뷰어 | |
| `pins` | 증거 핀 | MCP, 뷰어 | 인용 형식(CHECK) |
| `annotations` | 메모, 태그, IOC | MCP, 뷰어 | IOC는 종류와 값 필수. STIX 반출은 사람이 마킹한 것만 |
| `saved_searches` | 저장한 검색 조건 | 뷰어 | |
| `candidate_proposals` | AI의 후보 연결 제안 | MCP | 추가 전용. 후보를 처리하지는 못한다 |

### 4.4 보고서, 커버리지, 정적 분석

![그림 10. 분석 DB: 보고서, 커버리지, 정적 분석](diagrams/erd_analysis_report.svg)

| 표 | 역할 | 쓰는 주체 | 핵심 제약 |
|---|---|---|---|
| `report_sections` | 보고서 절의 버전 이력. 부정 주장의 근거 목록 | MCP, 뷰어 | 추가 전용(트리거). 잠금 절은 저장되지 않는다(CHECK) |
| `static_findings` | 외부 정적 분석과 역분석 결과의 앵커. 표와 뷰어의 읽기 경로만 있고, 쓰는 도구는 아직 없다 | MCP, 뷰어 | 대상 SHA-256 필수(CHECK) |
| `coverage_matrix` | 공격 영역별 커버리지 상태. 표와 뷰어의 읽기 경로만 있고, 쓰는 도구는 아직 없다 | MCP, 뷰어 | |
| `audit_reports` | Skeptic 반증 감사의 스냅숏. 감사를 돌리는 코드는 아직 없다(표와 뷰어의 읽기 경로만 있다) | 검사기 | 추가 전용 |
| `meta` | 스키마 계열과 버전, `case_uid` | 뷰어 | |

---

## 5. `control.sqlite` (4개)

![그림 11. 제어 DB](diagrams/erd_control.svg)

| 표 | 역할 | 핵심 제약 |
|---|---|---|
| `jobs` | 작업 큐. 종류, 요청자, 승인 ID, 상태, 단계 | AI가 요청한 작업 중 증거나 해석을 바꾸는 것은 승인 ID 없이 `awaiting_human`을 벗어나지 못한다(CHECK) |
| `job_events` | 작업 진행 로그 | |
| `inflight_streams` | 지금 워커가 처리 중인 스트림. 엔진이 죽었다 살아나면 정리 대상이 된다 | |
| `engine_state` | 화면 표시용 엔진 상태. 단일성 판정은 `engine.lock` 파일 락이 한다 | 1행 |

사건 DB와 제어 DB 사이에는 원자성이 없다. 진실은 사건 DB(`imports`, `streams`)이고 엔진이 기동할 때 제어 DB를 거기에 맞춘다.

---

## 6. DB가 스스로 막는 것

아래는 애플리케이션 코드가 아니라 스키마가 거부하는 쓰기다. `tests/test_core_schema.py`가 하나씩 실행해 확인한다.

| 영역 | 막는 것 |
|---|---|
| 계보 | 해시 없는 스트림의 봉인. 처리 중인 스트림의 봉인. 봉인된 스트림의 해시·계보·출처 종류 변경. 스트림 원장 행의 삭제와 `INSERT OR REPLACE` |
| 이벤트 | 근거 없는 시각을 UTC 열에 쓰기. UTC 값과 벽시계 값을 같이 쓰기. 식별 열 변경. 원문 변경. 봉인된 스트림의 행 삭제와 `INSERT OR REPLACE`. 봉인된 이벤트가 가리키는 원문 삭제. 중복 `event_uid` |
| 파일시스템 | 파일 행과 USN 행의 식별 열 변경. 봉인된 스트림의 행 삭제. 파일 행을 다른 스트림에 다시 연결하기 |
| 출처 | 파생 출처 스트림을 원본 관측 단위에 넣기와 그 반대(INSERT와 UPDATE). 로그 단위에 연결된 스트림의 출처 종류 변경. 스트림이 연결된 단위의 삭제. 파생 단위를 `observed`로 바꾸기. 기간 없는 "필터 없음" 선언. 선언의 수정과 삭제 |
| 접근 | 읽기 전용 연결로 증거 DB에 쓰기. 분석 DB에 붙인 증거 DB에 쓰기 |
| 연결 팩토리 | 스키마가 아니라 `core/connect.py`가 연결에 거는 제한이다(`tests/test_core_connect.py`). 가드 설정을 나중에 끄기. 역할 연결로 표·색인·트리거를 만들거나 지우기. MCP 연결로 사람 판정 표 7개에 쓰기. CaseStrata 형식이 아닌 파일을 열어 바꾸기 |
| 승인 | 번호를 건너뛴 승인. 승인의 수정, 삭제, `INSERT OR REPLACE`. 승인 행 없는 판정·후보 처리·정상 예외 등록 |
| 부재 | 자유 술어의 `absent`. 스캔이 끝나지 않은 `absent`. 선언 커버리지의 `absent`. 사유 없는 `unverifiable`. 문장으로 쓴 사유. 템플릿도 술어도 없는 기대 증거. 검사 결과와 기대 증거 정의의 수정과 삭제 |
| 추가 전용 기록 | 분기 판단, 공백, 검증 기록, 후보 제안, 감사 보고, 보고서 스냅숏의 수정, 삭제, `INSERT OR REPLACE` |
| 보드와 보고서 | 형식이 틀린 인용. 등급이나 사유가 없는 인과 연결. 잠금 절의 저장. 보고서 절 버전의 수정과 삭제. 대상 해시 없는 정적 분석 결과 |
| 작업 | 사람 승인 없이 큐에 들어가는 AI의 적재 요청 |

색인 규칙도 테스트로 고정한다. 지워질 수 있는 부모 표를 가리키는 외래키 자식 열에는 색인이 있어야 한다. 없으면 부모 한 행을 지울 때마다 자식 표를 전부 훑는다(실측: 3,333건 정리에 97.6초, 색인을 넣은 뒤 0.9초).

---

## 7. Evidence Atlas 데이터 모델에서 달라진 것

| 항목 | Evidence Atlas | CaseStrata |
|---|---|---|
| 파일 | 사건 DB 1개(39표) + 제어 DB 1개(3표) | 증거 DB(29) + 분석 DB(33) + 제어 DB(4) |
| 사건 격리 | 행마다 `case_id` | 사건마다 파일, `meta.case_uid` |
| 증거 레코드 | `records`(원문 인라인), `sources` | `events` + `records_raw`(사전 압축) + `streams`(원장) |
| 증거 참조 | `record_id`, `fs:<정수>` | 인용 문자열 `ev:`, `fs:`, `usn:`(결정론) |
| 시각 | `time_raw`, `time_utc`, `time_basis` | UTC 값, 벽시계 값, 불확실 폭, `time_kind`, `tz_basis`, `tz_conf` |
| 커버리지 | `source_channels`(첫·끝 시각) | `log_units`, `unit_streams`, `unit_gaps`(중간 공백 포함) |
| 전문 색인 | `records_fts_map` + `records_fts_index` | `raw_fts` 하나(rowid가 원문 키) |
| 경고 | `issues`(레코드마다 한 행) | `ingest_warnings`(집계, 심각도) |
| 사람 판정 | `inv_reviews`, `candidate_reviews`의 행 | `approvals`의 HMAC 체인. 나머지는 표시용 |
| 기대 증거 | 결과를 같은 행에 덮어쓴다 | 정의와 결과(`inv_expectation_runs`, 추가 전용)를 나눈다 |
| 공유 시야 | 뷰어 메모리 | `focus_state` 표 |
| 조회 기록 | `tool_runs`(외부 도구 실행 포함) | 분석 DB의 `tool_runs`는 조회 기록만이다. 외부 도구는 사람이 요청할 때만 돌리고 증거 DB의 `external_tool_runs`에 따로 적는다(2026-12-01) |
| 없앤 표 | | `cases`, `records_fts_map`, `source_graph`, `source_channels`, `issues` |
| 새 표 | | `evidence_roots`, `source_manifests`, `import_streams`, `host_aliases`, `log_units`, `unit_streams`, `unit_gaps`, `codec_dicts`, `interp_revisions`, `usn_rows`, `edge_events`, `rulesets`, `rules`, `derive_runs`, `seal_keys`, `approvals`, `report_snapshots`, `agent_sessions`, `focus_state`, `inv_expectation_runs`, `inflight_streams` |
