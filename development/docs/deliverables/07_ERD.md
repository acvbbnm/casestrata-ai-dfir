# ERD (개체-관계 다이어그램)

| 항목 | 내용 |
|---|---|
| 문서 ID | DOC-07 |
| 작성일 | 2026-11-28 (스키마 버전 3) |
| 원본 | `casestrata/core/store/schema/{evidence,analysis,control}.sql`. 그림은 SQLite가 실행한 스키마를 읽어 `scripts/build_deliverables.py`가 그린다 |
| 관련 문서 | DOC-08 테이블 정의서, `docs/spec/03_ERD_DATA_MODEL.md`(설계 근거) |

## 1. 사건 폴더의 세 DB

사건 하나는 폴더 하나다. 그 안에 쓰는 주체가 다른 SQLite DB 세 개가 있다. 세 DB는 같은 `case_uid`를 가지며, 연결할 때 기대한 값과 다르면 `E_CASE_MISMATCH`로 거부한다.

![세 DB와 DB 사이 참조](diagrams/erd_overview.svg)

| DB | 표 | 담는 것 | 쓰는 주체 | 내구성 |
|---|---|---|---|---|
| `evidence.sqlite` | 28 | 증거 계보, 표준 이벤트, 원문, 전문 색인, 파일시스템 색인, 관계 그래프, 탐지 | 엔진만 | WAL, `synchronous=NORMAL`(원본에서 다시 만들 수 있다) |
| `analysis.sqlite` | 33 | 가설, 인용, 킬체인, 공격자, 탐색 단계, 교차 검토 의견, 승인 체인, 보고서 | 뷰어(사람), MCP(AI 표만) | WAL, `synchronous=FULL`(사람 판정은 정전에도 남아야 한다) |
| `control.sqlite` | 4 | 작업 큐, 엔진 상태 | 엔진, 뷰어, MCP, CLI | WAL, `synchronous=NORMAL` |

## 2. 표기법

- 상자 하나가 표 하나다. 머리에 물리명과 논리명, 아래에 컬럼(키 표시, 이름, 타입 또는 참조 표)을 적는다. 열이 많은 표는 키 열을 먼저 보이고 나머지는 "외 n개 열"로 줄인다.
- 관계선은 까마귀발(Crow's Foot) 표기다. 부모 쪽의 `||`는 "정확히 하나", 자식 쪽의 까마귀발은 "여럿", 그 앞의 `|`는 필수(FK가 NOT NULL), `o`는 선택(FK가 Null 허용)이다. 자식 쪽도 `||`면 1:1(FK가 유일)이다.
- 선은 이웃한 열의 표 사이에만 긋는다. 멀리 있거나 다른 그림의 표를 가리키는 FK는 상자 안의 "→ 참조 표"로 표시한다.
- DB 사이에는 FK가 없다. 분석 DB는 증거를 결정론 인용 키(`ev:`, `fs:`, `usn:`)로, 제어 DB의 작업은 승인 ID로 가리킨다.

## 3. 식별자와 불변 등급

| 종류 | 계산 | 밖으로 나가는 표기 |
|---|---|---|
| 스트림 | SHA-256("cs2-stream", `case_uid`, 계보, 내용 SHA-256) | `st:<hex>` |
| 이벤트 | SHA-256("cs2-event", `stream_uid`, 레코드 위치, 시각 필드 이름)의 앞 16바이트 | `ev:<32 hex>` |
| 파일 행 | SHA-256("cs2-fs", `stream_uid`, entry, sequence, ordinal)의 앞 16바이트 | `fs:<32 hex>` |
| USN 행 | SHA-256("cs2-usn", `stream_uid`, USN 오프셋)의 앞 16바이트 | `usn:<32 hex>` |
| 분석 기록 | 무작위 ID에 종류 접두 | `hyp_`, `exp_`, `chn_`, `stp_`, `lnk_`, `pin_`, `act_`, `rvn_`, `apr_` |

| 등급 | 대상 | 규칙 | 강제 |
|---|---|---|---|
| 사실 | 스트림 식별·해시, 이벤트 식별, 원문, 파일 행 식별 | 봉인 뒤 변경·삭제 불가 | 트리거 |
| 해석 | 이벤트의 시각 열과 정규화 열, 호스트 매핑 | 엔진의 재해석 작업만 바꾼다. 작업마다 `interp_revisions` 한 행 | 코드 경계와 기록 |
| 파생 | 관계 그래프, 탐지, 남은 후보 | 언제든 지우고 다시 만든다 | `derive_runs`에 입력 세대 |
| 판단 | 승인, 검사 결과, 탐색 단계, 의견, 보고서 절·스냅숏, 선언 | 추가 전용 | 수정·삭제 금지 트리거, 승인은 HMAC 체인 |

## 4. 증거 DB (`evidence.sqlite`)

### 4.1 계보와 적재

증거 루트 아래 파일마다 스트림 한 행이 생긴다. 아카이브 멤버는 `parent_stream_id`로 컨테이너를 가리키고, 같은 내용의 스트림은 `duplicate_of`로 먼저 읽은 것을 가리킨다.

![증거 DB: 계보와 적재](diagrams/erd_evidence_lineage.svg)

### 4.2 호스트와 커버리지

로그 단위(호스트, 아티팩트, 채널, 수집 범위)가 부재 판정과 커버리지의 기준이다. 공백은 단위 안에 둔다.

![증거 DB: 호스트와 커버리지](diagrams/erd_evidence_coverage.svg)

### 4.3 이벤트와 원문

원문은 이벤트와 분리해 압축한다. 표 스캔이 원문을 건너뛰게 하기 위해서다. 전문 색인(`raw_fts`)은 `rowid`가 `raw_id`인 FTS5 가상 표다.

![증거 DB: 이벤트와 원문](diagrams/erd_evidence_events.svg)

### 4.4 파일시스템 색인

![증거 DB: 파일시스템 색인](diagrams/erd_evidence_filesystem.svg)

### 4.5 파생

관계 그래프는 적재가 끝날 때마다 통째로 다시 만든다. 관계마다 근거 이벤트가 실존한다.

![증거 DB: 파생(그래프, 탐지, 남은 후보)](diagrams/erd_evidence_derived.svg)

## 5. 분석 DB (`analysis.sqlite`)

### 5.1 승인 체인과 사람 판정

사람의 결정은 `approvals` 행으로만 성립한다. 다른 표의 `adopted_by`, `adopted_at`은 표시용 사본이고, 둘이 다르면 체인이 이긴다. `seq`는 1부터 빈틈 없이 증가한다(트리거).

![분석 DB: 승인 체인과 사람 판정](diagrams/erd_analysis_approval.svg)

### 5.2 AI 추론 원장과 탐색

`explore_steps`는 AI의 도구 호출마다 한 행이다(수사 지도의 재료). `review_notes`는 AI의 교차 검토 의견이다. 둘 다 추가 전용이다.

![분석 DB: AI 추론 원장과 탐색](diagrams/erd_analysis_reasoning.svg)

### 5.3 수사 보드와 공격자

킬체인 단계와 인과 연결은 따로 채택한다. 연결은 근거 등급 셋 중 하나와 이유가 필수이고 자기 자신을 잇지 못한다(CHECK). 공격자 채택의 다이제스트에는 구성원 목록만 들어가서 이름·색을 바꿔도 stale이 되지 않는다.

![분석 DB: 수사 보드와 공격자](diagrams/erd_analysis_board.svg)

### 5.4 보고서와 커버리지

보고서 절은 추가 전용 버전 이력이다. 잠금 절(확인 불가 · 미처리 후보)은 저장되지 않는다(CHECK). 봉인한 보고서 전체는 `report_snapshots`에 정규형 JSON으로 남는다.

![분석 DB: 보고서, 커버리지, 정적 분석](diagrams/erd_analysis_report.svg)

## 6. 제어 DB (`control.sqlite`)

AI가 요청한 작업 중 증거나 해석을 바꾸는 것은 승인 ID 없이 `awaiting_human`을 벗어나지 못한다(CHECK).

![제어 DB: 작업 큐와 엔진 상태](diagrams/erd_control.svg)

## 7. 스키마 버전과 마이그레이션

| 버전 | 마이그레이션 | 내용 |
|---|---|---|
| 1 | `baseline` | 사건 폴더를 만들 때의 기준 스키마 |
| 2 | `0002_streams_sha256_index.sql` | 증거 DB: 내용 해시로 스트림을 찾는 색인(같은 내용을 한 번만 파싱) |
| 3 | `0003_explore_actors_review.sql` | 탐색 단계, 공격자, 교차 검토 의견. 승인 표를 다시 만들어 대상 종류(`actor`, `review_note`)와 결정(`apply`, `dismiss`)을 더했다 |

- 마이그레이션은 DB마다 한 트랜잭션이고, 분석 DB는 먼저 백업한다.
- 이전 설계로 만든 사건 DB는 열지 않는다(`E_SCHEMA_UNSUPPORTED`). 원본에서 다시 적재한다.
