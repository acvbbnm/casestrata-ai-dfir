# 기능명세서

## 1. 작성 규칙

- 기능 ID는 `FUNC-001`부터 매긴다. 각 기능은 요구사항 ID(`REQ-`)와 화면 ID(`SCR-`, `POP-`)로 추적한다.
- 입력값의 "필수"는 빠지면 `E_INVALID_PARAMS`다. 글자 수·형식 제한은 서버가 검사한다.
- 오류는 HTTP·MCP·CLI가 같은 본문 `{code, message, retryable, detail}`을 쓴다. 코드 목록은 DOC-09 6장에 있다.
- 서버의 오류 문장(`message`)은 한국어다. 화면은 `문장 (코드)`로 보인다.

## 2. 상태 전이

### 2.1 작업(job)

![작업 상태 전이: AI 요청은 사람 승인 없이 대기를 벗어나지 못한다](diagrams/state_job.svg)

### 2.2 스트림

![스트림 상태 전이: 10개 상태와 조회에 보이는지 여부](diagrams/state_stream.svg)

### 2.3 판정 대상

![판정 대상의 상태: AI 초안, 확정, 철회, 근거 바뀜](diagrams/state_judgment.svg)

## 3. 사건과 적재

### FUNC-001 사건 폴더 생성

| 항목 | 내용 |
|---|---|
| 추적 | REQ-001 · CLI `casestrata init` |
| 사전 조건 | 사건 폴더 경로가 로컬 디스크에 있다. 동기화 폴더·네트워크 경로가 아니다 |
| 입력 | `CASE`(필수, 경로), `--case-uid`(선택, 영문·숫자·`._-` 1~64자), `--passphrase-later`(선택). 승인 암호구(필수, 12자 이상, 터미널이면 두 번 입력, 파이프면 첫 줄) |
| 처리 | 세 DB(증거·분석·제어)를 같은 `case_uid`로 만든다. 암호구에서 scrypt로 키를 유도하고 검증값만 저장한다(암호구·키는 저장하지 않음) |
| 출력 | 표준 출력에 `case_uid` 한 줄. 종료 코드 0 |
| 예외 | 동기화 폴더·네트워크 경로 `E_DB_PATH_UNSAFE` · 12자 미만·두 입력 불일치 `E_INVALID_PARAMS`(종료 코드 2) |

### FUNC-002 증거 루트 등록 (사람)

| 항목 | 내용 |
|---|---|
| 추적 | REQ-002, REQ-010, REQ-052 · POP-06, CLI `root add` |
| 사전 조건 | 잠금 해제 상태(화면). 암호구 재입력 |
| 입력 | 경로(필수), 라벨(필수, NFC, 64자 이하, 사건 안에서 유일), 종류(수집본 / 질의 결과 내보내기), 내보내기 조건 선언(선택: 제품·질의·기간·호스트·필터 유무) |
| 처리 | 승인 행(`evidence_root`, `authorize`)을 서명하고 `register_root` 작업을 넣는다. 엔진이 경로를 실제 위치로 풀어 사건 폴더와 겹치는지 보고, 있으면 루트를 등록한다 |
| 출력 | 승인 ID, 작업 ID. 작업 결과 `{root_id, label}` |
| 예외 | 겹침 `E_OUTPUT_UNDER_INPUT` · 경로 없음 `E_NOT_FOUND` · 정규화하면 다른 곳이 되는 `\\?\` 경로, 중복 라벨 `E_INVALID_PARAMS` · 암호구 틀림 `E_UNLOCK_INVALID` |

### FUNC-003 AI 증거 폴더 제안

| 항목 | 내용 |
|---|---|
| 추적 | REQ-003 · MCP `propose_evidence_root` |
| 사전 조건 | MCP 세션. 사람 서명 전에는 디스크를 건드리지 않는다 |
| 입력 | `path`(필수, 로컬 절대 경로, 4,000자 이하, NUL 없음), `label`(필수), `note`(선택, 수집 맥락 2,000자 이하), `from`·`because`(선택) |
| 처리 | 글자만 검사한다: 앞 두 글자가 구분자(UNC·장치 경로) 거부, 상대 경로 거부, Windows 네트워크 드라이브 거부, 사건 폴더와 글자로 겹치는지 비교. 통과하면 `register_root` 작업을 `awaiting_human`으로 넣는다(`ingest: true`) |
| 출력 | `{job_uid, state: "awaiting_human", viewer, next}` |
| 예외 | 네트워크·장치·상대 경로, 네트워크 드라이브 `E_INVALID_PARAMS` · 사건 폴더와 겹침 `E_OUTPUT_UNDER_INPUT` |

### FUNC-004 AI 폴더 확인과 거절

| 항목 | 내용 |
|---|---|
| 추적 | REQ-003 · POP-05, HTTP `POST /api/jobs/<uid>/authorize` |
| 사전 조건 | 작업이 `awaiting_human`이다. 화면은 5초마다 대기 작업을 확인해 다른 창이 열려 있지 않을 때 창을 띄운다 |
| 입력 | 결정(필수: `authorize` 또는 `reject`), 거절 이유(거절이면 필수), 승인 암호구(필수, 첫 사용이면 정하기와 한 번 더), `If-Match`(창이 받은 다이제스트) |
| 처리 | 승인이면 서명 뒤 작업을 `queued`로 바꾼다. 엔진이 경로 존재·겹침을 실제로 검사해 등록하고, 같은 승인 ID로 적재 작업을 이어 넣는다. 거절이면 서명 뒤 작업을 `cancelled`로 끝낸다 |
| 출력 | 알림 "등록과 적재를 시작합니다" 또는 "거절했습니다" |
| 예외 | 거절 이유 없음 `E_INVALID_PARAMS`("this decision needs a reason") · 대기 상태가 아님 `E_INVALID_PARAMS` · 서명 뒤 경로 없음은 엔진 작업 `failed`(`E_NOT_FOUND`) |

![AI 증거 폴더 제안과 확인 한 번의 시퀀스](diagrams/seq_folder.svg)

### FUNC-005 적재

| 항목 | 내용 |
|---|---|
| 추적 | REQ-004~009, REQ-052 · SCR-11, CLI `ingest`·`engine`·`tool` |
| 사전 조건 | 루트가 등록됐다. 엔진이 떠 있다 |
| 입력 | 루트(라벨이나 번호). 외부 도구 요청은 도구 이름과 원본 스트림 하나(인용 키나 계보) |
| 처리 | 발견: 모든 파일을 스트림 원장에 `pending`으로 올린다(링크·접근 거부·특수 파일은 `blocked`). 아카이브는 이름과 앞머리 바이트가 함께 맞을 때 연다: ZIP, tar·tar.gz, 그리고 혼자 gzip 압축된 파일(`auth.log.2.gz`, S3에 보관된 CloudTrail `*.json.gz`). `.gz` 파일은 멤버 하나(`.gz`를 뗀 이름)짜리 아카이브로 읽으며, 이어 붙인 gzip 멤버는 한 파일로 푼다. 연도 없는 시각의 파일 날짜는 gzip 헤더가 남긴 원본의 수정 시각(logrotate의 gzip이 남긴다), 없으면 `.gz` 파일의 수정 시각이다. ZIP·tar 멤버는 파일 날짜를 쓰지 않는다. CloudTrail 문서는 1MiB씩 읽으며 `Records`의 이벤트를 하나씩 꺼내 문서 크기와 상관없이 워커 메모리 안에서 읽는다. 이벤트 하나는 64MiB까지다. 문서에서 그보다 크거나 깨진 이벤트를 만나면 앞의 이벤트를 남기고 거기서 멈춘다. 줄 단위 내보내기는 64MiB를 넘는 줄 하나만 건너뛰고 계속 읽는다(줄 끝은 LF, CRLF, CR 모두). 64비트를 넘는 정수는 실수로 읽고, 다시 쓸 수 없는 이벤트(짝 없는 서로게이트)는 그 이벤트만 잃는다. 아카이브 안의 아카이브도 같은 한도(멤버 크기, 풀린 합, 멤버 수, 깊이)로 연다. 스풀: 원본을 순차 1회 읽으며 SHA-256을 계산한다(64MiB까지 메모리). 워커: 스트림마다 서브프로세스가 파싱·정규화·시각 해석·규칙 평가를 한다. writer: 5,000건 단위로 쓰고, 스트림이 끝나면 봉인한다. 원문은 스트림별 사전(첫 배치에서 고르게 뽑은 기록 100건의 끝 32KiB, `codec_dicts`)으로 zstd 압축해 둔다(`zstandard`가 없으면 zlib). 사전은 고칠 수 없다. 압축해도 작아지지 않는 원문은 그대로 둔다. 봉인 전 행은 조회에 보이지 않는다. 같은 내용이 이미 봉인됐으면 파싱하지 않는다. 끝나면 관계 그래프를 다시 만든다 |
| 출력 | 작업 결과 `{import_id, root_id, streams: {상태별 수}, graph: {nodes, edges, scanned}}`, 단계 `leads → evidence → graph`. 외부 도구 요청(`casestrata tool`, 작업 인자 `tool`·`stream`)이면 엔진이 그 스트림의 사본에 사람이 경로를 정해 둔 프로그램을 셸 없이 돌리고, 출력을 그 스트림을 부모로 하는 `tool_output` 스트림으로 적재하며, 실행(도구 판, 실행 파일·입력·출력 해시, 인자, 종료 코드)을 `external_tool_runs`에 적는다. 결과에 `tool_run: {run_id, tool, tool_version, exit_code, input, output}`이 붙는다(결정 기록 006) |
| 예외 | 손상·잘림은 `partial`과 경고. 읽지 못한 레코드가 하나라도 있으면 `partial`이다: 원문만 남고 필드를 읽지 못한 EVTX 레코드, 열로 읽지 못한 CSV 행, 시각이 없어 행이 되지 못한 `$J` 레코드도 `records_failed`에 든다. 줄 단위 로그의 읽지 못한 줄은 `unparsed_line`(degraded) 경고로 남아 그 로그의 "없음" 판정을 막는다 · 워커 사망은 1회 재시도 뒤 `failed`(포이즌) · 자원 한도는 `blocked` · 디스크 부족 `E_STORAGE`(엔진도 멈춘다) · 등록 안 된 루트 `E_ROOT_NOT_REGISTERED` · 외부 도구 요청: 경로를 정하지 않은 도구 `E_NOT_FOUND`, 원본이 아니거나 아카이브 안에 있거나 도구가 읽지 않는 종류의 스트림과 적재 뒤 바뀐 원본 `E_INVALID_PARAMS`. 도구가 실패 종료하면 작업은 `finished`이고 결과의 `exit_code`와 작업 로그에 남는다 |

### FUNC-006 엔진 단일성과 작업 큐

| 항목 | 내용 |
|---|---|
| 추적 | REQ-006 · CLI `engine`, `jobs` |
| 처리 | 사건 폴더의 `engine.lock`에 OS 락을 건다. 다른 엔진이 쥐고 있으면 표준 오류에 한 줄을 쓰고 0으로 끝난다. 작업 큐에서 하나씩 집어 처리하고 진행 로그를 남긴다. 재기동 때 봉인 안 된 행을 지운다. `jobs CASE <작업 ID> --cancel`로 사람이 작업을 멈춘다: 기다리는 작업은 바로 `cancelled`가 되고, 도는 적재·외부 도구·재탐지·재정규화는 엔진이 취소 요청을 알아채 끝낸다 |
| 출력 | `jobs`: 작업 ID·종류·상태·단계·에러 코드(탭 구분) |
| 예외 | 엔진 사망은 OS가 락을 푼다. 워커가 남아도 다음 엔진을 막지 않는다 |

## 4. 정규화, 시각, 파생

### FUNC-007 정규화와 시각 해석

| 항목 | 내용 |
|---|---|
| 추적 | REQ-011, REQ-012, REQ-016 |
| 처리 | 매핑 YAML로 정규화 컬럼 25개와 등록된 2차 속성을 채운다. Timeliner가 시각을 해석한다: 레코드에 오프셋이 있으면 `exact`, 형식상 UTC면 `exact`, 호스트 설정 시간대면 `derived`, 연도 추정이면 `assumed`, 근거가 없으면 벽시계 값만 두고 `ambiguous`(UTC 열은 비운다) |
| 출력 | 이벤트 ID `ev:<32 hex>` = SHA-256(스트림 ID, 레코드 위치, 시각 필드 이름)의 앞 16바이트 |
| 예외 | 매핑 없는 이벤트 코드는 공통 매핑으로 적재하고 경고로 집계한다 |

### FUNC-008 호스트 연도·시간대 지정

| 항목 | 내용 |
|---|---|
| 추적 | REQ-013, REQ-036 · POP-08, HTTP `POST /api/host_tz` |
| 사전 조건 | 잠금 해제. 시간대 미정 줄에 그 호스트의 점이 있거나, 그 호스트에 연도를 추정한 점이 있다 |
| 입력 | 호스트(필수), 시간대(필수, IANA 이름), 연도(선택, 1970~9999 정수: 연도 없이 적힌 로그의 첫 줄 연도), 승인 암호구 재입력 |
| 처리 | 승인 행(`reinterpretation`, 대상 `tz:<호스트>`, 제안에 연도 포함)을 서명하고 재해석 작업을 넣는다. 엔진이 호스트에 `tz_basis = user_override`를 적고, 그 호스트의 시각 없는 이벤트와 그동안의 호스트 시간대로 놓였던 이벤트(`user_override`·`host_config`·`year_assumed`)를 벽시계 값에서 새 시간대로 다시 계산한다(`derived`, 일광절약 겹침 구간은 `assumed`와 1시간 불확실). 그래서 한 호스트의 시각이 두 시간대로 갈리지 않는다. 레코드가 오프셋이나 UTC로 적은 시각은 건드리지 않는다. 새 연도나 시간대로 놓을 수 없는 시각(평년의 2월 29일, 9999년 12월 31일의 서쪽 시간대 등)은 옛 시간대에 남겨 두지 않고 시각 미정으로 되돌린다. 벽시계 값은 보존해 다음 지정에 쓰고, 작업 결과에 `events_left`로 센다. 서머타임으로 건너뛴 시각은 원문 표기에서 벽시계 값을 다시 읽어 한 시간 밀리지 않는다. 연도 없이 적힌 시각(BSD syslog)은 Plaso와 같이 파일 날짜로 연도를 추정한 것이라 `year_assumed`·`assumed`로 남는다. 연도를 주면 그 연도가 호스트에서 가장 이른 줄의 연도가 되고, 모든 줄을 파일 날짜로 추정한 자리(적재 때 줄마다 정한 연도)에서 같은 햇수만큼 옮긴다. 달 경계에서 몇 초 순서가 어긋난 줄도 한 해 밀리지 않는다. 그래서 회전된 로그(`auth.log.1`과 `auth.log`) 사이의 순서가 지켜진다. 로그가 하나면 연도와 시간대 모두 사람 지정(`user_override`, `derived`)이다. 로그가 여럿이면 로그 사이 순서가 여전히 파일 날짜에 기대므로 `assumed`로 둔다. 세대를 올리고 관계 그래프를 다시 만든다 |
| 출력 | 작업 결과 `{host, tz, rev, events_changed}`. 지도에서 그 점이 시간축으로 옮겨 간다 |
| 예외 | 서명 없음 `E_HUMAN_ONLY` · 없는 시간대 이름, 범위 밖·정수 아닌 연도 `E_INVALID_PARAMS` · 없는 호스트 `E_NOT_FOUND` |

### FUNC-009 규칙 탐지

| 항목 | 내용 |
|---|---|
| 추적 | REQ-018 · SCR-07 |
| 처리 | 적재 중 워커가 규칙셋을 평가해 탐지 후보를 남긴다. 규칙셋은 내장 규칙과 사람이 준 폴더(`casestrata engine --rules`, `CASESTRATA_RULES`)의 Sigma 규칙이다. 규칙을 아티팩트·채널·이벤트 코드로 미리 색인해 레코드마다 후보만 평가한다. SigmaHQ의 이름으로 적은 필드는 레코드가 원래 가진 값을 먼저 보고 없으면 표준 필드를 본다. 일치한 규칙마다 맞은 필드 이름을 남기고 규칙의 태그를 둔다. ID가 같은 다른 규칙, 열 수 없는 파일, YAML이 아닌 파일은 건너뛴 규칙으로 남는다. 규칙마다 활성·건너뜀과 건너뛴 사유를 둔다. `rescan_rules` 작업으로 다시 평가한다 |
| 출력 | 탐지 목록과 "활성 N개, 건너뜀 M개". 조회 행의 `rule_fields`(규칙 ID마다 맞은 필드). 탐지 화면은 건너뛴 사유별 건수와 "지금 규칙으로 다시 탐지"(`POST /api/rules/rescan`)를, MCP는 `case_overview`와 탐지로 거른 `query_events` 응답의 `rules`를 싣는다. 재탐지 결과에는 평가가 끝나지 않아 포기한 이벤트 수(`given_up`)가 든다 |

### FUNC-010 관계 그래프 파생

| 항목 | 내용 |
|---|---|
| 추적 | REQ-023 · 작업 `derive_graph` |
| 처리 | 봉인된 이벤트에서 개체(호스트·계정·주소·프로세스)와 관계를 만든다: `logon`(로그온된 호스트에 남는 성공 기록 4624·4778·1149·`ssh_accepted`만), `logon_from`, `explicit_credentials`(4648, 기록 호스트에서 대상 서버로), `flow`, `exec`. 관계마다 근거 이벤트를 최대 1,000건 둔다. 매번 통째로 다시 만든다 |
| 출력 | `{derive_id, scanned, nodes, edges}` |

## 5. 조회와 분석

### FUNC-011 이벤트 조회

| 항목 | 내용 |
|---|---|
| 추적 | REQ-017 · SCR-06, HTTP `GET /api/events`, MCP `query_events` |
| 입력 | `filter`(JSON: hosts, artifacts, channels, lanes, event_codes, event_types, outcomes, accounts, actors, targets, ips, src_ips, dst_ips, processes, sessions, hashes, origins, rules, detected, attrs, contains, from_us, to_us), `cursor`, `limit` |
| 처리 | 시간순으로 한 쪽을 읽는다. 스캔 예산을 넘기면 하한값과 이어 세는 커서를 준다. 계정·프로그램·이벤트 종류·레인·규칙 탐지로 거르는 조회는 색인으로 찾는다(계정과 프로그램은 대소문자를 가리지 않는 색인). 값이 여럿이면 값마다 시간 순서로 쪽 크기만큼만 읽어 합친다 |
| 출력 | 봉투: `rows, total, total_kind(exact·lower_bound), scan_complete, has_more, next_cursor, excluded, completeness, coverage, generation, generation_changed` |
| 예외 | 모르는 필터 필드 `E_INVALID_PARAMS` · 다른 필터의 커서 `E_CURSOR_INVALID` |

### FUNC-012 원본 전문 검색

| 항목 | 내용 |
|---|---|
| 추적 | REQ-015 · SCR-07, MCP `search` |
| 입력 | `text`(필수), `mode`(`word` 기본·`phrase`·`substring`), `filter`, `cursor`, `limit` |
| 처리 | 낱말은 접두 검색, 구문은 후보를 원문으로 다시 확인, 부분 문자열은 원문 전수 훑기. 한글이 든 낱말은 접두 검색이 된다 |
| 출력 | 봉투. 방식마다 총건수의 뜻이 다르다 |

### FUNC-013 파일시스템 조회

| 항목 | 내용 |
|---|---|
| 추적 | REQ-014 · SCR-08, MCP `files` |
| 입력 | 이름(쉼표로 여러 개), 경로 일부, 보기(전체·삭제된 것·`$SI<$FN`·초 미만 0) |
| 출력 | 행마다 이름, 경로, 사용 중 여부, `$SI`·`$FN` 시각, 크기, 인용 키 `fs:` |

### FUNC-014 원문 한 건 보기

| 항목 | 내용 |
|---|---|
| 추적 | REQ-011 · POP-04, HTTP `GET /api/raw/<cite>`, MCP `get_raw` |
| 입력 | 인용 키(필수), `offset`, `limit` |
| 출력 | 원문 텍스트, 크기. 남은 내용이 있으면 `clipped`와 `next_offset`. 목록 응답에는 원문을 넣지 않는다 |
| 예외 | 없는 인용 `E_NOT_FOUND` |

### FUNC-015 ~ FUNC-019 분석

| 기능 ID | 기능 | 입력 | 출력 | 추적 |
|---|---|---|---|---|
| FUNC-015 | 교차 조회 | `key_type`(account·host·ip·session·hash·process), `value`, `filter` | 출처별 일치와 필드 근거. 계정은 같은 SID를 가진 다른 이름의 기록을 `mapped`로 잇고, 두 이름을 함께 적은 기록을 근거로 붙인다(SID는 저장된 소문자 꼴로 찾는다). 이은 기록이 다른 장비에 있으면 `sid_joins_across_hosts`로 알린다(복제 이미지의 로컬 계정은 SID가 같다) | REQ-021 · SCR-06 |
| FUNC-016 | 교차 확인 | 인용 키, `window_seconds` | 다른 출처의 뒷받침(사본은 독립 근거 아님) | REQ-022 · SCR-06 |
| FUNC-017 | 호스트 간 이동·하이브리드 피벗 | `filter`, `window_minutes` | 이동(출발·도착·방법·계정·건수)과 이어진 경로(20개를 넘어 잘렸으면 `chains_truncated`), 온프레미스-클라우드 연결. 이동은 성공한 로그온에서 가린다: 로그온 유형 3·10(EVTX, 옛 EVT, 유형을 숫자로 싣는 내보내기), SSH, 운영체제 로그인 원장의 다른 주소에서 온 로그인(auditd `USER_LOGIN`, wtmp). 방화벽·DB의 자체 로그인과 UAC `last` 출력은 이동이 아니다. 클라우드 쪽은 CloudTrail만이 아니라 클라우드 감사 기록 전부이고, 필터의 `artifacts`는 온프레미스 쪽만 좁힌다. 세션이 같아도 시각을 모르면 `high`가 아니다 | REQ-022 · SCR-09 |
| FUNC-018 | 모순·이상치 | `filter` | 로그 공백·삭제(로그 서비스 종료 1100 뒤 10분 안에 Windows 시작 4608이 있으면 재시작 공백 `logging_stopped:restart`), 타임스톰핑, 기록 없는 실행 / 점수와 기여 특성, 근거 기록의 처음·마지막 시각 | REQ-019, REQ-020 · SCR-04, SCR-07 |
| FUNC-019 | 트리아지 브리프 | `filter` | 첫 판단용 항목(등급, 수준, 근거 계열, 인용) | REQ-022 · SCR-09 |

## 6. AI 수사 기록

### FUNC-020 가설·기대 증거·검사

| 항목 | 내용 |
|---|---|
| 추적 | REQ-024, REQ-025 · SCR-03, MCP `open_hypothesis`·`update_hypothesis`·`add_expectation`·`check_expected` |
| 입력 | 가설: `title`·`statement`(필수), `parent_uid`. 상태 제안: `open·supported·refuted·inconclusive`와 이유. 기대 증거: `polarity`(`expect_present`·`expect_absent`), 서버 템플릿 ID와 매개변수 또는 자유 술어(필터 객체) |
| 처리 | 검사 결과는 `present`·`absent`·`unverifiable` 중 하나와 구조화된 사유, 근거 로그 단위, 정책 해시를 추가 전용으로 남긴다. `absent`는 서버 템플릿이고 여섯 조건을 모두 만족할 때만 나온다: 원본에서 관측한 로그 단위가 검사 창을 덮는다, 창과 겹치는 공백이 없다, 그 단위의 스트림이 모두 적재 완료다, 그 이벤트가 기록되는 설정이었다, 주변 시각이 `exact`·`derived`다, 술어를 전체에 평가해 0건이다. 거짓인 조건이 사유로 남는다 |
| 출력 | 가설 ID `hyp_…`, 기대 증거 ID `exp_…`, 검사 번호와 판정 |
| 예외 | 자유 술어의 `absent` 기록 시도 `E_ABSENT_POLICY` · 모르는 필터 필드 `E_INVALID_PARAMS` · 상태 없이 이유만 준 `update_hypothesis` `E_INVALID_PARAMS` · 사람이 쓴 가설의 본문을 AI가 고치려 함 `E_HUMAN_ONLY`(AI가 쓴 가설은 사람이 판정한 뒤에도 AI가 고칠 수 있고, 그러면 판정이 stale이 된다) |

### FUNC-021 인용·공백·분기 판단

| 항목 | 내용 |
|---|---|
| 추적 | REQ-024 · MCP `cite`·`mark_gap`·`record_decision` |
| 입력 | 인용: `target_kind`(hypothesis·expectation·decision·gap·chain·chain_step·pin·annotation·candidate), `target_id`, `cite`, `stance`(supports·refutes·context), `note`. 공백: `description`, `reason`(not_collected·log_not_retained·log_gap·log_cleared·incomplete_ingest·parser_gap·event_not_logged·ambiguous_time·scan_incomplete·derived_source·out_of_scope·other). 판단: `question`, `chosen`, `rationale`, `options` |
| 예외 | 형식이 틀린 인용 `E_INVALID_PARAMS` · 증거 DB에 없는 대상 `E_CITE_NOT_FOUND` |

### FUNC-022 AI 탐색 단계 기록

| 항목 | 내용 |
|---|---|
| 추적 | REQ-026 · SCR-01, MCP 도구 43개의 공통 인자 |
| 입력 | `from`(선택, `<종류>:<값>` 형식 참조 목록), `because`(선택, 빈 문자열 불가) |
| 처리 | 탐색 단계를 남기지 않는 도구 6개(`focus_read`, `focus_suggest`, `job_status`, `templates`, `reasoning_tree`, `report_sections`)를 뺀 모든 호출에 한 행을 추가 전용으로 남긴다. 이 6개에 `from`·`because`를 넣으면 `E_INVALID_PARAMS`다. 남기는 것: 도구 이름, 출발 단서, 이유, 찾은 단서(응답의 인용 키와 만든 기록의 ID), 찾은 수, 막다른 길 여부(조회 도구가 0건이면 참) |
| 출력 | 지도에 탐색 선(점선)과 점이 생긴다 |
| 예외 | 형식이 틀린 참조, 빈 이유 `E_INVALID_PARAMS` |

![AI 수사가 지도에 뜨는 과정](diagrams/seq_live.svg)

### FUNC-023 킬체인 초안

| 항목 | 내용 |
|---|---|
| 추적 | REQ-039 · SCR-05, MCP `draft_chain`·`draft_step`·`draft_link`·`draft_pin` |
| 입력 | 체인: `name`, `description`. 단계: `chain_uid`, `cite`, `title`, `stage`(ATT&CK 전술 이름이나 한국어 단계명), `summary`(공격 흐름 화면에 보일 행위 요약), `technique`(선택, ATT&CK 기법 ID `T1059`·`T1059.001`, 소문자는 대문자로 바꾼다). 연결: `from_step`, `to_step`, `basis`(direct_reference·cross_artifact_corroboration·temporal_hypothesis), `rationale`(필수) |
| 처리 | 출처 `ai`로 남긴다. AI는 자기가 쓴 단계를 `edit_step`으로 고친다(사람이 쓰거나 채택한 단계는 못 고친다). 사람은 수사 보드의 단계 "고치기"와 "단계 추가"에서 기법 ID를 넣고 고친다. 단계명은 전술 13개 중 하나로 읽는다(정찰, 최초 침투, 실행, 지속, 권한 상승, 방어 회피, 자격 증명, 내부 탐색, 횡이동, 수집, 명령 제어, 유출, 영향) |
| 예외 | 근거 등급·이유 없음, 자기 자신 연결, 형식이 다른 기법 ID `E_INVALID_PARAMS` |

### FUNC-024 공격자 제안과 구성원 지정

| 항목 | 내용 |
|---|---|
| 추적 | REQ-027 · MCP `propose_actor`·`assign_actor`·`actors` |
| 입력 | 이름, 구성원 참조 목록(`ev:`·`step:`·`pin:`·`hyp:` 등), 근거(왜 다른 공격자로 보는지) |
| 처리 | 색 슬롯은 0~9를 차례로 준다(5색, 여섯째부터 같은 색에 점선 무늬). 채택된 공격자의 구성원을 바꾸면 그 채택이 stale이 된다. 이름·색 변경은 stale을 만들지 않는다 |
| 예외 | 잘못된 참조 `E_INVALID_PARAMS` · 같은 구성원을 더하면서 뺌 `E_INVALID_PARAMS` · 사람이 만든 공격자의 구성원을 AI가 바꾸려 함 `E_HUMAN_ONLY` |

### FUNC-025 공유 시야

| 항목 | 내용 |
|---|---|
| 추적 | REQ-031 · SCR-01, MCP `focus_read`·`focus_suggest`, HTTP `PUT /api/focus` |
| 처리 | 사람 칸: 지금 화면과 지도에서 고른 점(`selected`, `label`). AI 칸: 강조할 참조(최대 50개)와 한 줄 안내. AI는 화면을 바꾸지 않는다 |

## 7. 수사 지도

### FUNC-026 지도 생성

| 항목 | 내용 |
|---|---|
| 추적 | REQ-032, REQ-033 · SCR-01, HTTP `GET /api/map` |
| 처리 | 탐색 단계·가설·킬체인·핀·공격자·승인 체인을 읽어 점(증거·개체·가설·막다른 길)과 선(탐색·체인·가설)을 만든다. 점의 상태는 채택(사람 판정)·AI 근거·가설·끊긴 길. 순서 키는 점의 UTC 시각, 없으면 이웃의 시각. 시간대가 없는 증거는 `undated`로 뺀다. 연결 요소마다 처음 본 점이 관측 지점이다. 공격자별 킬체인 단계(`bands`)는 단계를 전술로 읽어 시간순으로 놓는다. 화면은 이것으로 나무를 그린다: 관측 지점이 뿌리이고, 점마다 처음 닿은 점에 매달린다. 뿌리의 갈래는 갈래가 시작하는 시각이 관측 지점보다 이르면 왼쪽, 아니면 오른쪽에 놓고, 끝 점 하나가 한 줄을 차지한다. 나무 밖의 선(인용, 킬체인 연결)은 고른 점에 닿는 것만 그린다. 공격 경로는 킬체인 단계를 시간순으로 이으며 나무의 가지를 따라간다 |
| 출력 | `{points, lines, actors, bands, stages, undated, version}` |

### FUNC-047 공격 흐름

| 항목 | 내용 |
|---|---|
| 추적 | REQ-060 · SCR-12, HTTP `GET /api/flow` |
| 처리 | 킬체인 단계마다 근거 기록의 시각·호스트·아티팩트를 붙인다. 장소는 아티팩트와 호스트로 정한다: CloudTrail 등은 클라우드, 호스트 없는 PCAP·Zeek 등은 네트워크, 나머지는 호스트. 트랙은 공격자별(없으면 미구분) 단계를 시각순으로 놓는다. 이동은 한 킬체인 안에서 이어지는 두 단계의 장소가 다를 때 하나이고, 같은 경로는 화살표 하나로 합친다(두 킬체인이 시간으로 섞여 생기는 왕복은 이동이 아니다). ATT&CK 표는 전술 13개(ID 포함) 열마다 기법 ID별로 단계를 묶는다. 단계 상태는 사람이 쓰거나 채택했으면 `adopted`, 아니면 `ai` |
| 출력 | `{actors, steps, tracks, zones, moves, matrix, unstaged, version}` |

### FUNC-027 실시간 갱신

| 항목 | 내용 |
|---|---|
| 추적 | REQ-035 · SCR-01, HTTP `GET /api/changes` |
| 처리 | 화면이 2초마다 변경 토큰을 묻는다. 토큰은 탐색 단계·승인·가설·체인·핀·공격자·공유 시야·의견의 변화와 증거 DB의 세대·재해석 번호·봉인된 스트림 수로 만든다. 토큰이 바뀌면 지도를 다시 읽는다 |
| 출력 | `{version, pid, case_uid}` |

## 8. 사람 판정과 승인

### FUNC-028 잠금 해제 세션

| 항목 | 내용 |
|---|---|
| 추적 | REQ-044, REQ-055 · POP-01, HTTP `POST /api/unlock`·`/api/setup`·`/api/lock`·`/api/rekey` |
| 입력 | 승인 암호구(필수). 첫 사용이면 정하기(12자 이상)와 한 번 더 |
| 처리 | 맞으면 키를 뷰어 메모리에 두고 토큰을 준다(쿠키 아님, 헤더 `X-CS-Unlock`). 15분 동안 쓰지 않으면 잠긴다. 5번 틀리면 잠기고 대기 시간이 매번 두 배가 된다 |
| 출력 | `{token, idle_s: 900}` |
| 예외 | 틀림 `E_UNLOCK_INVALID` · 잠김 `E_UNLOCK_LOCKED`(`retry_after_s`) · 세션 없음 `E_UNLOCK_REQUIRED` |

### FUNC-029 판정·채택

| 항목 | 내용 |
|---|---|
| 추적 | REQ-034, REQ-046 · POP-02, HTTP `GET /api/review/<종류>/<ID>`, `POST /api/approvals` |
| 사전 조건 | 잠금 해제 |
| 입력 | 대상 종류(hypothesis·expectation·candidate·pin·annotation·chain·chain_step·chain_link·actor·review_note·allowlist), 대상 ID, 결정(종류별: accept·reject·needs_more / adopt / accept·unrelated·needs_more / apply·dismiss / revoke), 이유(기각·무관·철회는 필수), `If-Match`(창이 받은 다이제스트) |
| 처리 | 창을 열 때 서버가 대상 본문·인용·근거 로그 단위로 다이제스트를 계산해 준다. 판정을 누르면 지금 상태로 다시 계산해 같을 때만 HMAC 서명한 승인 행을 추가한다. 승인 행은 직전 행의 MAC을 품는다 |
| 출력 | 승인 ID. 지도에서 채택한 점은 진한 색, 선은 굵은 실선 |
| 예외 | 다이제스트 불일치 409 `E_DIGEST_MISMATCH`(`detail.refresh`) · 이유 없음 `E_INVALID_PARAMS` · 권한 부여 종류를 이 경로로 보냄 `E_REAUTH_REQUIRED` |

![판정: 본 것과 서명하는 것의 일치](diagrams/seq_judge.svg)

### FUNC-030 ~ FUNC-034 판정의 변형

| 기능 ID | 기능 | 입력과 처리 | 오류 | 추적 |
|---|---|---|---|---|
| FUNC-030 | 철회 | 제안 `{revokes: <지금 유효한 승인 ID>}`와 이유. 의견 처리의 철회는 그 승인이 처리한 의견 목록을 다시 읽는다 | 유효하지 않은 승인 `E_INVALID_PARAMS` | REQ-046 · POP-02 |
| FUNC-031 | stale 판정 | 승인 때의 다이제스트와 지금 다시 계산한 값이 다르면 stale. 인용 증거의 판, 본문, 로그 단위, 정책 해시, 공격자 구성원, 보고서 봉인의 수사 기록 해시, 기대 증거가 판정된 로그 단위, 봉인한 보고서가 기댄 판정의 상태가 재료다 | 없음(표시) | REQ-046 · SCR 전체 |
| FUNC-032 | 남은 후보 처리 | 결정 `accept`(연결됨)·`unrelated`(무관, 사유 필수)·`needs_more`(추가 조사), 또는 정상 예외 등록(승인 필수). 저장되는 상태 이름은 `linked`·`unrelated`·`more`다 | 사유 없음 `E_INVALID_PARAMS` | REQ-038 · SCR-04 |
| FUNC-033 | 지도에 사실로 올리기 | 핀: 인용 키, 제목, 태그, 메모. 메모·IOC: 종류(comment·tag·ioc), IOC 종류와 값. 사람이 만든 점은 처음부터 채택 | 형식이 틀린 인용 `E_INVALID_PARAMS` | REQ-040 · POP-09 |
| FUNC-034 | 공격자 채택·이름·색 | 채택은 POP-02(`actor`·`adopt`). 이름과 색 슬롯(0~9)은 POP-10에서 `PUT /api/actors/label`로 바꾼다. 채택 다이제스트는 구성원만 보므로 채택은 그대로다 | 범위 밖 색 `E_INVALID_PARAMS` | REQ-027 · SCR-01 · POP-10 |

## 9. 교차 검토와 보고서

### FUNC-035 AI 교차 검토 의견 작성

| 항목 | 내용 |
|---|---|
| 추적 | REQ-043 · MCP `review_note`·`review_notes` |
| 입력 | `kind`(missing_candidate·weak_link·contradiction·other), `body`(필수), `target_ref`(선택), `cites`(선택) |
| 처리 | 의견은 추가 전용이다(수정·삭제 금지 트리거) |
| 출력 | 의견 ID `rvn_…` |

### FUNC-036 의견 처리 (반영·여러 건 무시)

| 항목 | 내용 |
|---|---|
| 추적 | REQ-043 · SCR-02 |
| 입력 | 고른 의견들(고르지 않고 무시하면 남은 전부), 결정 `apply`·`dismiss`. 무시는 이유가 필요 없다 |
| 처리 | 한 건이면 대상 ID가 의견 ID, 여러 건이면 `rvn_set_<정렬한 ID를 공백으로 이은 문자열의 SHA-256 앞 16자>`. 다이제스트에 각 의견 본문이 들어간다. 승인 행 하나가 여러 건을 처리한다 |
| 출력 | 의견마다 "무시(n건 함께)" 또는 "반영" 배지 |

### FUNC-037 보고서 절 작성

| 항목 | 내용 |
|---|---|
| 추적 | REQ-047, REQ-048 · SCR-02, HTTP `POST /api/report/section`, MCP `draft_report_section` |
| 입력 | 절 ID, 본문, 부정 주장 근거(흔적 없음 주장마다 부재 검사 번호) |
| 처리 | 절마다 추가 전용 버전으로 남긴다. 사람의 판이 본문이고 그 뒤 AI 초안은 `pending_ai`다. 자동 고정 절(확인 불가 · 미처리 후보)은 저장하지 않고 매번 만든다. 저장할 때 본문의 인용 키를 증거와 대조한다: 키가 가리키는 증거가 있는지, 같은 줄에 적은 호스트·IPv4 주소·UTC 시각이 인용한 이벤트와 맞는지. 어긋남은 응답의 `citation_checks`로 돌려주고, 보고서 화면의 "인용 점검" 목록에 나온다 |
| 예외 | 잠금 절에 쓰기 `E_LOCKED_SECTION` · 없는 증거를 인용 `E_CITE_NOT_FOUND` |

### FUNC-038 보고서 봉인

| 항목 | 내용 |
|---|---|
| 추적 | REQ-049 · POP-07, HTTP `GET /api/report/preview`, `POST /api/report/seal` |
| 사전 조건 | 잠금 해제, 암호구 재입력. stale 판정이 없다 |
| 처리 | 보고서 본문과 수사 기록(채택한 점·선·공격자·근거 이벤트의 스트림·IOC)을 정규형 JSON 스냅숏으로 저장하고, 수사 기록 해시를 다이제스트에 넣어 서명한다. 그 뒤 채택이 바뀌면 이 봉인이 stale이 된다(이 규칙이 생기기 전의 봉인은 스냅숏만 고정) |
| 출력 | 봉인 승인 ID, 스냅숏 SHA-256. 스냅숏에 인용 점검 결과(`citation_checks`)가 들어가고 Markdown·HTML·DOCX 렌더링에 "인용 점검" 절로 나온다. 봉인 대화상자가 건수와 앞의 20건을 보여 준다 |
| 예외 | `E_SEAL_STALE` · `E_DIGEST_MISMATCH` · `E_REAUTH_REQUIRED` · 본문이 없는 증거를 인용 `E_CITE_NOT_FOUND` |

### FUNC-039 ~ FUNC-042 내보내기

| 기능 ID | 기능 | 형식과 내용 | 추적 |
|---|---|---|---|
| FUNC-039 | 보고서 뼈대 | `GET /api/report/snapshot/<sha256>?format=`: `docx`(첫 쪽 봉인 번호·승인 ID·스냅숏 해시, 공격자별 킬체인 표, 영향 범위), `timeline.csv`·`ioc.csv`·`impact.csv`(첫 줄 스냅숏 해시, BOM, 수식 주입 차단), `html`(스크립트 없음, 자체 CSP), `md`, `json` | REQ-050 · SCR-02 |
| FUNC-040 | 영향 범위 목록 | 채택된 근거는 `confirmed`, 초안·후보는 `suspected`. CSV 반출 | REQ-051 |
| FUNC-041 | 추가 수집 요청 목록 | 확인 불가 사유·공백·못 읽은 스트림을 합치고 줄마다 기다리는 가설을 붙인다. CSV 반출 | REQ-042 · SCR-09 |
| FUNC-042 | STIX | 사람이 표시한 IOC만 STIX 2.1 번들로 | REQ-051 |

## 10. 검증과 운영

| 기능 ID | 기능 | 입력 | 처리와 출력 | 추적 |
|---|---|---|---|---|
| FUNC-043 | 승인 체인 검증 | `casestrata verify-seals CASE [--head MAC]`, 암호구 | 행마다 `valid`·`stale`·`forged`·`unverifiable_key`, 승인 체인에 없는 루트·선언(`unapproved`, 이유와 함께. 선언은 승인한 제안에 든 것과 내용이 같아야 한다), 열지 못한 키의 승인에 기대는 것(`unverifiable`), 체인 머리. 위조, 머리 불일치, `unapproved`가 하나라도 있으면 종료 코드 3 | REQ-045, REQ-053 · SCR-11 |
| FUNC-044 | 사건 패키지 반출·검증 | `export CASE OUT.zip`, `verify-export ZIP [--head MAC] [--passphrase]` | 세 DB의 일관된 사본과 `manifest.json`(해시, 세대, 체인 머리. 머리와 세대는 사본에서 읽는다). 검증은 1바이트·1행 변조, 남는 멤버, 다른 사건의 패키지, DB 손상(SQLite 무결성 검사), 승인 체인의 끊김(전 행의 번호·`prev_mac`·`sealed_digest`)을 찾고 체인 요약(확인 방식 `structure`·`mac`, 행 수, 위조 수)을 낸다. `--passphrase`를 주면 행마다 서명을 확인한다(종료 코드 3) | REQ-051 |
| FUNC-045 | 같이 보는 화면 띄우기 | `casestrata mcp CASE [--no-viewer] [--no-browser]` | `viewer.json`의 포트에서 응답하는 뷰어가 같은 사건 ID와 같은 PID일 때만 다시 쓴다. 없으면 뷰어를 별도 프로세스로 띄우고 20초까지 기다린 뒤 브라우저로 `#map`을 연다. 승인 키는 뷰어 프로세스에만 있다 | REQ-030 |
| FUNC-046 | MCP 응답 예산과 권한 | 모든 MCP 도구 | 응답을 24KiB 예산에 맞춘다. 쪽은 온전한 행만 싣고, 예산 때문에 덜 실었을 때만 `truncated`와 `limit_lowered_to`를 붙여 `next_cursor`로 잇는다(마지막 쪽과 결과 없는 조회에는 붙이지 않는다). 행 밖에서 자른 필드는 `clipped_fields`로 알린다. 증거 문자열에 `untrusted_evidence: true`. 모르는 인자는 거부한다. 사람 전용 도구가 없다 | REQ-028, REQ-029 |

## 11. 호스트 아티팩트 해석 (Phase F)

2026-11-29에 추가해 구현한 기능이다(Phase F의 F0~F19, 2026-11-30 해석 상태 패치). 단계별 내용과 상태는 `docs/design/PHASE_F_PLAN.md`에 있다. 설계는 설계 명세 6.1.1과 6.1.2다.

| 기능 ID | 기능 | 입력 | 처리와 출력 | 추적 |
|---|---|---|---|---|
| FUNC-048 | 기준 아티팩트 표와 해석 범위 커버리지 | `core/normalize/artifacts.yaml`, 스트림 원장, 이벤트 | 스트림의 계보를 표의 경로 패턴에 맞추고, 표가 약속한 종류의 이벤트가 나왔는지 계산한다(저장하지 않는다). 호스트별로 해석·원문만·미지원·표에 없음 목록을 커버리지 화면, 개요, MCP `coverage`에 낸다. 수집 도구의 폴더 모양을 알아보면 그 도구가 보통 모으는데 없는 항목을 추가 수집 요청 목록에 넣는다 | REQ-061 · SCR-11 |
| FUNC-049 | 해석하지 못한 종류의 부재 판정 | 기대 증거 템플릿, FUNC-048의 해석 범위 | 템플릿이 보는 종류의 종류 있는 레코드가 그 호스트에서 나오지 않았으면 `unverifiable`. 사유는 조건 c의 `not_interpreted`(조치 `tool`), `untyped`(조치 `tool`), `no_records`(조치 `not_by_collection`)이고, 파서가 끝까지 못 읽은 파일이면 `incomplete_ingest`다(2026-11-30). `policy_hash`에 기준 표의 해시를 넣는다 | REQ-062 |
| FUNC-050 | Windows 호스트 아티팩트 해석 | 레지스트리 하이브, 작업 XML, WMI 저장소, Jump List, 휴지통 `$I`, 텍스트 흔적 | 하이브는 키 레코드 옆에 종류별 해석 레코드(`key:<경로>#<n>`)를 낸다. 실행은 BAM·DAM, UserAssist만 `executed`다. ShimCache는 `modified`, Amcache는 `first_seen`이다. 현지 시각 값은 `ts_naive_us`로 넣는다 | REQ-063 |
| FUNC-051 | 증거 SQLite 읽기 | Chromium `History`, Firefox `places.sqlite`, `ActivitiesCache.db`와 그 `-wal`·`-journal` | 워커 임시 폴더의 사본을 읽기 전용으로 열고 SELECT 밖의 문장을 거부한다. 방문, 다운로드, 활동을 이벤트로 낸다. 원본과 스풀에 새 파일이 생기지 않는다 | REQ-064 |
| FUNC-052 | Linux 수집본 해석 | wtmp·btmp·utmp·lastlog, systemd journal, UAC `bodyfile`과 `live_response`, 셸 기록, 설정 파일, 패키지·Docker·웹 로그 | 로그온 기록과 journal은 이벤트, `bodyfile`은 파일 시각 이벤트(`file_times`), 설정 파일은 수집 시점의 상태 레코드가 된다. 라이브 응답의 수집 시각과 호스트는 UAC 출력 이름(`uac-<호스트>-<OS>-<YYYYmmddHHMMSS>`)에서 얻는다 | REQ-065 |
| FUNC-053 | Velociraptor·도구 산출물·M365·Entra·Azure | Velociraptor 오프라인 수집 ZIP, EZ 도구 CSV, Volatility3 JSON, 클라우드 감사 로그 | Velociraptor 결과 JSONL은 아티팩트 이름별 프로필로, 업로드 파일은 원래 호스트 경로로 일반 파서에 넘긴다. 도구 산출물은 파생 출처(`tool_output`), 클라우드 감사 로그는 원본이다 | REQ-066 |

