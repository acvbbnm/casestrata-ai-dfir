# 수집 증거별 처리 기준: 넣는 것, 적재, 가공, 활용, 해석 (2026-11-29, 코드 대조)

- 지위: 증거 형식을 다루는 모든 작업의 출발점이다. 파서, 매핑, 부재 판정, 규칙, 화면, MCP 도구를 고치기 전에 이 문서에서 해당 행을 먼저 찾는다. 행이 없거나 다섯 칸 중 하나가 비어 있으면 그것부터 채운다.
- 근거: 요구사항은 [02_SRS_FR_NFR.md](../spec/02_SRS_FR_NFR.md)(FR-01, FR-04), 구현 계약은 [05_DESIGN_SPEC.md](../spec/05_DESIGN_SPEC.md)(5장 적재, 6장 파서·정규화·시각, 9장 부재 판정)다. 기준 아티팩트 표의 원본은 `casestrata/core/normalize/artifacts.yaml`이고, 매핑은 `casestrata/core/normalize/mappings/`다. 이 문서와 그 파일이 어긋나면 파일이 맞고, 이 문서를 고친다.
- 대체 문서: Evidence Atlas 시절의 지원 형식 기록(`EVIDENCE_SUPPORT.md`, `DATA_PATHS.md`)을 대신한다. 두 기록은 지워진 Evidence Atlas 코드를 가리킨다.
- 제품 흐름(사용자 원문, 2026-11-28): "수집된 증거들을 가지고와서 분석가가 AI에게 mcp로 casestrata 연동해서 이 증거들 수사 시작해 → AI가 mcp로 casestrata 호출해서 증거들 적재시작, 앱or 웹화면 올라옴 → AI가 적재된 증거들로 가설 그래프로 그려가며 수사진행상황을 보여줌 → AI 수사가 끝나고 사람이 수사 초안을 읽으며 뭔가 킬체인에서 부족하다면 수집을 더해오던 완결된 사건이라면 증거 채택을하며 수사완결보고서를 쓰던 하고 끝내기전에 AI가 킬체인에서 빠진거같은 후보들 타당성 검증해보고 서로 ok떨어지면 사건종료"

## 0. 작업 전에 답할 질문

증거 형식에 닿는 작업은 시작하기 전에 아래 다섯 질문에 답을 적는다. 답은 항목 이름과 개수로 쓴다.

1. **넣는 것**: 어떤 수집 도구의 어떤 경로 파일인가(2장, 3장 "넣는 것").
2. **적재**: 어느 파서가 받고, 스트림 상태는 무엇이 되는가(`completed`, `partial`, `raw_only`, `unsupported`).
3. **가공**: 어떤 이벤트 종류(`event_type`), 레인, 표준 필드, 시각 종류(`time_kind`)로 바뀌는가.
4. **활용**: 검색·타임라인 말고 어느 도구가 쓰는가(부재 판정 템플릿, 규칙, 교차 조회, 횡이동, 킬체인 인용).
5. **해석**: 이 증거가 증명하는 것과 증명하지 못하는 것은 무엇인가. AI와 사람이 오판하지 않게 요약 문장과 시각 종류에 무엇을 실어야 하는가.

그리고 "실제 KAPE·UAC·Velociraptor 묶음을 넣으면 이 변경 뒤 무엇이 해석됨으로 바뀌고 무엇이 여전히 해석 안 됨인가"를 적는다.

## 1. 모든 증거가 지나는 공통 흐름

| 단계 | 하는 일 | 코드 | 결과 |
|---|---|---|---|
| 1 등록 | 사람이 폴더·파일·아카이브를 증거 루트로 정한다. 출처 종류(수집본 `collection`, 내보내기 `query_export`)도 사람이 고른다. AI는 등록을 요청만 하고(`propose_evidence_root`, `request_ingest`) 사람이 승인한다 | `accessor/roots.py` | 승인 체인에 `evidence_root` 행 |
| 2 발견 | 루트 아래 파일과 ZIP·tar·gz 멤버, 디스크 이미지 안의 파일(F18, 3.14)을 모두 나열해 스트림 원장에 `pending`으로 넣는다. 이름과 앞머리 바이트로 `artifact_guess`를, 수집 도구 폴더 구조로 호스트를 추정한다. 이름으로 우선순위를 정한다(Security·System EVTX, SYSTEM 하이브, Defender·Sysmon EVTX, Prefetch 순) | `accessor/discover.py`, `ingest/engine.py` | 파일마다 행 하나, 못 읽는 것은 `blocked`와 사유 |
| 3 스풀 | 원본을 한 번 순서대로 읽어 SHA-256(과 SHA-1)을 구하고 사본을 만든다. 원본은 다시 열지 않는다. 디스크 이미지 안에서 고르는 파서가 없는 파일은 복사하지 않고 이미지 사본에서 제자리로 해시만 한다(F18) | `accessor/spool.py` | 스트림 해시, 계보 |
| 4 파서 선택 | 앞머리 바이트, 이름, 경로(`sniff_path`)로 파서를 고른다. 같은 폴더의 동반 파일(하이브 LOG1·LOG2, SQLite `-wal`, `/etc/hostname`)을 함께 넘긴다. ZIP 멤버는 ZIP의 같은 폴더에서(F17), 이미지 안의 파일은 그 파일 시스템의 같은 폴더에서(F18) 찾는다. tar(UAC의 `.tar.gz`)는 앞에서부터 읽어 뒤에 오는 파일을 볼 수 없으므로, 열 때 동반 파일 이름의 멤버만 먼저 한 번 훑어 읽어 둔다(`archive.tar_along`, 2026-12-01. 합계 256MiB, 4,096개까지. 넘거나 읽지 못한 것은 `companion_unreadable`, tar를 끝까지 보지 못했으면 `companions_not_looked_up`으로 그 스트림에 남는다) | `parsers/registry.py` `choose` | 파서 이름과 판 |
| 5 파싱 | 격리된 워커가 레코드(필드 사전)를 만든다. 원문 바이트는 레코드마다 남는다 | `worker.py`, `parsers/*.py` | 레코드, 파싱 문제(잘림, 손상) |
| 6 정규화 | 매핑 YAML이 레코드를 이벤트로 바꾼다: 이벤트 종류, 레인(`auth`, `process`, `file`, `registry`, `network`, `web`, `cloud`, `system`, `other`), 표준 열(계정, 호스트, IP, 경로, 해시), `attrs`, 시각과 시각 종류, 요약 문장 | `normalize/`, `mappings/` | 이벤트 |
| 7 시각 | Timeliner가 시각 근거를 붙인다: 오프셋 명시 > 형식상 UTC > 사람 지정 > 같은 호스트의 시간대(SYSTEM 하이브, `/etc/timezone`) > 파생 출처 > 연도 추정 > 미상 | `timeliner.py` | `ts_us`, `tz_basis`, `tz_conf` |
| 8 규칙 | 내장 Sigma 규칙 23개(`rules/builtin/core.yml` 8개, `host.yml` 15개)와 사람이 준 폴더의 규칙(`casestrata engine --rules`, `CASESTRATA_RULES`)을 정규화된 이벤트에 평가한다. SigmaHQ의 이름으로 적은 필드는 그 레코드가 원래 가진 값(`-`, 도메인 없는 계정 이름, 원래 대소문자)을 먼저 보고, 없으면 표준 필드를 본다. 원래 값을 다시 꺼낼 수 없는 레코드(CSV 내보내기)는 표준 필드로만 평가한다. 일치한 규칙마다 어느 필드가 맞았는지 남긴다 | `rules/` | `detections`(`matched`), `rules`(`tags`) |
| 9 쓰기 | 이벤트, 압축한 원문, 전문 검색 색인을 한 트랜잭션에 쓴다. $MFT·$J는 이벤트가 아니라 `fs_rows`·`usn_rows`로 간다 | `ingest/writer.py`, `ingest/fsrows.py` | 봉인된 스트림 |
| 10 범위 | 로그 단위(호스트·아티팩트·채널)와 공백을 계산한다. 기준 표와 대조해 아티팩트마다 해석 상태를 셈한다 | `coverage.py`, `scope.py` | 커버리지 화면, `artifact_scope` |

**스트림 상태와 해석 상태는 다르다.** 스트림 상태 `completed`는 "끝까지 읽었다"는 뜻이다. 해석 상태는 기준 표가 정한다.

| 해석 상태 | 뜻 | 수사 재료인가 |
|---|---|---|
| `interpreted` | 전용 파서가 읽었고, 증거로 인용·채택할 종류 있는 레코드(또는 파일 시스템 행)가 나왔다. 하이브처럼 여러 항목이 한 파일을 나눠 쓰면 그 항목의 코드(`kinds`)로 본다(2026-11-30) | 예. 항목의 파일 일부가 종류 없는 레코드만 냈으면 그 파일 수가 함께 보인다 |
| `not_interpreted` | 전용 파서가 있어야 하는데 이 사건의 스트림은 그 파서(그 판 이상)로 읽히지 않았다 | 아니오. 부재 판정은 "없음"이 아니라 "도구 필요"로 답한다 |
| `untyped` | 맞는 파서로 읽었지만 나온 레코드에 이벤트 종류가 없다(Velociraptor의 모르는 아티팩트 결과, plist의 다른 키) | 아니오. 검색만 된다. 추가 수집 요청에 도구 조치로 오른다 |
| `no_records` | 맞는 파서로 그 항목의 파일을 모두 끝까지 읽었지만 그 항목의 레코드가 없다(Windows 7 SYSTEM 하이브의 BAM, 빈 파일) | 아니오. 부재 판정은 "없음"이 아니라 "다른 템플릿으로 확인"으로 답한다 |
| `raw_only` | 범용 텍스트 파서로 줄 단위 원문만 넣었다 | 검색만 된다. 이벤트 종류가 없어 템플릿·규칙이 보지 못한다 |
| `unsupported` | 읽지 않는다. 이유가 기준 표에 있다 | 아니오 |
| `pending`, `lost` | 아직 처리 전이거나 처리 중 잃었다. 파서가 끝까지 못 읽은 파일(`partial`: 손상, 크기 한도)에서 그 항목의 레코드가 하나도 안 나왔거나 같은 항목의 파일이 실패해도 `lost`다. 기록이 못 읽은 부분에 있었을 수 있다(2026-11-30) | 아니오. 부재 판정은 `incomplete_ingest`로 답한다 |
| `missing` | 수집 도구가 보통 가져오는데 이 묶음에 없다 | 추가 수집 요청 목록에 오른다 |

**도구 안에서 쓰는 경로.** 이벤트가 되면 아래가 모두 그 이벤트를 본다. `raw_only`는 검색과 원문 보기만 된다.

| 묶음 | MCP 도구 | 화면 |
|---|---|---|
| 조회 | `query_events`, `search`, `get_event`, `get_raw`, `files`(fs_rows), `group_counts`, `timeline_lanes` | 이벤트 탐색, 타임라인 레인 |
| 교차검증 | `cross_reference`(계정·호스트·IP·세션·파일 해시·프로그램 이름), `lateral_movement`(이벤트 종류 `logon`·`explicit_credentials`·`network_connect`, 로그 이름이 아니라 기록이 말하는 것으로 가른다: 성공한 `logon`만 읽는다. 로그온 유형이 있으면 Windows 방식(3·10), `ssh_accepted`면 SSH, 운영체제의 로그인 원장(wtmp, auditd)에서 다른 주소나 호스트 이름에서 온 로그인은 `remote_login`. 방화벽·DB의 자체 로그인, 유형을 싣지 않는 EDR 로그온, UAC `last` 출력은 이동으로 세지 않는다), `hybrid_pivot`(기본 레인이 `cloud`인 모든 아티팩트가 클라우드 쪽이다), `contradictions`, `anomalies`(`process`·`network` 레인), `corroborate`, `triage_brief`, `candidates` | 브리프, 남은 후보 |
| 부재 판정 | `templates`, `check_expected`, `coverage_units`, `artifact_scope`, `collection_requests` | 커버리지, 해석 범위 |
| 수사 기록 | `cite`, `open_hypothesis`, `add_expectation`, `mark_gap`, `record_decision`, `draft_chain`, `draft_step`(ATT&CK 기법), `draft_link`, `actors` | 수사 지도, 공격 흐름, 보고서 |

**해석 공통 원칙.**

- 증거 등급을 섞지 않는다. 매핑마다 `evidence`가 있다: `execution`(실행했다), `presence`(있었다), `configuration`, `access`, `logon`, `account`, `network`, `device`, `deletion`, `change`, `detection`, `collection_state`, `log_integrity`, `other`. "무엇이 실행됐나"는 `execution`에만 묻는다. ShimCache, Amcache, RecentFileCache, `$MFT`는 `presence`다. 레인은 화면의 줄일 뿐 등급이 아니다(05 6.2).
- 시각 종류를 섞지 않는다. `executed`(실행), `event`(그 일이 일어남), `created`·`modified`·`changed`·`accessed`(파일 시각), `first_seen`·`last_seen`(처음·마지막으로 보였다), `collected`(수집 시점 상태), `other`. "파일 수정 시각"을 "실행 시각"으로 쓰지 않는다.
- 레지스트리 키의 마지막 쓰기 시각은 키 전체의 마지막 변경이다. 어느 값이 바뀌었는지는 알 수 없다.
- 파생 출처(외부 도구 결과, EDR·SIEM 내보내기)는 시각 근거가 `assumed`를 넘지 못한다. "이 파일에 없다"가 "원본에 없다"를 뜻하지 않는다(05 5.10).
- 부재는 로그 단위 범위 안에서만 말한다. 기록 설정이 꺼져 있을 수 있는 로그(4688, auditd execve)는 기록 증거가 있을 때만 `absent`다(05 9.3).

## 2. 수집 도구별로 넣는 것

| 수집 도구 | 알아보는 표시 | 기본으로 기대하는 아티팩트 | 비고 |
|---|---|---|---|
| KAPE(폴더나 `--vhdx` 컨테이너) | `*_CopyLog.csv`, `*_SkipLog.csv`, `*_ConsoleLog.txt` | EVTX, SYSTEM·SOFTWARE·SAM·NTUSER·UsrClass, Amcache, Prefetch, $MFT, $J, LNK, Jump List, 예약 작업, SRUM, 휴지통 $I, PowerShell 기록, WMI 저장소, setupapi | 대상 파일은 `!SANS_Triage`, `KapeTriage` 기준. KAPE 모듈 결과(EZ Tools CSV)가 함께 오면 도구 산출물로 따로 읽는다. VHDX로 낸 수집본은 안의 파일이 폴더와 같이 읽히고, VHDX 볼륨 자체의 `$MFT`·`$LogFile`·`$J`는 컨테이너 기록이라 읽지 않는다(3.14) |
| Velociraptor | `collection_context.json`, `uploads.json`, `uploads/auto/`, `uploads/ntfs/` | EVTX, SYSTEM·SOFTWARE·NTUSER, Amcache, Prefetch, $MFT, LNK, 예약 작업, SRUM | 원본은 `uploads/` 아래에 있다. VQL 결과 `results/*.json`은 파생 출처다 |
| UAC | `uac.log`, `[root]/` | syslog, wtmp, 셸 기록, cron, passwd, 라이브 응답, bodyfile | `[root]/` 아래가 파일 시스템 사본이고 `live_response/`가 수집 시점 명령 결과다 |
| CyLR | 이름에 `cylr` | EVTX, SYSTEM·SOFTWARE·NTUSER, Prefetch, $MFT | |
| 클라우드 | 내용으로 판별 | CloudTrail(낱개 `.json.gz` 포함), M365 UAL, Entra, Azure 활동 | |
| 네트워크 | 내용으로 판별 | pcap·pcapng, Zeek, Suricata EVE | |
| 도구 산출물 | 내용으로 판별 | Hayabusa CSV·JSON, Plaso CSV·JSON, EZ Tools CSV, Volatility3 JSON | 파생 출처 |
| EDR·SIEM 내보내기 | 사람이 루트를 `query_export`로 등록 | ECS winlog, NXLog, Defender XDR(Device*Events, AlertInfo·AlertEvidence), CrowdStrike FDR, SentinelOne Deep Visibility, Carbon Black EDR, Elastic Defend | 질의로 걸러진 파일이라 부재 근거가 아니다 |

수집 도구를 알아봤는데 기대 항목이 없으면 `missing`으로 추가 수집 요청 목록에 오른다(`collection_requests`). 수집 도구가 남긴 기록 자체도 해석한다(3.12).

## 3. 아티팩트별 처리

**구현 상태 표기:** ● 있음(커밋됨), ◆ 있음(Phase F, 2026-11-29 기준 미커밋), ◇ Phase F 남은 단계(F19), ▫ 원문만, ✕ 읽지 않음.

### 3.1 Windows 이벤트 로그(EVTX)

넣는 것: `*.evtx`(KAPE, Velociraptor, CyLR). 적재: `evtx` 파서 ●, 채널·이벤트 ID별 매핑. 매핑이 없는 이벤트 ID도 이벤트로 들어가지만 종류 없이 원 필드만 있다. 시각: `SystemTime`(형식상 UTC, `exact`). 읽지 못한 레코드가 하나라도 있으면 스트림은 `partial`이고 그 로그 단위에 `chunk_lost` 공백이 남아 부재 판정이 "없음"을 말하지 않는다. wheel이 읽지 못한 레코드와 청크, 그리고 원문만 남기고 필드를 읽지 못한 레코드(JSON 손상, 너무 깊은 중첩)가 여기에 든다(뒤의 것은 2026-12-01부터).

| 채널 · ID | 이벤트 종류 · 레인 | 활용 | 해석 기준 |
|---|---|---|---|
| Security 4624·4625 ● | `logon` · auth | 템플릿 `win_logon_success`·`win_logon_failure`, 교차 조회(LogonId), 횡이동, 규칙 "Remote desktop logon" | 이 호스트에서 인증이 있었다. 로그온 유형이 뜻을 정한다(2 대화형, 3 네트워크, 10 원격 대화형). 원본 IP는 유형 3·10에서만 의미 있다 |
| Security 4634·4647 ● | `logoff` · auth | 세션 끝 시각 | 4624와 LogonId로 이어 세션 길이를 본다 |
| Security 4648 ● | `explicit_credentials` · auth | 횡이동 후보 | 다른 자격 증명을 명시해 썼다(runas, 원격 접속 도구) |
| Security 4672 ● | `special_privileges` · auth | 교차 조회 | 관리자급 권한이 붙은 로그온이다 |
| Security 4688 ● | `process_start` · process | 템플릿 `win_process_creation`(기본 꺼짐, 기록 증거 필요), 규칙 `cs-0014`(웹 주소로 연결한 네트워크 드라이브)·`cs-0018`(net user /add) | 감사 정책이 켜져야 남는다. 명령줄은 별도 설정이다. 없다고 실행이 없었던 게 아니다 |
| Security 4698~4702 ● ◆ | `scheduled_task_changed`·`scheduled_task_updated` · system | 템플릿 `win_scheduled_task_created` | 작업 내용 XML이 `task_content`에 있다 |
| Security 4720·4722~4738·4728·4732·4756 ● ◆ | `account_created`·`account_changed`·`group_member_added` · auth | 템플릿 `win_account_created`, 규칙 `cs-0017`(4720 계정 생성) | 계정·그룹 변경 행위자와 대상 |
| Security 4768·4769·4776 ◆ | `kerberos_ticket`·`credential_validation` · auth | 교차 조회 | 4768·4769는 도메인 컨트롤러에만 있다. 4776은 NTLM 검증을 한 쪽(DC나 로컬)에 남는다 |
| Security 4778·4779 ◆ | `remote_session` · auth | 횡이동 | RDP 세션 재연결·끊김 |
| Security 4662·4719·4799 ● | `object_operation`·`audit_policy_changed`·`group_enumerated` | 교차 조회(계정), ATT&CK 힌트(4719 T1562.002). 4719는 로그 공백(`logging_stopped`)의 근거다: 속성 `audit_subcategory`·`audit_changes`로 무엇이 바뀌었는지 싣고, 감사를 뺀 변경은 같은 하위 범주의 감사를 다시 더하는 4719가 나올 때까지 부재 판정을 막는다(더하기만 한 변경은 공백이 아니다, 2026-12-01) | 4662는 디렉터리 객체 접근(DCSync 후보), 4719는 감사 정책 변경(방어 회피), 4799는 그룹 구성원 조회(정찰) |
| Security 1102, System 104 ● | `log_cleared` · system | 규칙 "Security event log cleared", 공백 계산 | 안티포렌식 신호. 지운 시각 이전 기록은 이 로그에서 볼 수 없다 |
| Security 1100, System 6005·6006·1074, 4608 ● | `logging_stopped`·`log_service_*`·`shutdown_requested`·`system_startup` · system | 공백 계산 | 기록이 끊긴 구간을 설명한다 |
| System 7045 ● | `service_installed` · system | 템플릿 `win_service_installed`, 규칙 "PsExec service installed" | 서비스 설치. 레지스트리 서비스 키(3.2)와 맞춰 본다 |
| Sysmon 1·3·11·12·13·22 ● | `process_start`·`network_connect`·`file_create`·`registry_*`·`dns_query` | 템플릿 `sysmon_process_create`·`sysmon_network_connect`, 이상 탐지, 횡이동, 규칙 `cs-0014`·`cs-0018`(1), `cs-0013`(사용자 클래스의 자동 상승 프로그램 열기 명령)·`cs-0015`(SDelete 사용권 동의)(13) | Sysmon을 설치한 호스트에만 있다. 해시와 부모 프로세스가 있다 |
| Sysmon 2·5·6·7·8·10·15·17·18·19~21·23·25·26 ◆ | 시각 변경, 종료, 이미지 적재, 프로세스 접근, ADS, 파이프, WMI, 삭제, 변조 | 그래프 exec·이상 탐지(실행 등급)(5·7), 템플릿 `sysmon_file_delete`(23·26), 규칙 `cs-0012`(2, 셸·스크립트 실행기가 바꾼 생성 시각)·`cs-0016`(23, Z로 덮어쓴 이름의 삭제), ATT&CK 힌트(2 T1070.006), 교차 조회(해시) | 2는 파일 생성 시각 조작(timestomp) 신호다. 10의 lsass 접근은 자격 증명 탈취 후보다 |
| PowerShell 4104 ● · 4103 ◆ · 400·403·600 ◆ | `script_block`·`powershell_pipeline`·`powershell_engine` · process | 템플릿 `ps_script_block`, 규칙 "Encoded PowerShell command line" | 4104는 PowerShell 5 이상이 의심 블록을 기본으로 남긴다. 4103은 모듈 로깅 정책이 있어야 한다. 400의 HostApplication에 명령줄이 있다 |
| RCM 1149 ◆ · LSM 21~25 ◆ | `remote_logon`·`remote_session` · auth | 횡이동 | 1149는 네트워크 인증 성공일 뿐 로그온 완료가 아니다. 21·25가 세션이다 |
| TaskScheduler 106·140·141·200·201 ◆ | 106·140·141 `scheduled_task_changed`(`configuration`) · system, 200·201 `scheduled_task_run`(`execution`) · process | 그래프 exec·이상 탐지(실행 등급)(200·201), ATT&CK 힌트(T1053.005) | 106은 등록, 140은 변경, 141은 삭제, 200·201은 동작의 시작과 끝이다 |
| Defender 1116·1117·5001·5007 ◆ | `malware_detected`·`antivirus_changed` · system | triage 요약(설정: 5001·5007), ATT&CK 힌트(T1562.001) | 탐지와 조치, 실시간 보호 끔·설정 변경(방어 회피) |
| BITS 59·60 ◆ · WMI-Activity 5861 ◆ | `file_transfer`·`wmi_subscription` | ATT&CK 힌트(BITS T1197, WMI T1546.003), triage 요약(설정: WMI 구독) | BITS 다운로드 URL, WMI 영구 구독(지속성) |
| F9로 더한 ID ◆ | Security 4616(`system_time_changed`, `log_integrity`)·4657(`registry_set`)·4663(`object_operation`)·4697(`service_installed`)·4740(`account_locked`)·4767·4781·4794(`account_changed`)·4771(`kerberos_ticket` 실패)·4825(`remote_logon` 실패)·4964·5140·5145(`share_accessed`, `access`)·5136·5137·5141(`directory_changed`)·5156·5157(`network_connect`)·4946~4950(`firewall_changed`)·6416(`device_connected`); System 7034·7036(`service_state_changed`)·7040(`service_configured`)·20001·20003(`device_installed`); RDPClient 1024·1102(`rdp_client_connect`: 이 호스트에서 나간 RDP), RdpCoreTS 131(`rdp_connection_accepted`)·140(`remote_logon` 실패); WinRM 6·91·168; NTLM 8001~8004(`credential_validation`); DNS-Client 3008(`dns_query`); 방화벽 2004~2006·2033; AppLocker 8002·8005(`app_control_allowed`, `execution`)·8003·8004·8006·8007(`app_control_blocked`, `detection`); CodeIntegrity 3033·3077; Shell-Core 9707·9708(`startup_command_run`, `execution`); Kernel-PnP 400·410, DriverFrameworks 2003·2100·2101, Partition 1006(장치); PowerShell 4100; BITS 3·4; Sysmon 4·16·9·14·24·27·28·29 | 검색·타임라인. 공유 접근과 나간 RDP는 F16에서 횡이동에 쓴다 | 매핑은 채널과 ID로만 고른다. 한 채널에서 여러 공급자가 같은 ID를 쓰는 것(Application 1000·1001, System 1·41)은 F9에서 잘못된 종류를 붙이지 않으려고 넣지 않았고, F19에서 공급자로 가려 넣었다(아래 줄) |
| 공급자로 가르는 ID ◆ (F19) | Application 1000 Application Error(`application_crashed`, `execution` · process: 프로그램, 경로, PID, 모듈, 예외 코드), Application 1001 Windows Error Reporting(`error_report`, `other`: 보고 이름 APPCRASH 등, P1 프로그램, P4 모듈, 보고 위치), System 1 Kernel-General(`system_time_changed`, `log_integrity`), System 1 Power-Troubleshooter(`system_woke`, `other`: 잠든·깬 시각), System 41 Kernel-Power(`unexpected_shutdown`, `other`: 버그체크 코드) | 실행 등급(1000)이라 이상 탐지·그래프 exec에 들어간다. ATT&CK 힌트(1000 T1203, Kernel-General 1 T1070.006). 모든 EVTX 이벤트에 속성 `provider`가 있다 | 1000은 그 프로그램이 실행 중에 죽었다는 증거다(임시 폴더의 도구가 충돌하면 실행 흔적이 된다). 1001의 P1은 APPCRASH·AppHang일 때만 프로그램이라 등급을 `other`로 두었다. 41은 전원이 끊기거나 멈춰 재시작했다는 뜻이고 원인은 말하지 않는다 |
| 매핑 없는 ID ● | 종류 없음 | 검색만 | 이벤트 종류가 없어 템플릿·규칙에 안 걸린다 |

EVT(XP·2003) ◆: `evt` 파서가 `EVENTLOGRECORD`를 `LfLe` 서명으로 찾는다(원형 파일이라 앞에서부터 읽지 않는다). 채널은 파일 이름(`SecEvent.Evt`·`SysEvent.Evt`·`AppEvent.Evt`)에서, 삽입 문자열은 `s0`·`s1`...로 들어간다. 시각은 기록한 시각(`written`, UTC). 매핑: Security 528·540 `logon`, 529~539 실패한 `logon`, 592 `process_start`(`execution`), 601 `service_installed`, 517 `log_cleared`(`log_integrity`), 624 `account_created`. 나머지 ID는 종류 없이 들어간다. 해석 기준: XP의 528은 Vista 이후 4624, 592는 4688에 해당한다. 원형 파일이라 덮어쓴 기록은 없다.

### 3.2 레지스트리 하이브

넣는 것: `Windows/System32/config/{SYSTEM,SOFTWARE,SAM,SECURITY,DEFAULT}`, `RegBack/`, `NTUSER.DAT`, `UsrClass.dat`, `Amcache.hve`, 트랜잭션 로그 `*.LOG1`·`*.LOG2`(같은 폴더에 있어야 함께 읽힌다). 적재: `registry` 파서. 키마다 `registry_key_written` 이벤트 하나 ●(값은 64KiB까지 원문). 그 옆에 아티팩트별 레코드 ◆(파서 판 2, 참조 `key:<경로>#<n>`). SYSTEM 하이브의 `TimeZoneKeyName`은 호스트 시간대가 되어 같은 호스트의 현지 시각 증거를 바꾼다 ●.

| 아티팩트 · 위치 | 이벤트 종류 · 레인 · 시각 | 활용 | 해석 기준 |
|---|---|---|---|
| 키 전체 ● | `registry_key_written` · registry · 마지막 쓰기(`modified`) | 검색·원문 | 키의 마지막 변경 시각이다. 어느 값인지 모른다 |
| ShimCache(SYSTEM `AppCompatCache`) ◆ | `file_listed_in_shimcache` · process · 파일 수정 시각(`modified`) | triage 요약(있었음). 실행 판단(이상 탐지·그래프 exec)에는 쓰지 않는다(F0) | 경로와 그 파일의 수정 시각이다. Windows 8 이후 목록에 있다고 실행했다는 증거가 아니다. 종료할 때 쓰므로 마지막 부팅 뒤 항목은 하이브에 없을 수 있다 |
| BAM·DAM(SYSTEM `bam\State\UserSettings\<SID>`) ◆ | `process_executed` · process · `executed` | 템플릿 `win_bam_run`, 그래프 exec·이상 탐지(실행 등급), triage 요약(실행) | 사용자별 마지막 실행 시각. 실행 증거다. Windows 10 1709 이후에만 있다 |
| 서비스(SYSTEM `Services`) ◆ | `service_configured` · system | 템플릿 `win_service_configured`, 규칙 `cs-0103`, triage 요약(설정), ATT&CK 힌트(T1543.003) | ImagePath, 시작 유형, ServiceDll. 7045와 맞춰 설치 시점을 본다 |
| USB·외부 저장장치(SYSTEM `USBSTOR`, `Enum\USB`, `MountedDevices`) ◆ | `device_connected`·`device_first_installed`·`device_removed`·`volume_mounted` · system · 처음 설치(`first_seen`)·마지막 연결(`last_seen`)·마지막 제거 | 템플릿 `win_usb_device`, triage 요약(장치) | 장치가 연결됐다는 증거다. 파일을 복사했다는 증거는 아니다. 파일 열람(LNK, Jump List, ShellBags)과 볼륨 일련번호로 이어 본다 |
| 마지막 종료(SYSTEM `ShutdownTime`) ◆ | `system_shutdown` · system · `event` | 공백 설명 | 정상 종료 시각 |
| 자동 실행(SOFTWARE·NTUSER `Run`, `RunOnce`, `Winlogon`, `IFEO`, `AppInit_DLLs`) ◆ | `autorun_configured` · system | 템플릿 `win_autorun_set`(SOFTWARE와 NTUSER 두 채널이 모두 관측돼야 "없음"을 낸다. 한쪽만 수집됐으면 `not_collected`다, 2026-12-01), 규칙 `cs-0101`·`cs-0102`·`cs-0104`·`cs-0105`, triage 요약(설정), ATT&CK 힌트(T1547.001, T1546.012, T1547.004) | 지속성 설정이 있다. 키 마지막 쓰기 시각은 설정 시점에 가깝지만 값 단위가 아니다 |
| 예약 작업 등록(SOFTWARE `TaskCache`) ◆ | `task_registered` · process · 등록(`created`)·마지막 실행(`executed`) | 규칙 `cs-0108`, triage 요약(설정), ATT&CK 힌트(T1053.005) | 작업 XML 파일을 지워도 남는다. XML(3.4)과 비교해 숨긴 작업을 찾는다 |
| 네트워크 프로필(SOFTWARE `NetworkList`) ◆ | `network_joined` · network · 처음·마지막 연결 | triage 요약(설정) | 현지 시각 SYSTEMTIME이라 호스트 시간대로 바꾼다. 접속한 무선망·도메인망 이름과 게이트웨이 MAC |
| 설치된 프로그램(SOFTWARE `Uninstall`) ◆ | `program_installed` · system | 규칙 `cs-0110`(원격 제어 도구), triage 요약(있었음) | 설치 날짜(날짜만), 경로, 제거 명령 |
| 로컬 계정(SAM `Users\<RID>\F`, `V`) ◆ | `local_account` · auth · 마지막 로그온·암호 설정·마지막 실패 | 검색·교차 조회 | 계정 이름, RID, 비활성 여부, 로그온·실패 횟수. 도메인 계정은 여기 없다 |
| UserAssist(NTUSER) ◆ | `process_executed` · process · `executed` | 템플릿 `win_userassist_run`, 그래프 exec·이상 탐지(실행 등급), triage 요약(실행) | 사용자가 탐색기에서 GUI로 실행한 프로그램, 실행 횟수, 포커스 시간. 이름은 ROT13을 푼다 |
| 최근 사용 목록(NTUSER `RecentDocs`, `RunMRU`, `TypedPaths`, `WordWheelQuery`, `OpenSaveMRU`, `LastVisitedMRU`) ◆ | `recently_used` · file · 맨 앞 항목만 `last_seen` | 검색만. 판단에 쓰는 도구가 없다: 시각이 키의 마지막 쓰기 하나뿐이라 구간 판정에 쓰기 어렵다 | 사용자가 열거나 입력한 것. 시각은 목록 맨 앞 항목에만 붙는다(키 마지막 쓰기) |
| ShellBags(UsrClass·NTUSER `BagMRU`) ◆ | `folder_opened` · file · 슬롯 마지막 쓰기 | 템플릿 `win_shellbag_folder` | 사용자가 탐색기로 연 폴더. USB·네트워크·지운 폴더도 남는다. 시각은 근사값이다 |
| Amcache(`Amcache.hve` `InventoryApplicationFile`·`InventoryApplication`·`InventoryDriverBinary`) ◆ | `file_seen`·`program_installed`·`driver_seen` · `first_seen` | 교차 조회(해시: SHA-1), triage 요약(있었음) | 파일이 있었고 SHA-1(앞 31.4MB)이 있다. 키 시각은 처음 본 시각에 가깝다. 실행 증거가 아니다 |
| 시간대(SYSTEM `TimeZoneInformation`) ● | `host_time_zone` · system | Timeliner | 같은 호스트 현지 시각의 근거(`host_config`) |
| F10으로 더한 종류(레지스트리 파서 판 3) ◆ | 호스트 정체: ComputerName `host_identity`, Tcpip 인터페이스 `network_interface`(IP·DHCP 서버·임대 시각), CurrentVersion `os_installed`(설치 시각 `created`), LogonUI `last_logged_on`(`logon`). 원격 접근·자격 증명: fDenyTSConnections `remote_access_setting`, WDigest `credential_setting`, LanmanServer 공유 `share_configured`, 방화벽 규칙 `firewall_rule_configured`, LSA 패키지·AppCertDlls·인쇄 모니터·Active Setup·netsh `autorun_configured`, StartupApproved(꺼짐과 그 시각), PowerShell 실행 정책 `script_policy_configured`. Defender 예외·보호 끔 `antivirus_changed`. 실행: MUICache·Compatibility Assistant Store·RecentApps `process_executed`(`execution`), Sysinternals EULA `tool_eula_accepted`. 사용자 활동: Terminal Server Client `rdp_client_connect`(나간 RDP 대상과 사용자 이름), MountPoints2 `volume_mounted`, 네트워크 드라이브 `share_accessed`, Office File MRU `recently_used`(연 시각), 신뢰 문서 `document_trusted`(매크로 허용), 사용자 COM 서버 `com_server_registered`, CIDSizeMRU | 검색·타임라인, 교차 조회(호스트 이름·IP·계정) | 지속성·설정 키의 시각은 키의 마지막 쓰기다. MUICache와 Compatibility Assistant Store는 실행한 프로그램이지만 실행 시각이 없다. 사용자 COM 서버는 HKLM보다 먼저 쓰이므로 가로채기 후보다 |

### 3.3 파일 시스템(NTFS)

| 아티팩트 | 적재 · 가공 | 활용 | 해석 기준 |
|---|---|---|---|
| $MFT ● | `mft` 파서. 이벤트가 아니라 `fs_rows`(이름 하나당 행). $STANDARD_INFORMATION과 $FILE_NAME 시각 8개, 사용 중 여부, 경로 | `files`, 인용, 원본 행 | SI 시각은 사용자 도구로 바꿀 수 있다. FN 시각과 비교하고, 100ns 자리가 0이면 조작 신호다. 삭제됐지만 덮이지 않은 항목도 있다. MFT에 없다는 것은 근거로 쓰지 않는다 |
| $UsnJrnl:$J ● | `usn` 파서 → `usn_rows`. 파일 번호, 이유(생성, 이름 바꿈, 삭제, 덮어쓰기), 시각 | `files`, 인용 | 파일 변경 순서. 회전하므로 기간이 짧다(보통 며칠~몇 주). 시각을 읽지 못한 레코드는 행이 되지 못하고, 그 스트림은 `partial`이다(2026-12-01) |
| $Boot ◆ | `ntfs_boot` · `volume_info`(`configuration`) · 시각 없음. 볼륨 일련번호 64비트와 그 아래 32비트(`XXXX-XXXX`), 클러스터 크기 | 교차 조회(볼륨 일련번호) | LNK의 DriveSerialNumber와 `vol` 명령이 보이는 값이 아래 32비트다. 바깥 장치에서 연 파일인지 이 볼륨의 파일인지 가른다 |
| $LogFile, $Volume·$Secure·$ObjId·$Reparse ◇ F19 | | | 트랜잭션 기록과 색인 메타 파일. NTFS 색인(INDX)과 보안 설명자 스트림을 풀어야 한다 |

### 3.4 Windows 실행·사용자 활동

| 아티팩트 · 넣는 것 | 적재 · 이벤트 종류 · 시각 | 활용 | 해석 기준 |
|---|---|---|---|
| Prefetch `Windows/Prefetch/*.pf` ● | `prefetch` · `process_executed` · process · 최근 실행 8회 `executed` | 검색·타임라인·이상 탐지 | 실행 증거다. 실행 횟수, 참조 파일·볼륨. 서버는 기본으로 꺼져 있어 없다고 실행이 없었던 게 아니다 |
| LNK `*.lnk` ● | `lnk` · `shortcut_target` · file · 대상 파일 시각(`created`·`modified`·`accessed`) | 템플릿 `win_lnk_opened` | 사용자가 그 파일을 열었다. 대상 경로, 볼륨 일련번호, 장비 이름, MAC 주소. 대상 시각은 링크를 만들 때의 값이다 |
| Jump List `*.automaticDestinations-ms` ◆, `*.customDestinations-ms` ◆ | `jumplist`(MS-CFB 직접 구현) · `recently_used` · file · 마지막 사용(`last_seen`)과 대상 시각 | 검색만. LNK 템플릿이 같은 행위(파일 열기)를 맡는다. Jump List만 있는 사건의 템플릿은 아직 없다 | 프로그램(AppID)별로 연 파일, 고정 여부, 사용 횟수 |
| PCA `Windows/appcompat/pca/PcaAppLaunchDic.txt`·`PcaGeneralDb0.txt` ◆ | `pca` · `process_executed` · process · 실행 시각(UTC) | 템플릿 `win_pca_run`, 그래프 exec·이상 탐지(실행 등급), triage 요약(실행) | Windows 11 22H2부터. 프로그램 경로와 마지막 실행 시각, 일반 기록에는 설명·게시자·종료 코드. 실행 증거다 |
| RecentFileCache.bcf ◆ | `recentfilecache` · `file_listed_in_cache` · process · 시각 없음 | triage 요약(있었음) | Windows 7의 최근 실행 파일 경로 목록. 시각이 없다 |
| 휴지통 `$Recycle.Bin/<SID>/$I*` ◆ | `recycle_bin` · `file_deleted` · file · 삭제 시각(`changed`) | 템플릿 `win_recycle_bin_delete`, ATT&CK 힌트(T1070.004) | 탐색기로 휴지통에 보낸 파일의 원래 경로, 크기, 삭제 시각. Shift+Delete는 남지 않는다 |
| 휴지통 `$R*` ▫ | 내용에 맞는 파서가 읽는다 | | 지운 파일 자체. 경로·시각은 짝인 $I에 있다 |
| 예약 작업 .job `Windows/Tasks/*.job` ◆ | `job`([MS-TSCH] 2.4.1) · `task_registered`(`configuration`) · 마지막 실행 시각(현지 SYSTEMTIME) | 규칙 `cs-0108`, triage 요약(설정), ATT&CK 힌트(T1053.005) | Windows XP·2003의 예약 작업과 `at` 명령. 실행 파일, 인자, 작성자, 상태, 트리거. 마지막 실행 시각은 현지 시각이다 |
| 예약 작업 XML `System32/Tasks/*` ◆ | `task_xml` · `task_registered` · process · 등록 시각(`created`) | 템플릿 `win_task_registered`, 규칙 `cs-0108`, triage 요약(설정), ATT&CK 힌트(T1053.005) | 실행 명령, 트리거, 작성자. 등록 날짜는 XML 안 값이라 조작할 수 있다. `.job`(XP)은 F11의 `job` 파서가 읽는다(기준 표 `scheduled_tasks_job`) |
| WMI 저장소 `wbem/Repository/OBJECTS.DATA` ◆ | `wmi_repository` · `wmi_subscription` · system · 시각 없음 | 규칙 `cs-0109`, ATT&CK 힌트(T1546.003) | 이벤트 필터·소비자·바인딩 문자열을 찾는다. 영구 구독 지속성. 색인(INDEX.BTR)은 읽지 않는다 ✕ |
| PowerShell 기록 `ConsoleHost_history.txt` ◆ | `powershell_history` · `shell_command` · process · 시각 없음 | 그래프 exec·이상 탐지(실행 등급), ATT&CK 힌트(T1059.001) | 대화형 콘솔에서 친 명령. 줄 순서만 있다. `-File`, `-EncodedCommand`로 돌린 스크립트는 없다 |
| setupapi `Windows/INF/setupapi*.log` ◆ | `setupapi` · `device_installed`(`device`) · 장치 설치 구간 · 시작 시각(현지 시각) | 템플릿 `win_setupapi_device`, triage 요약(장치) | USB 처음 설치 시각을 레지스트리와 맞춰 본다 |
| WER `*.wer` ◆ | `wer` · `program_crashed` · process · `event` | 그래프 exec·이상 탐지(실행 등급), triage 요약(실행) | 프로그램 충돌. 악성 코드나 익스플로잇 실패 흔적 |
| IIS `inetpub/logs/LogFiles/*.log` ◆ | `w3c` · `web_request` · web · UTC | 교차 조회(IP) | 클라이언트 IP, URI, 상태 코드. 웹셸 요청 |
| Defender MPLog ◆ | `mplog` 판 2 → 탐지 줄 `malware_detected`(`detection`), 예외 변경 `antivirus_changed`(`configuration`), 검사 시작·끝 `antivirus_scan`(`other`), 나머지는 종류 없이 · `event` | triage 요약(설정: 예외), ATT&CK 힌트(예외 T1562.001) | Defender 자체 기록. 줄의 낱말로 나눈다(DETECTION, Exclusion, Scan start·end). EVTX 1116·1117이 지워졌을 때의 탐지 근거다 |
| Defender DetectionHistory `Scans/History/Service/DetectionHistory/*` ◆ | `defender_history` · `malware_detected`(`detection`) · 시각 없음. 위협 이름, 대상(`file:_`·`regkey:_` 등), 사용자 SID를 UTF-16 문자열에서 찾는다(`partial_interpretation`) | 검색, 교차 조회(경로) | 구조가 공개되지 않아 부분 해석이다. 시각과 조치는 EVTX 1116·1117과 MPLog에서 본다. EVTX가 지워졌을 때 탐지가 있었다는 근거가 된다 |
| Defender 격리 `Quarantine/Entries`·`ResourceData` ◇ F19 | | | 공개된 RC4 키를 공개 자료에서 확인한 뒤 메타데이터만 푼다. 격리된 파일 본문은 꺼내지 않는다 |
| SRUM `System32/sru/SRUDB.dat` ◆ | `ese`(`dissect.esedb`로 읽는다, 결정 기록 005) → 네트워크 사용 `network_usage`(`network`), 앱 자원 사용 `app_resource_usage`(`execution`), 네트워크 연결 `network_connected`(`network`). 앱과 사용자는 SruDbIdMapTable로 푼다(사용자는 SID) | 템플릿 `win_srum_network`, triage 요약(실행: 앱 자원 사용) | 앱별 시간당 송수신 바이트, 약 30일. 유출량을 앱 단위로 본다. 시각은 한 시간 합계의 시각이지 행위의 순간이 아니다. 마지막 1시간은 아직 안 써졌을 수 있다. Windows의 ESE 엔진(`esent.dll`)이 만든 같은 표 구조의 데이터베이스로 확인했다(2026-12-01). 실제 장비의 SRUDB.dat로는 아직 확인하지 않았다 |
| UAL `LogFiles/Sum/*.mdb` ◆ | `ese` → CLIENTS `server_access_recorded`(`logon`, 처음·마지막 접속. UAL은 DateTime 열에 FILETIME을 넣으므로 그렇게 읽는다. 2026-12-01 전에는 OLE 날짜로 읽어 모두 1899-12-30이 됐다), DNS `name_resolved`(`network`) | 교차 조회(계정, IP) | 서버 역할별 접속 사용자·IP(Windows Server 2012 이후). 역할 이름은 같은 파일에 ROLE_IDS가 있을 때만 풀린다(보통 SystemIdentity.mdb에 따로 있다). 실제 파일로 아직 확인하지 않았다 |
| Windows.edb ◆ | `ese` → `file_indexed`(`presence`): 경로, 이름, 소유자, 크기, 생성·수정·접근·색인 시각 | triage 요약(있었음) | 색인된 파일 메타데이터. 지운 파일 이름이 남을 수 있다. 열 이름(`<id>-System_<속성>`)의 끝으로 찾는다. ESE 엔진이 만든 같은 열 이름의 데이터베이스로 확인했고(2026-12-01), 실제 장비의 Windows.edb로는 아직 확인하지 않았다 |
| ESE 로그 `.jrs`, `edb*.log` ✕ | | | DB에 반영되기 전 변경이다 |
| Windows Timeline `ActivitiesCache.db` ◆ | `activities_cache` · `user_activity` · process · 시작(`event`)·끝 | 검색만. 앱과 연 파일의 기록이지만 Windows 11에서 꺼져 판정에 기대지 않는다 | 앱 사용과 연 파일(Windows 10 1803~). 최신 Windows 11에서는 꺼져 있다 |
| RDP 비트맵 캐시, ETL ✕ | | | 그림 조각이거나 매니페스트 없는 이진 추적이다 |
| thumbcache ◇ F19 | | | `Windows.edb`의 썸네일 ID와 이어 원래 경로를 붙인다. 그림은 사람이 화면에서 본다 |
| hosts `System32/drivers/etc/hosts` ◆ | `hosts_file` · 항목마다 `hosts_entry`(`configuration`) · 시각 없음. IP와 이름 | 검색, 교차 조회(도메인·IP) | 기본 파일에는 주석만 있다. 보안 제품·업데이트 도메인을 막거나 다른 IP로 돌린 줄은 방어 회피나 피싱이다. 바뀐 시각은 파일 시스템 기록(3.3)에 있다 |
| .NET UsageLogs `CLR_v*/UsageLogs/*.log` ◆ | `dotnet_usage` · 프로그램마다 `process_executed`(`execution`) 하나와 불러온 어셈블리 줄 · 시각 없음 | 검색, 이상 탐지 | 파일 이름이 실행한 .NET 프로그램(SharpHound, Rubeus 같은 도구)이다. 처음 실행할 때 생기므로 파일 생성 시각이 첫 실행 시각이다(3.3) |
| SQL Server `ERRORLOG` ◆ | `mssql_errorlog` · 로그인 줄 `logon`(성공·실패, 계정, 출발 IP) · 줄 시각(현지 시각) | 교차 조회(계정·IP), 횡이동 | `sa` 무차별 대입과 `xp_cmdshell` 켜기를 본다. 시각은 서버 현지 시각이라 호스트 시간대가 필요하다 |
| AnyDesk `ad.trace`·`ad_svc.trace`·`connection_trace.txt` ◆ | `anydesk` · 접속 주소·ID 줄 `remote_tool_session`(`logon`) · 줄 시각 | 교차 조회(IP), 횡이동 | 랜섬웨어 사건의 진입 경로다. "Logged in from" 줄의 IP가 상대다. 나머지 줄은 종류 없이 들어간다 |
| TeamViewer `Connections_incoming.txt`·`TeamViewer*_Logfile.log` ◆ | `teamviewer` · 들어온 연결 `remote_tool_session`(`logon`: 상대 ID, 상대 이름, 시작·끝, 계정) · 로그 줄 | 교차 조회, 횡이동 | 상대 ID는 TeamViewer 계정 번호다. 시각은 현지 시각이다 |
| ScreenConnect, Splashtop, RustDesk, Atera 로그 ◇ F19 | | | 표본으로 형식을 확인한 뒤 같은 `remote_tool_session`으로 읽는다 |
| OneDrive·Teams 클라이언트 로그 ◇ F19 | | | OneDrive `.odl`은 난독화된 이진 형식이다. 공개 형식을 확인한 뒤 읽는다 |
| 알림 `Notifications/wpndatabase.db` ◆ | `windows_notifications` · `notification_received`(`other`) · 도착 시각(FILETIME) | 검색만. 메일·메신저 미리보기라 사람이 읽을 맥락이다 | 앱이 띄운 알림의 XML 본문(메일 제목, 메신저 미리보기). 원래 앱의 기록이 지워져도 남는다 |
| PE 파일 ● | `pe` · `pe_file` · file · 컴파일 시각(`other`) | 교차 조회(해시), triage 요약(있었음) | 컴파일 시각은 조작할 수 있다 |

### 3.5 브라우저

넣는 것: Chromium 계열(`User Data/*/History`, Edge, Brave, Opera), Firefox `places.sqlite`, 동반 파일 `-wal`·`-journal`. 적재 ◆: `sqlite_evidence`가 DB를 임시 폴더에 복사해 읽기 전용(`query_only`, SELECT만 허용하는 authorizer)으로 연다. 같은 폴더의 `-wal`을 함께 복사해 아직 반영되지 않은 기록도 읽는다. 원본 옆에는 아무것도 쓰지 않는다.

| 아티팩트 | 이벤트 종류 · 시각 | 활용 | 해석 기준 |
|---|---|---|---|
| 방문 ◆ | `web_visit` · web · 방문 시각(Chromium WebKit µs, Firefox PRTime µs) | 템플릿 `browser_visit` | 전이 유형(직접 입력, 링크, 리디렉션)으로 사용자가 쳤는지 끌려갔는지 본다. 시크릿 창은 남지 않는다 |
| 다운로드 ◆ | `file_downloaded` · 시작·끝 | 템플릿 `browser_download`, ATT&CK 힌트(T1105) | 저장 경로와 리디렉션 체인 끝 URL. 파일 시스템(MFT, Zone.Identifier)과 맞춰 본다 |
| 쿠키 Chromium `Cookies`·Firefox `cookies.sqlite` ◆ | `cookie_stored`(`access`) · 만든 시각(`created`)·마지막 접근(`last_seen`) | 검색만. 세션이 있었다는 것만 말해 판정 근거가 아니다 | 그 사이트에 로그인한 세션이 있었다. Chromium 값은 `encrypted_value`(DPAPI·AES)를 16진수 그대로 둔다(결정 25) |
| 저장된 로그인 Chromium `Login Data`·Firefox `logins.json` ◆ | `browser_credential`(`account`) · 만든 시각·마지막 사용 | 교차 조회(계정·도메인) | 사이트와 사용자 이름, 사용 횟수. 암호 값은 암호화된 그대로다(결정 25). Firefox는 사용자 이름도 암호화돼 있다 |
| 양식 입력값 Chromium `Web Data`(autofill)·Firefox `formhistory.sqlite` ◆ | `form_value_saved`(`access`) · 처음·마지막 사용 | 검색만. 사람이 읽을 맥락이다(검색어, 입력한 주소) | 검색창과 양식에 친 값(도구 이름 검색, 내려받기 주소) |
| 저장된 결제 카드 `Web Data`(credit_cards) ◆ | `payment_card_saved`(`other`) · 수정 시각·마지막 사용 | 검색만. 금전 피해 확인용 맥락이다 | 카드 이름과 만료. 번호는 암호화된 그대로다(결정 25) |
| Safari `History.db` ◆ | `web_visit` · 방문 시각(2001년 기준 초를 1970년 기준 µs로 바꾼다) | 템플릿 `browser_visit`(needs가 Chromium 항목이라 Safari만 있는 사건에서는 '수집 안 됨'으로 나온다) | macOS 수집본의 방문 기록 |
| 캐시 색인(Chromium `index`·`data_*`, Firefox `cache2`) ◇ F19 | | | 받은 파일과 응답 머리. 형식을 공개 자료로 확인한 뒤 읽는다 |

### 3.6 Linux

| 아티팩트 · 넣는 것 | 적재 · 이벤트 종류 · 시각 | 활용 | 해석 기준 |
|---|---|---|---|
| syslog·auth.log·secure·messages ● | `syslog` · `logon`(ssh 성공·실패, PAM 실패)·`privileged_command`(sudo)·`account_created` · auth·process · 연도 없는 시각은 파일 날짜로 추정(`year_assumed`). 파일 날짜가 없어 시각 없이 남은 줄은 사람이 연도를 지정하면 날짜가 붙는다(해를 넘긴 로그는 줄의 순서로 해를 가르고 `assumed`로 표시한다, 2026-12-01) | 템플릿 `linux_ssh_login`, 규칙 "Failed SSH logon"·"Shell started as root through sudo", 교차 조회 | 배포판마다 파일 이름이 다르다. 연도가 원본에 없다는 것을 표시한다 |
| Sysmon for Linux(syslog 안의 XML) ◆ · `ufw.log` ◆ | `syslog` 판 3: 메시지가 `<Event>`이면 EVTX와 같은 모양(`Event.System`, `Event.EventData`)으로 풀어 `sysmon_<ID>`로 둔다 → 1 `process_start`, 3 `network_connect`, 5 `process_end`, 11 `file_create`, 23 `file_deleted` · 시각은 XML의 `SystemTime`(UTC). ufw.log는 syslog 줄로 들어간다 | 이상 탐지·그래프 exec(실행 등급), 교차 조회(IP) | Sysmon을 설치한 호스트에만 있다. DTD가 든 XML은 풀지 않고 보통 syslog 줄로 둔다. UFW 차단 줄의 종류 나누기는 F14다 |
| auditd `audit.log*` ● | `auditd` · `process_start`(execve, 16진수 해독)·`logon`·계정 변경·`logging_stopped` | 템플릿 `auditd_execve`(기록 증거 필요), 횡이동(`USER_LOGIN`이 다른 주소에서 온 성공 로그인이면 `remote_login`. `USER_AUTH`는 같은 출발·도착·계정의 `USER_LOGIN`이 없을 때만 센다, 2026-12-01) | execve는 규칙이 있어야 남는다 |
| auditd F14로 더한 종류 ◆ | `auditd` 판 2: USER_START `session_started`, USER_END `logoff`, CRED_ACQ·CRED_REFR `credential_acquired`, CRED_DISP `credential_released`, USER_ACCT `account_validated`(모두 `logon`), ADD_GROUP·DEL_GROUP·GRP_MGMT `group_changed`, USER_CHAUTHTOK·USER_MGMT·ACCT_LOCK `account_changed`(`account`), SERVICE_START·STOP `service_state_changed`, KERN_MODULE·init_module `kernel_module_loaded`(`execution`), ANOM_* `anomaly_reported`(`detection`), AVC·USER_AVC `access_denied`(`access`), TTY·USER_TTY `tty_input`(`execution`, 16진수 해독), connect·accept·bind 시스템 콜 `network_connect`·`network_accept`·`network_bind`, SOCKADDR `socket_address`(주소·포트 해독) | 교차 조회(계정·IP), 이상 탐지(실행 등급) | 한 감사 이벤트의 줄들은 `audit_event`로 묶인다(SYSCALL과 SOCKADDR). CRED_ACQ는 로그온 성공과 같지 않다. AVC는 막힌 시도다 |
| journal 내보내기(`journalctl -o json`) ● | `journald` · ssh·sudo | 교차 조회(계정·IP), 횡이동(ssh), 그래프 exec·이상 탐지(실행 등급)(sudo·cron) | syslog와 같은 분류를 쓴다. 시각은 `__REALTIME_TIMESTAMP`(UTC 마이크로초)라 연도 추정이 없다. 내보낸 범위만 들어 있어 "없다"의 근거가 되지 않는다 |
| syslog·journal F14로 더한 메시지 ◆ | `syslog` 판 4, `journald` 판 2, `journal_file` 판 2가 같은 분류를 쓴다: su `user_switched`(성공·실패), PAM 세션 열림 `session_started`·닫힘 `logoff`, 암호 변경·usermod `account_changed`, 그룹 추가 `group_member_added`, groupadd `group_changed`, sshd 연결 끊김 `logoff`, CRON 명령 `scheduled_task_run`(`execution`), systemd 유닛 `service_state_changed`, 커널 USB `usb_device_connected`(`device`: 제조사:제품 ID, 일련번호), UFW·iptables LOG `network_connect`(차단은 실패). journal의 Sysmon for Linux XML도 읽는다 | 교차 조회(계정·IP), 장치 등급은 F16 템플릿 | journald는 분류 결과를 `cs_` 아래에 둔다. iptables LOG 접두어는 설정마다 달라 그대로 `rule_name`에 둔다 |
| journal 이진 `*.journal`, `*.journal~` ◆ | `journal_file`(XZ는 `lzma`, LZ4는 직접 구현, ZSTD는 `zstandard`) → `journald` 매핑 그대로 · ssh 로그온·sudo 등 | 템플릿 `linux_ssh_login`은 `syslog` 단위라 아직 journal을 보지 않는다(F16) | journalctl -o json과 같은 필드를 낸다. 쓰는 중에 복사돼 잘린 파일은 온전한 항목까지 읽고 `journal_truncated`로 알린다 |
| wtmp·btmp·utmp ◆, lastlog ◆ | `utmp` → `logon`(성공·실패)·`logoff`·`system_startup`·`system_shutdown` · auth, `lastlog` → `last_logon`(`last_seen`) | 교차 조회(계정, IP), 관계 그래프(로그온 선은 F16) | btmp 기록은 모두 실패한 로그온이다. lastlog에는 사용자 id만 있고 이름은 passwd에 있다 |
| bodyfile ◆ | `bodyfile` → `file_times`(`presence`) · file · 시각 넷(생성·수정·변경·접근) | triage 요약(있었음) | 수집 시점의 MACB 시각이다. 계획은 `fs_rows`였지만 이벤트로 넣었다(시각마다 이벤트 하나). 생성 시각 0은 파일 시스템이 적지 않은 것이다 |
| UAC 라이브 응답 ps·ss·netstat·lsof·who·w ◆ | `uac_live` → `process_listed`·`connection_listed`·`open_file_listed`·`session_listed`(`collection_state`) · 시각 종류 `collected` | 검색·타임라인, 교차 조회(IP: 연결의 주소, 계정: 프로세스·열린 파일의 계정과 who·w의 세션). 프로세스 이름은 교차 조회 키가 아니다 | 수집 순간의 상태다. 시각과 호스트는 UAC 출력 이름(`uac-<호스트>-<OS>-<YYYYmmddHHMMSS>`)에서 얻고, 없으면 시각 없이 둔다 |
| UAC 라이브 응답 나머지 ◆ | `uac_live` 판 2: uname·uptime·hostname·id `system_info_listed`, lsmod `module_listed`, mount `mount_listed`, dpkg -l·rpm -qa `package_listed`, ip addr `interface_listed`, ip route `route_listed`, ip neigh·arp `neighbor_listed`, iptables-save `firewall_rule_listed`, docker ps `container_listed`(모두 `collection_state`), crontab -l `task_registered`(`configuration`). 모르는 명령은 명령 이름과 수집 시각이 붙은 줄 · 시각 `collected` | 교차 조회(IP: ip neigh·arp의 이웃 주소, 계정: crontab의 계정). crontab은 triage 요약(설정)과 ATT&CK 힌트(T1053.003). 인터페이스 주소와 MAC, 그 밖의 목록은 검색·타임라인(교차 조회 키가 아니다) | 수집 순간의 상태다. 행위 시각이 아니다. 머리줄이나 인터페이스 줄에 기대는 행은 다시 읽을 때 원래 필드를 그대로 둔다 |
| UAC 라이브 응답 systemctl·env·environ ◆ | `uac_live` 판 3·4: `systemctl list-units`는 `service_listed`(`collection_state`), `systemctl list-unit-files`는 `service_configured`(`configuration`, enabled 등), `env`와 `process/proc/<pid>/environ`은 `environment_listed`(`collection_state`, 변수 이름과 pid) · 시각 `collected`. 판 4(2026-11-30): `systemctl list-timers`는 `task_registered`(`configuration`, 타이머와 그것이 켜는 유닛(여럿이면 모두), 다음 실행 예정). 시각은 마지막 실행(`executed`)과 수집 시각(`collected`). systemd 253까지의 출력(LEFT 칸이 `… left`)과 254부터의 출력(`left`가 붙지 않는다), 예정 시각이 지난 타이머(LEFT 칸이 `… ago`)를 모두 읽는다 | list-unit-files·list-timers는 triage 요약(설정), list-timers는 ATT&CK 힌트(T1053.006). 나머지는 검색·타임라인(교차 조회 키인 계정·호스트·IP·세션·해시가 없다) | 수집 순간의 상태다. list-timers의 마지막 실행 시각은 systemd가 기억한 것이다. UTC·GMT나 숫자 오프셋(`+03`)이 적힌 줄은 그대로 읽고, 나머지는 호스트의 벽시계로 읽는다(시간대 약칭은 한 시간대를 가리키지 않는다). 한 번도 돌지 않은 타이머는 수집 시각만 있다. status 결과는 줄로 남는다(종류 없음) |
| UAC 라이브 응답 last·lastb ◆(UAC가 찾은 utmp·wtmp 파일마다 돌린 `last -f`, btmp 파일마다 돌린 `lastb -f` 출력 포함) | `uac_live` 판 3: 로그인은 `logon`(성공), lastb는 `logon`(실패), reboot 줄(FreeBSD는 `boot time`)은 `system_startup`. 계정, 출발 IP나 호스트 이름, 단말, 로그아웃과 기간 · 시각은 로그인 시각(`event`). `-F`가 아닌 출력은 연도가 없어 파일 날짜로 연도를 추정한다(`year_assumed`, 신뢰도 `assumed`). 그 출력은 분까지만 적혀 있어 초는 00으로 둔다(같은 로그인이 `-F` 출력에는 초까지 있다). 출력 끝의 `<파일 이름> begins` 줄, shutdown 줄, BSD·macOS의 시계 변경 줄(`old time`·`new time`)은 종류 없는 줄이다 | 교차 조회(계정: `auth` 레인, IP: 출발 IP), 검색·타임라인. 횡이동(`lateral_movement`)은 wtmp 파일 자체(`utmp`)의 로그온만 쓴다 | 수집 때 명령이 wtmp·btmp를 읽어 보인 것이다. 같은 로그인이 `last`·`last -i`·`last -a -F`·`-f` 출력과 wtmp에 겹쳐 나온다 |
| uac.log, hash_executables ◆ | 3.12 | | |
| `.python_history`·`.mysql_history`·`.psql_history`·`.sqlite_history` ◆ | `shell_history` 판 2 → `shell_command`(`execution`) · 시각 없음 | 그래프 exec·이상 탐지(실행 등급) | DB 셸에서 친 쿼리와 파이썬 명령. MySQL은 공백을 `\040`으로 쓴 것을 푼다 |
| `.viminfo` ◆ · `.lesshst` ◆ | `editor_history` → vim `:!명령`·less `!명령`은 `shell_command`(`execution`), vim이 연 파일(`> 경로`)은 `recently_used`(`access`, 마지막 사용 시각) · vim 8의 항목 시각(`|2,0,<epoch>`) | 검색·타임라인 | 편집기에서 셸을 부른 흔적과 연 파일. `:wq` 같은 편집 명령과 검색어는 종류 없이 둔다. less에는 시각이 없다 |
| 셸 기록 `.bash_history`, `.zsh_history` ◆ | `shell_history` → `shell_command`(`execution`, 시각 `executed`) | 그래프 exec·이상 탐지(실행 등급), ATT&CK 힌트(T1059.004) | bash는 `HISTTIMEFORMAT`의 `#epoch` 줄, zsh는 확장 형식일 때만 시각이 있다. 세션이 끝나야 기록된다 |
| cron·anacron·at, systemd 유닛, rc.local·profile·bashrc, ld.so.preload, authorized_keys, sudoers, passwd·group·shadow ◆ | `linux_config` → `task_registered`·`service_configured`·`autorun_configured`·`ssh_key_authorized`·`privilege_rule`(`configuration`), `local_account`·`local_group`(`account`) | 검색, 교차 조회(계정) | 지속성·권한 설정의 수집 시점 내용이다. 줄마다 시각이 없다. shadow의 암호 해시는 원문에만 있고 필드는 방식·잠김·빈 암호와 마지막 변경일만 적는다(결정 25) |
| `known_hosts` ◆ | `linux_config` 판 2 → `ssh_known_host`(`network`: 이름, IP, 포트, 키 지문, 해시 여부) · 시각 없음 | 교차 조회(IP·도메인), 횡이동 | 이 계정이 언젠가 그 호스트에 SSH로 접속했다. `HashKnownHosts`면 이름이 해시라 대상을 모른다 |
| `~/.ssh/config`·`ssh_config` ◆, `sshd_config` ◆ | `ssh_client_option`·`sshd_option`(`configuration`: 옵션, 값, Host·Match 블록) | triage 요약(설정) | ProxyCommand·RemoteForward는 터널, PermitRootLogin·PasswordAuthentication·AuthorizedKeysFile 변경은 방어 약화 |
| `/etc/pam.d/*` ◆ | `pam_module`(`configuration`: 서비스, 유형, 제어, 모듈, 인자) | triage 요약(설정) | 표준 밖 경로의 모듈이나 `pam_exec.so`는 백도어 후보다 |
| init.d·rc*.d ◆, XDG autostart ◆, update-motd.d ◆, modules-load.d ◆, profile.d ◆ | `autorun_configured`(`configuration`): init 스크립트는 LSB 머리말과 `DAEMON=`, desktop 파일은 Exec·Hidden, motd는 스크립트 줄, 모듈은 이름 | triage 요약(설정), ATT&CK 힌트(T1037.004, T1547.013, T1037, T1547.006) | 부팅·로그인 때 도는 지속성. motd 스크립트는 SSH 로그인마다 root로 돈다 |
| `/etc/hostname` ◆ · `os-release` ◆ | `host_identity`(`configuration`: 호스트 이름, OS 이름과 판) | 교차 조회(호스트) | 수집본이 어느 호스트인지의 근거 |
| `/var/log/faillog` ◆ | `faillog` → `failed_logon_count`(`logon`: uid, 실패 횟수, 터미널) · 마지막 실패 시각 | 교차 조회(계정) | 마지막 성공 뒤의 실패 횟수만 남는다. 요즘 배포판은 대개 비어 있다 |
| dpkg·apt·yum·dnf 로그 ◆ | `package_log` → `package_changed`(`configuration`), `package_command`(`execution`) | triage 요약(설정·실행) | 도구 설치 시각과 요청자. apt는 명령 줄이 요청자 줄보다 먼저 적혀 명령 기록에는 계정이 없다. yum.log는 연도가 없어 연도 힌트가 필요하다(아카이브 멤버는 F17) |
| Docker json-file 로그 ◆ | `docker_json` → `container_output`(`other`) | 검색만. 컨테이너 표준 출력이라 사람이 읽을 맥락이다 | 컨테이너 표준 출력과 오류 |
| 웹 접근 로그(common, combined) ◆ | `web_access` → `web_request`(`network`) · web | 검색·타임라인, 교차 조회(IP) | 줄에 오프셋이 있다. 웹셸·스캔 요청 |
| 웹 오류 로그(nginx, Apache) ◆ | `web_error` → 클라이언트가 있는 줄 `web_server_error`(`network`: IP·포트, 요청, 호스트) · 현지 시각 | 교차 조회(IP) | 없는 파일 요청(스캔), PHP 오류(웹셸 실행 실패). 서버 자체 줄은 종류 없이 둔다 |
| MySQL·MariaDB·PostgreSQL 로그 ◆ | `db_server_log` → 로그인 `logon`(성공·실패, 계정, 출발 IP), 연결 `db_connect`(`logon`), 쿼리 `db_query`(`access`) · UTC라고 적힌 시각은 UTC, 아니면 현지 시각(KST 같은 이름은 `time_zone`에 따로) | 교차 조회(계정·IP) | MySQL Connect 줄만으로는 로그인이 됐는지 모른다(결과는 다음 줄). 무차별 대입과 덤프 쿼리 |
| Kubernetes 컨테이너 로그 `/var/log/pods`·`/var/log/containers` ◆ | `cri_log` → `container_output`(`other`: 네임스페이스, 파드, 컨테이너) | 검색만. 컨테이너 표준 출력이라 사람이 읽을 맥락이다 | 컨테이너 표준 출력. 런타임 자체 로그는 journald에 있다 |
| Kubernetes 감사 로그 ◆ | `k8s_audit` → 변경 `cluster_api_call`(`change`), exec·attach·portforward `container_exec`(`execution`). 응답 완료 단계만 종류를 준다 | 교차 조회(계정·IP) | 서비스 계정의 secret 읽기, exec로 파드 안 명령. 단계마다 줄이 있어 같은 요청이 여러 줄이다 |
| `/etc/timezone` ● · `/etc/localtime` ◆ | `etc_timezone` ● · `tzif` ◆ → `host_time_zone` | Timeliner | 같은 호스트 현지 시각 로그의 근거. localtime은 전이 목록을 tz 데이터베이스와 비교해 zone을 찾고, 같은 데이터인 별칭(ROK, US/Eastern) 대신 대표 이름을 쓴다. 호스트 이름은 같은 폴더의 hostname에서 얻는다(아카이브 멤버는 F17) |

### 3.7 macOS

| 아티팩트 | 상태 | 활용 | 해석 기준 |
|---|---|---|---|
| LaunchAgents·LaunchDaemons plist | ◆ `launchd_plist` → `autorun_configured`(`configuration`) | triage 요약(설정), ATT&CK 힌트(T1543.001·T1543.004) | 자동 실행 지속성. XML과 이진 plist를 읽고, 엔티티 선언이 든 XML은 거부한다 |
| KnowledgeC.db | ◆ `macos_knowledgec` → `/app/usage`·`/app/inFocus` 등 `app_in_focus`(`execution`: 앱 번들 ID, 시작·끝). 그 밖의 흐름(잠금, Safari)은 종류 없이 | 그래프 exec·이상 탐지(실행 등급), triage 요약(실행) | 앱이 앞에 있던 구간이다. 2001년 기준 초를 1970년 기준으로 바꾼다 |
| QuarantineEventsV2 | ◆ `macos_quarantine` → `file_downloaded`(`network`: URL, 출처 URL, 앱) | 검색·타임라인, ATT&CK 힌트(T1105) | 내려받은 파일의 출처. 내려받은 파일 경로는 없다 |
| TCC.db | ◆ `macos_tcc` → `privacy_permission_set`(`configuration`: 서비스, 앱, 허용·거부, 바뀐 시각) | triage 요약(설정) | 전체 디스크 접근·화면 기록 권한을 받은 도구. macOS 11 전의 `allowed`도 읽는다 |
| InstallHistory.plist · install.log | ◆ `macos_install_history`·`macos_install_log` → `package_changed`(`configuration`) | triage 요약(설정) | 설치한 패키지와 시각. install.log는 UTC 오프셋이 있다 |
| 환경설정 plist(Library/Preferences) | ◆ `macos_plist` → 최상위 키마다 한 레코드(종류 없음). loginitems는 `autorun_configured`, recentitems는 `recently_used`(`access`). 판 2(2026-11-30): airport·known-networks는 `network_joined`(`network`, 추가 시각 `first_seen`, 접속 시각 `last_seen`), loginwindow의 lastUserName은 `last_logged_on`(`logon`), finder의 FXRecentFolders는 `folder_opened`(`access`, 폴더 이름만, 북마크 안 경로는 풀지 않음), FXDesktopVolumePositions는 `volume_mounted`(`device`, 볼륨을 만든 시각 `created`), Bluetooth의 DeviceCache는 `bluetooth_device_known`(`device`, 짝지음 여부, `last_seen`), alf의 globalstate·stealthenabled는 `firewall_setting_configured`(`configuration`). 판 3(2026-11-30): macOS 12부터의 `com.apple.MobileBluetooth.devices.plist`의 장치도 `bluetooth_device_known`(키가 주소인 항목만. 이름은 Name, 없으면 UserNameKey, 없으면 DefaultName. 항목 전체를 글로 함께 실어 제조사·제품 번호와 장치 종류가 검색된다). `LastSeenTime`은 마지막으로 본 시각(`last_seen`)이다. alf의 앱별 항목과 그 밖의 키는 종류 없음 | 로그인 항목·방화벽은 triage 요약(설정), 볼륨·블루투스는 triage 요약(장치), loginwindow는 교차 조회(계정: `auth` 레인). ATT&CK 힌트(로그인 항목 T1547.015, 방화벽 T1562.004). Wi-Fi·최근 항목·최근 폴더는 검색·타임라인, 종류 없는 키는 검색만 | 판 1의 키와 종류 없는 키에는 시각이 없다. 판 2의 Wi-Fi·블루투스 기록은 plist에 적힌 날짜(추가, 접속, 이름 갱신)를, Finder 볼륨은 이름 끝에 적힌 볼륨 생성 시각을 쓴다. 접속·갱신 시각은 마지막 한 번만 남는다. macOS 12부터의 블루투스 파일의 `LastSeenTime`은 1970년부터의 초로 읽는다(mac_apt와 Velociraptor의 `MacOS.Network.Bluetooth`가 그렇게 읽는다). 그 범위(2011년~2100년)를 벗어난 숫자는 시각으로 풀지 않고 숫자 그대로 싣는다(`time_desc`): 틀린 기준으로 푼 시각은 없는 것보다 나쁘다. 파일이 바뀐 시각은 FSEvents·bodyfile에서 본다 |
| backgrounditems.btm · BackgroundItems-v*.btm | ◆ `macos_plist` → `autorun_configured`(경로·번들 ID, `partial_interpretation`) | triage 요약(설정) | NSKeyedArchiver를 풀지 않고 그 안의 경로와 번들 ID만 읽는 부분 해석이다 |
| FSEvents(.fseventsd) | ◆ `macos_fsevents` → 삭제 `file_deleted`(`deletion`), 그 밖 `fs_event_recorded`(`change`: 경로, 플래그, 이벤트 ID, 노드 ID) | 검색·타임라인, ATT&CK 힌트(삭제 T1070.004) | 공개된 구조 분석 기준. 기록에 시각이 없고 이벤트 ID가 순서를 준다. 실제 표본으로 확인하지 않았다 |
| 통합 로그 내보내기(`log show --style ndjson`·`json`, unifiedlog_iterator) | ◆ `macos_unified_log_json` → 하위 시스템이 채널. sshd·sudo·PAM 메시지는 syslog와 같이 `logon`·`privileged_command` | 교차 조회(계정·IP), sudo는 그래프 exec·이상 탐지(실행 등급)와 ATT&CK 힌트(T1548.003) | 시각은 로그가 적은 오프셋 그대로 |
| 통합 로그 원본(tracev3, uuidtext, dsc) | ✕ F19 · 추가 수집 요청 `unified_log_not_exported` | 추가 수집 요청(사람이 내보낸 결과를 넣으면 위 행) | 문장의 서식 문자열이 다른 파일(uuidtext, dsc)에 있어 한 파일로는 문장을 만들 수 없다. 사람이 `log show --archive`로 내보내 넣는다 |

### 3.8 네트워크

| 형식 | 적재 · 이벤트 종류 | 활용 | 해석 기준 |
|---|---|---|---|
| Windows 방화벽 `pfirewall.log` ◆ | `windows_firewall` · `network_connect`(`network`: 허용·차단, 프로토콜, 주소·포트, 방향) · 줄 시각(현지 시각) | 횡이동, 교차 조회(IP) | 방화벽 로깅이 켜져 있어야 남는다(기본 꺼짐). 차단은 시도가 있었다는 뜻이다 |
| DHCP 서버 `DhcpSrvLog-*.log` ◆ | `dhcp_server` · 임대 `dhcp_lease`(`network`: IP, 호스트 이름, MAC) · 줄 시각(현지 시각) | 교차 조회(IP→호스트) | 그 시각에 그 IP를 쓴 장비를 찾는다. 다른 ID는 종류 없이 들어간다 |
| DNS 서버 디버그 로그 ◆ | `dns_server` · 질의 `dns_query`(`network`: 이름, 유형, 클라이언트 IP) · 줄 시각(현지 시각) | 교차 조회(도메인·IP) | 디버그 로깅을 켠 서버에만 있다. 어느 내부 장비가 그 이름을 물었는지 본다 |
| Exchange 메시지 추적 `MSGTRK*.LOG` ◆ | `exchange_tracking` · `mail_tracked`(`network`: 보낸 사람, 받는 사람, 제목, 클라이언트 IP) · UTC | 검색·타임라인, 교차 조회(계정) | 피싱 메일 수신과 유출 메일 발송. 본문은 없다 |
| pcap·pcapng ● · 판 2 ◆ | `pcap` · `network_flow`(DNS, DHCP, Kerberos, TLS SNI, HTTP, NBNS; 판 2: NTLM AUTHENTICATE의 사용자·도메인·워크스테이션, SMB2 TREE_CONNECT 공유, SSH 식별 문자열, RDP 쿠키 사용자) · 첫 패킷(`first_seen`) | 횡이동, 교차 조회(IP) | 캡처한 구간과 지점만 본다 |
| Zeek ● | conn·dns·http·ssl → `network_connect`·`dns_query`·`http_request`·`tls_handshake` | 횡이동 | 센서가 본 트래픽 |
| Zeek F14로 더한 로그 ◆ | files·smb_files `file_transfer`·`smb_file_access`, x509 `tls_certificate_seen`, notice `ids_alert`, weird `network_anomaly`, smb_mapping `share_accessed`, dce_rpc `rpc_call`, kerberos `kerberos_ticket`, ntlm `credential_validation`, rdp `remote_logon`, ssh `network_ssh_session`(인증 성공 여부), ftp `ftp_command`, smtp `mail_tracked`, dhcp `dhcp_lease` | 횡이동(NTLM·Kerberos·SMB·RDP), 교차 조회(계정·IP) | 센서가 본 트래픽이다. smtp 수신자는 배열이라 넣지 않았다 |
| Suricata EVE ● | alert·dns·http·tls → `ids_alert` 등 | 교차 조회(IP) | 경보는 규칙 일치일 뿐 침해 확정이 아니다 |
| Suricata F14로 더한 종류 ◆ | flow `network_flow`, fileinfo `file_transfer`, smb `smb_file_access`, ssh `ssh_handshake`, anomaly `network_anomaly`, dhcp `dhcp_lease`, krb5 `kerberos_ticket` | 교차 조회 | ssh 이벤트는 판 정보뿐이라 로그온 등급이 아니다 |

### 3.9 클라우드

| 형식 | 상태 · 이벤트 종류 | 활용 | 해석 기준 |
|---|---|---|---|
| AWS CloudTrail(JSON, 낱개 gz, 스트리밍) ● | `cloudtrail` · `logon`(ConsoleLogin)·`account_changed`(IAM)·`logging_stopped`·`audit_policy_changed` | 템플릿 `cloudtrail_console_login`, 규칙 "CloudTrail logging stopped" | 관리 이벤트는 기본으로 남고 데이터 이벤트(S3 객체 접근)는 따로 켜야 남는다 |
| CloudTrail F14로 더한 API ◆ | AssumeRole 계열 `cloud_session_issued`(`logon`), List·Describe·GetCallerIdentity `cloud_recon`(`access`), IAM 역할·정책 `iam_policy_changed`(`account`), EC2·조직 변경 `cloud_resource_changed`(`configuration`), 키 쌍 `cloud_credential_created`, 비밀 읽기 `cloud_secret_read`, 보안 그룹 `firewall_rule_configured`, 버킷 권한 `cloud_storage_policy_changed`, S3 읽기·쓰기·삭제 `cloud_object_read`·`written`·`deleted`(데이터 이벤트), KMS 사용·변경, SSM SendCommand `cloud_remote_command`(`execution`)·StartSession `cloud_remote_session`(`logon`), Lambda 코드 변경 `cloud_function_changed`, GuardDuty·Flow Logs·Config 끄기 `logging_stopped`(`log_integrity`) | 교차 조회(계정·IP), 공백 계산(로그 끄기) | 정찰은 읽기다. S3 데이터 이벤트는 추적 설정에서 켜야 남는다 |
| M365 통합 감사 로그 ◆ | `m365_ual`(API JSON: 줄마다, 배열, `{"value": [...]}`), `m365_ual_csv`(Purview 내보내기, AuditData를 풀어 읽음) → `logon`, `mail_rule_changed`·`sharing_changed`·`app_consented`(`configuration`), `mail_accessed`·`cloud_file_accessed`(`access`), `mail_sent`·`file_downloaded`(`network`), `account_changed`(`account`, 메일함·수신자·폴더 권한 부여 포함), `audit_policy_changed`(`log_integrity`). 메일 접근·규칙·발송·권한·역할·동의 레코드는 요약 끝에 `cloud_detail`(접근 방식, 규칙의 전달 주소와 낱말, 제목과 첨부, 받는 계정과 권한, 동의 범위 등)이 붙는다(패치 5-2). 레코드의 최상위 SessionId는 `cloud_session`에, 메일 규칙과 전달 설정의 `Parameters` 주소(From, BlindCopyTo, ForwardTo, ForwardAsAttachmentTo, RedirectTo, ForwardingSmtpAddress, ForwardingAddress)는 `rule_*`·`forwarding_*` attrs에 자르지 않고 소문자로 접어 남는다(원래 표기는 `cloud_detail`과 원본에 있다). SessionId가 없고 앱 접근의 `AADSessionId`만 있으면 요약에 "Entra 세션"으로 따로 적고 `cloud_session`에는 넣지 않는다. Purview CSV 행은 머리글 없이 AuditData만으로 다시 읽어 다시 정규화할 수 있다. 행은 파일 인코딩 그대로(UTF-8과 CP949 대체, UTF-16 두 바이트 순서) 첫 적재와 같은 방식으로 푼다. AuditData가 JSON이 아닌 행은 그대로 둔다(패치 9-2-1) | 교차 조회(계정, IP), 하이브리드 피벗, 지도의 킬체인 연결 근거(같은 세션, 같은 규칙 주소) | 감사가 켜져 있어야 하고 보존 기간(90일 등)이 있다. CreationTime은 스키마상 UTC다. 포트가 붙은 ClientIP는 주소만 쓴다. 같은 SessionId는 그 서비스의 같은 세션이다(Exchange 레코드라면 같은 Exchange 세션). 두 규칙에 같은 주소가 있다는 것은 두 규칙이 같은 주소를 다룬다는 뜻이다. `rule_from`은 규칙이 걸리는 보낸 사람 조건이고 나머지는 메일을 보내는 곳이다. 같은 행위자라는 증거는 아니다. 주소는 값 전체로 비교하므로 여러 주소를 한 값에 적은 것(`a@x;b@y`)이나 `smtp:` 접두가 붙은 것은 다른 값으로 본다. Outlook 클라이언트 규칙(`UpdateInboxRules`)처럼 주소가 `OperationProperties`에만 있는 레코드는 `rule_*`가 비어 있다 |
| Entra 로그인·감사 ◆ | `entra`(포털·Graph 내보내기, Log Analytics의 SignInLogs·AuditLogs) → 로그인 `logon`(errorCode 0이면 성공), 감사 `directory_changed`(`account`) | 교차 조회(계정, IP) | 보존 기간이 짧다(라이선스에 따라 7~30일). 다른 Log Analytics 표는 이 파서가 받지 않는다 |
| Azure 활동 로그 ◆ | `azure_activity`(포털 내려받기, 진단 설정의 `records`) → `cloud_resource_changed`(`configuration`), 역할 할당 `account_changed`(`account`), 진단 설정 변경 `audit_policy_changed`(`log_integrity`) | 교차 조회(계정, IP) | 90일 보존. 작업 이름은 소문자로 맞춰 코드로 쓴다 |

### 3.10 도구 산출물과 EDR·SIEM 내보내기 (파생 출처)

| 형식 | 상태 | 활용 | 해석 기준 |
|---|---|---|---|
| Hayabusa CSV·JSON ● | `tool_detection`(채널별 매핑) | 검색·타임라인(탐지 등급을 세는 분석은 없다) | 다른 도구의 탐지 결과다. 원 EVTX가 있으면 그쪽이 1차 근거다 |
| Plaso CSV·JSON ● | `tool_timeline` · 시각 `other` | 검색·타임라인 | 시각 의미가 줄마다 다르다 |
| EZ Tools CSV ● | EvtxECmd, PECmd, LECmd, JLECmd, MFTECmd, SrumECmd | PECmd는 그래프 exec·이상 탐지(실행 등급), MFTECmd는 triage 요약(있었음), 나머지는 검색·타임라인 | 원 아티팩트를 직접 읽었으면 중복이다. 독립 출처로 세지 않는다 |
| EZ Tools CSV 추가분 ◆ | AppCompatCacheParser(`presence`), AmcacheParser 파일·프로그램·드라이버(`presence`), RECmd 배치(`change`), SBECmd(`access`), RBCmd(`deletion`), WxTCmd(`access`)는 열로, SQLECmd는 파일 이름(`<시각>_<맵>_<DB>.csv`)으로 알아본다 | AppCompatCacheParser·AmcacheParser는 triage 요약(있었음), RBCmd는 ATT&CK 힌트(T1070.004), 나머지는 검색·타임라인 | 원 아티팩트를 직접 읽었으면 중복이다. 독립 출처로 세지 않는다. SQLECmd 행은 종류 없이 `tool_row`다 |
| Velociraptor VQL 결과 `results/*.json` ◆ | `velociraptor` → 아티팩트 이름으로 프로세스·연결(`collection_state`), 서비스·예약 작업·자동 실행(`configuration`), 계정(`account`). 판 2(2026-11-30): `Windows.Forensics.Prefetch`는 `process_executed`(`execution`, 실행 시각 8개), `Generic.Collectors.File`·KAPE·triage 대상의 파일 목록은 `file_collected`(`presence`, 파일 시각과 복사 시각. 복사 시각 `CopiedOnTimestamp`는 `Generic.Collectors.File`에서는 VQL `now()`가 쓴 초 단위 숫자, triage 아티팩트에서는 `timestamp(epoch=now())`가 쓴 시각이다), YARA 검사(`*.Detection.Yara.*`)의 파일 적중은 `security_alert`(`detection`, 맞은 파일의 시각), 프로세스 메모리 적중(`*.Detection.Yara.Process`)은 `security_alert`(`process` 레인, 시각 없음, 프로세스가 돌린 프로그램은 `process_path`). 그 밖의 `*.Detection.*`(자동 실행·설치 기록·로그 줄 목록)은 적중이 아니라서 종류 없이 둔다. 그 종류의 열(YARA는 규칙과 대상)이 없는 행과 모르는 아티팩트는 열 그대로(종류 없음). 판 3(2026-11-30)은 파일 목록을 출처 이름으로 고른다: `Generic.Collectors.File`(별칭 `Windows.Collectors.File`)의 `All Matches Metadata`·`Uploads`, 0.74까지의 `Windows.KapeFiles.Targets`의 `All File Metadata`·`Uploads`, 규칙으로 만든 `Windows.Triage.Targets`(와 옛 이름을 유지하는 `Windows.KapeFiles.Targets`)의 `All_Matches_Metadata`·`Uploads`, `Linux.Triage.UAC`의 `All Matches Metadata`·`Uploads`. triage 아티팩트의 다른 출처(규칙이 낸 결과: 프로세스 목록, 바로 가기의 대상 등)는 수집한 파일 목록이 아니라서 종류 없이 둔다. 결과 파일 이름의 `%2F`(아티팩트와 출처 사이)는 계보에 `%252F`로 적히므로 그 표기부터 풀어 아티팩트와 출처를 얻는다(채널은 `아티팩트/출처`) | 서비스·예약 작업·자동 실행은 호스트 규칙(서비스·예약 작업·자동 실행 범주), triage 요약(설정), ATT&CK 힌트. 계정은 교차 조회(계정), 연결은 교차 조회(IP). Prefetch는 그래프 exec·이상 탐지(실행 등급)와 triage 요약(실행), 파일 목록은 triage 요약(있었음). 탐지는 검색·타임라인(탐지 등급을 세는 분석은 없다) | VQL이 고른 결과라 부재 근거가 아니다 |
| Volatility 3(JSON, JSONL, CSV, quick·pretty 표), Volatility 2 표, MemProcFS CSV ◆ | `volatility`·`memprocfs` → 아티팩트 `memory`, 열로 플러그인을 알아봄: 프로세스·명령줄·연결·서비스·모듈(`collection_state`), malfind(`detection`), linux.bash(`execution`), MemProcFS 타임라인 | 연결(netscan)은 교차 조회(IP), linux.bash는 그래프 exec·이상 탐지(실행 등급), 나머지는 검색·타임라인. 원본만 있거나 기본 플러그인이 빠지면 추가 수집 요청 | 메모리를 뜬 순간의 상태다. 메모리 원본만 있으면 `memory_not_analyzed`, 기본 플러그인(pslist, cmdline, netscan, malfind, svcscan, dlllist) 결과가 빠지면 `memory_plugin_missing`이 추가 수집 요청에 오른다(결정 24) |
| ECS winlog, NXLog, Defender XDR ● · XDR 표 추가 ◆ | `export:*` 프로필 → EVTX·MDE 매핑. F14: DeviceFileEvents(생성 `file_create`, 수정·이름 바꿈 `file_modified`, 삭제 `file_deleted`), DeviceRegistryEvents(`registry_set`·`registry_deleted`), DeviceImageLoadEvents(`image_loaded`), DeviceEvents(AntivirusDetection `malware_detected`, PowerShellCommand, ScheduledTaskCreated, UsbDriveMounted·PnpDeviceConnected `usb_device_connected`), AlertInfo `security_alert`, AlertEvidence `alert_evidence`. 표는 열로 가린다(DeviceEvents는 다른 표의 열을 다 가져서 네트워크·프로세스 프로필에 `without`을 더했다) | EVTX·MDE 매핑을 그대로 써서 등급에 따른 분석(그래프 exec·이상 탐지·triage 요약·교차 조회)이 같이 읽는다 | 질의로 걸러진 파일이다. 원본과 독립 출처로 세지 않는다. 시각은 `assumed`다. NXLog의 이벤트 시각은 Sysmon의 `UtcTime`이 있으면 그것이고, 없으면 호스트 벽시계 `EventTime`에 그 레코드의 시차를 붙인 값이다(`ts_raw`는 `2019-05-02 23:17:35-04:00`처럼 적힌 벽시계 그대로에 시차만 붙고, UTC로 바꾸는 것은 Timeliner다). 시차는 수집기가 받은 시각 둘(현지 `EventReceivedTime`, UTC `@timestamp`)의 차에서 가장 가까운 실제 시간대 시차를 고른 것이고, 차가 그 시차에서 30초 넘게 앞서거나 120초 넘게 늦으면 쓰지 않는다. 그때와 받은 시각이 없을 때는 `@timestamp`(받은 시각, 수집 지연만큼 늦다)를 쓰며, 그 `ts_raw`는 `Z`로 끝나는 UTC 시각이라 이벤트 시각과 구별된다(패치 9-2 전에 적재해 다시 정규화한 사건은 `ts_raw`가 바뀌지 않아 이 구별이 없다). 한 시간 넘게 붙잡혔다 보낸 레코드는 다른 시간대로 읽힐 수 있고, 레코드 하나로는 가릴 수 없다(패치 9-2: APT29 Day2에서 `@timestamp`의 지연이 200~300초, 최대 498초였다) |

**사건 안에서 돌린 도구의 출력(2026-12-01, 결정 기록 006).**

- 넣는 것: 사람이 `casestrata tool CASE TOOL STREAM`으로 요청한 원본 스트림 하나다. `hayabusa`와 `evtxecmd`는 EVTX, `mftecmd`는 `$MFT`, `plaso`는 어느 원본이든 받는다. 엔진은 사람이 경로를 정해 둔 프로그램을 그 스트림의 사본에 돌린다.
- 적재: 출력 파일이 입력 스트림을 부모로 하는 `tool_output` 스트림이 되고 위 표의 파서(`hayabusa_csv`, `ezt_csv`, `plaso_json`)가 읽는다. 파서가 알아보지 못한 출력에는 `tool_output_unrecognised` 경고가 붙는다. 도구가 실패했거나 출력이 없으면 스트림은 없고 실행 기록만 남는다.
- 가공: 위 표와 같다(`tool_detection`, `tool_timeline`, EZ 도구별 종류). 시각은 `assumed`를 넘지 못한다.
- 활용: 검색, 타임라인, 리드. 부재 판정에는 "있음"만 준다. 로그 단위는 `scope='tool'`, `coverage_basis='none'`이다.
- 해석: 도구가 원본을 읽고 고른 것이다. 출력에 없다는 것은 원본에 없다는 뜻이 아니다. 어느 도구의 어느 판이 어떤 인자로 무엇을 읽었는지는 `external_tool_runs`에 남는다. 네 도구를 실제로 돌려 확인하지는 않았다.

### 3.12 수집 도구 기록 (F13)

| 넣는 것 | 적재 · 이벤트 종류 · 시각 | 활용 | 해석 기준 |
|---|---|---|---|
| KAPE `<시각>_CopyLog.csv` ◆ | `kape_log` → 복사한 파일마다 `file_collected`(`presence`: 원래 경로, 크기, SHA-1, 대상 경로) · 복사 시각 `collected`, 원래 시각 `created`·`modified`·`accessed`(UTC) | 추가 수집 요청: 기록한 크기와 넣은 파일 크기가 다르면 `collected_file_changed`, 기록에는 있는데 수집본에 없으면 `collected_file_missing`(KAPE 폴더 배치일 때만) | 원래 시각은 수집 순간 파일 시스템의 시각이라 $MFT가 없을 때 파일 시각의 근거가 된다. SHA-1 대조는 스풀이 SHA-256만 계산해서 아직 못 한다(F17) |
| KAPE `<시각>_SkipLog.csv` ◆ | `file_not_collected`(`collection_state`: 경로, 이유) | 추가 수집 요청 `collection_failed` | 그 파일이 있었지만 못 가져왔다는 뜻이다. 없었다는 뜻이 아니다 |
| KAPE `<시각>_ConsoleLog.txt` ◆ | 명령 줄 `collection_recorded`(대상 목록) · 파일 이름의 시각 `collected` | 검색만. 수집 도구가 쓴 기록이다 | KAPE 판과 쓴 대상. 이름의 시각은 KAPE를 돌린 PC의 현지 시각이다 |
| Velociraptor `client_info.json` ◆ | `velociraptor_meta` → `collector_host`(`collection_state`: 호스트 이름, OS, 클라이언트 ID). 이벤트의 호스트가 이 이름이다 | 호스트 귀속: 호스트가 없는 같은 루트의 스트림이 이 호스트를 따른다 | 수집 도구가 적은 이름이다 |
| Velociraptor `collection_context.json` ◆ · `uploads.json` ◆ · `log.json` ◆ · `requests.json` ◆ | `collection_recorded`(시작 시각, 아티팩트 목록), 업로드마다 `file_collected`, 오류 줄 `collection_error`, 질의는 종류 없이 | 추가 수집 요청 `collection_failed`(오류) | 다른 도구의 `log.json`과 헷갈리지 않게 Velociraptor 모양(`_ts`, `client_time`)일 때만 읽는다 |
| UAC `uac.log` ◆ | `uac_log` → 시작 줄 `collection_recorded`(UAC 판), Hostname 줄 `collector_host`, ERROR·WARNING 줄 `collection_error`, 설정 줄(Profile 등)은 종류 없이 · 줄 시각(오프셋 포함) | 호스트 귀속, 추가 수집 요청 `collection_failed` | 실패한 명령은 그 라이브 응답이 비었거나 모자란 이유다 |
| UAC `hash_executables/*.md5`·`*.sha1` ◆ | `hash_list` → `file_hashed`(`presence`: 경로, md5·sha1) · 출력 이름의 수집 시각 `collected` | 교차 조회(해시·경로) | 수집 순간 그 실행 파일이 있었다. 실행했다는 뜻이 아니다 |

### 3.13 표에 없던 출처 (F15)

공개 문서의 예시로 만들었고 실제 내보내기 표본으로 확인하지 않았다. 표본을 받으면 골든을 다시 만든다.

| 넣는 것 | 적재 · 이벤트 종류 | 활용 | 해석 기준 |
|---|---|---|---|
| GCP Cloud Audit Logs ◆ | `gcp_audit`(원본): 프로젝트가 호스트, 로그(activity, data_access)가 채널, methodName이 코드 → `iam_policy_changed`, `cloud_credential_created`(서비스 계정 키), `cloud_resource_changed`, `firewall_rule_configured`, `cloud_object_read`·`deleted`, `cloud_secret_read`, `logging_stopped`(싱크 삭제·변경) | 교차 조회(계정·IP) | status.code가 0이 아니면 실패다. Data Access 로그는 켜야 남는다 |
| Google Workspace 감사 ◆ | `gworkspace`: login_success·failure `logon`, suspicious_login 등 `security_alert`, 관리자 권한 `iam_policy_changed`, 암호·2단계 `account_changed`, Drive 내려받기 `cloud_object_read`, 공유 변경 `cloud_storage_policy_changed`, 메일 전달 `mail_rule_changed` | 교차 조회(계정·IP) | 한 활동에 이벤트가 여럿이면 첫 이벤트로 종류를 정하고 나머지는 이름으로 둔다 |
| Okta System Log ◆ | `okta`: 세션 시작·SSO·MFA `logon`, 세션 끝 `logoff`, 잠금·MFA 해제·암호 재설정 `account_changed`, 그룹 추가, 관리자 권한, API 토큰, 정책 변경 `identity_policy_changed`, 위협 `security_alert`, 대리 로그인 `user_switched` | 교차 조회(계정·IP) | outcome.result가 SUCCESS·ALLOW면 성공 |
| GuardDuty 결과 ◆ | `guardduty` → `security_alert`(`detection`: 유형, 심각도, 자원, 원격 IP). EventBridge로 감싼 것도 읽는다 | 교차 조회(IP·인스턴스) | 다른 서비스의 판단이다. 근거는 CloudTrail·VPC 흐름에서 찾는다 |
| Azure NSG 흐름 ◆ · VPC Flow Logs ◆ · NetFlow(nfdump CSV) ◆ | `azure_nsg_flow`(튜플마다 레코드), `vpc_flow`(기본 형식이나 머리줄의 필드), `nfdump_csv` → `network_flow`(`network`: 주소, 포트, 프로토콜, 허용·거부, 바이트) | 횡이동, 교차 조회(IP) | 흐름은 연결이 있었다는 것만 말한다. 거부는 실패다 |
| S3 서버 접근 ◆ · ELB·ALB 접근 ◆ · CloudFront(W3C) ◆ | `s3_access`(GET·PUT·DELETE OBJECT, 정책 변경), `elb_access` → `web_request`, CloudFront는 기존 `w3c` | 교차 조회(IP) | S3 접근 로그는 최선 노력 전달이라 빠질 수 있다 |
| FortiGate ◆ · PAN-OS(GlobalProtect 포함) ◆ · Cisco ASA ◆ · Check Point ◆ | `fortigate`·`panos`·`cisco_asa`·`checkpoint` → 통신·차단 `network_connect`, VPN `vpn_session`(`logon`), 관리 로그인 `logon`, 위협 `ids_alert`, ASA 명령 `privileged_command`(`execution`) | 횡이동, 교차 조회(계정·IP) | PAN-OS는 문서의 필드 순서로 읽는다(판이 바뀌면 뒤 필드가 늘어난다). ASA 시각에 연도가 없으면 syslog처럼 연도를 추정한다 |
| Squid 접근 로그 ◆ | `squid` → `web_request`(사용자, URL, 상태) | 교차 조회(도메인·계정) | 프록시를 지난 요청만 남는다 |
| 메일 EML ◆ · mbox ◆ | `mail_eml`·`mail_mbox` → 메시지 `mail_message`(`network`: 보낸 사람, 받는 사람, 제목, Date, Message-ID, 첫 Received의 출발 IP, X-Originating-IP), 첨부마다 `mail_attachment`(`presence`: 이름, 형식, 크기, SHA-256) | 교차 조회(해시·IP·계정) | Received 줄은 앞 서버가 거짓으로 쓸 수 있어 수신 서버가 쓴 마지막 줄이 더 믿을 만하다 |
| CrowdStrike FDR ◆ · SentinelOne Deep Visibility ◆ · Carbon Black EDR ◆ · Elastic Defend ◆ | 내보내기 프로필(`tool_output`) → 프로세스 `process_start`, 연결 `network_connect`·`network_accept`, DNS `dns_query`, 파일 `file_create`·`file_modified`·`file_deleted`, 레지스트리 `registry_set`, 로그온 `logon`, 예약 작업, DLL `image_loaded` | 이상 탐지·그래프(실행 등급), 교차 조회 | 질의로 걸러진 내보내기다. FDR은 이벤트에 컴퓨터 이름이 없으면 센서 ID(aid)가 호스트다 |
| PST·OST ✕ F19 · Zscaler NSS ✕ F19 · nfcapd 이진 ✕ F19 | | | PST는 [MS-PST] 층 전체를 읽어야 해 F19로 미뤘다(그 전엔 EML·mbox로 내보내 넣는다). NSS는 피드 열을 고객이 정한다. nfcapd는 nfdump CSV로 내보내 넣는다 |

### 3.14 디스크 이미지 (F18)

결정 22(ADR 004). 이미지는 ZIP 같은 컨테이너다. 안의 할당된 파일이 멤버 스트림이 되고(`<이미지>!p<분할>/<경로>`, 이름 있는 스트림은 `<경로>:<이름>`), 폴더 수집본과 같은 파서·매핑·기준 표·커버리지를 탄다. 이미지 스트림 자체는 `parser` `image`, 아티팩트 `archive`이고 커버리지 항목이 되지 않는다(안의 파일이 항목이 된다). 합성 이미지로만 확인했고 실제 E01·VHDX 표본으로는 아직 확인하지 않았다(공개 표본은 내려받기 허락이 필요하다).

| 넣는 것 | 적재 | 가공 · 활용 | 해석 기준 |
|---|---|---|---|
| E01 ◆ (`.E02` … `.EAA` …를 같은 폴더에) | `disk.Ewf`: 절 목록, 청크 표, zlib·Adler-32 확인. 조각 번호를 확인하고 이어 읽는다. 해시 절의 MD5를 매체 전체와 대조해 이미지 스트림 경고로 남긴다(`image_hash_verified`·`image_hash_mismatch`·`image_hash_absent`). 조각이 모자라면 `needs_segments` | 안의 파일 그대로. 조각 파일(`.E02` …)은 각자 스트림으로도 남고 기준 표 `disk_images`에 "첫 조각과 함께 읽음"으로 보인다 | MD5가 같으면 획득 뒤 이미지가 그대로다. 다르면 이미지 전체가 바뀌었거나 손상됐다는 뜻이라 그 안의 모든 증거의 증거력이 떨어진다. Ex01(EWF2)과 AFF4는 읽지 않는다 |
| VHDX ◆ · AVHDX ◆ · VHD ◆ | `disk.Vhdx`(고정·동적·차등), `disk.Vhd`(고정·동적). 차등 VHDX는 부모 위치 항목(`relative_path` 등)의 파일 이름으로 같은 폴더에서 부모를 찾아 함께 읽는다. 부분 존재 블록은 섹터 비트맵대로 자식·부모에서 섹터를 고른다. 부모가 없으면 `needs_parent`, 부모의 DataWriteGuid가 자식이 적은 값과 다르면 `parent_changed`. 차등 VHD는 읽지 않는다(`needs_parent`) | KAPE `--vhdx` 수집본: 볼륨 루트 자신에 `Windows`·`Users`가 없고, 볼륨 루트에 KAPE 기록이 있거나 드라이브 문자 폴더 안에 `Windows`·`Users`·`$MFT`가 있으면 수집 컨테이너로 보고, 볼륨 자체의 메타 파일(루트의 `$…`, `System Volume Information`)을 읽지 않는다(`collection_container`). 수집 도구 표시와 기대 항목(`collection_requests`)은 폴더와 같게 동작한다 | 컨테이너 볼륨의 `$MFT`·`$J`는 KAPE가 복사한 때의 기록이다. 그것을 증거로 읽으면 복사 시각이 사건 시각처럼 보인다. 수집한 시스템의 `$MFT`는 `C/$MFT`다. 체크포인트(`.avhdx`)는 그 시점의 디스크다. 부모도 따로 이미지로 읽히므로 두 시점의 파일이 다 원장에 있다(같은 내용은 중복으로 닫힌다) |
| VMDK ◆ | `disk.Vmdk`: monolithic sparse, streamOptimized(OVA 내보내기), `-flat.vmdk`(raw). 설명 파일과 분할 VMDK(`-s001.vmdk`)는 `separate_extents` | 안의 파일 그대로 | 설명 파일만 있으면 익스텐트를 하나로 합친 VMDK(`vmware-vdiskmanager -r`)나 flat으로 넣는다 |
| dd · img · raw ◆ · 분할 `.001` ◆ | `disk.Raw`. `.001`이면 `.002` …를 같은 폴더에서 찾아 잇는다. 분할이 이미지 끝을 넘으면 `image_short` | 안의 파일 그대로 | `.raw`·`.img`는 앞머리에 분할 표나 파일 시스템이 있을 때만 이미지다. 메모리 덤프는 이미지로 열리지 않는다(결정 24) |
| 분할 표 ◆ | MBR(확장 분할의 논리 분할 포함), GPT(512·4096 섹터). 분할 표가 없으면 볼륨 이미지 `p1` | 계보의 `p<n>` | `$MFT`·`$J`의 `fs_sources.volume`이 `p<n>`이다(드라이브 문자는 이미지가 알려 주지 않는다. SYSTEM 하이브의 MountedDevices로 맞춘다) |
| NTFS ◆ | `disk.Ntfs`: $MFT를 두 번 훑는다(이름과 부모, 그다음 파일). 런 목록이 맞지 않는 레코드는 그 파일만 `damaged_record`로 막고 나머지는 계속 읽는다. 런 목록, 상주 데이터, 속성 목록, sparse, 초기화 크기 뒤의 0, LZNT1 압축 단위, 이름 있는 스트림(ADS)을 별도 멤버로. EFS 파일은 `blocked`(`encrypted`). `$BadClus:$Bad`는 건너뛰고 `$Extend/$UsnJrnl:$J`는 앞쪽 sparse를 페이지 단위로 건너뛴다 | 볼륨의 `$MFT`·`$J`는 `mft`·`usn` 파서가 읽어 `fs_rows`·`usn_rows`가 된다(3.3). `Zone.Identifier` 같은 ADS가 스트림으로 남는다. 멤버의 마지막 쓰기 시각($SI 수정)이 연도 힌트다. 하이브 LOG1·LOG2를 같은 폴더에서 함께 넘긴다 | 디스크 이미지의 `$MFT`는 그 시스템의 것이다(수집 컨테이너와 다르다). 이름은 Win32 이름을 고르고 DOS 8.3 이름은 쓰지 않는다. 부모를 잃은 항목은 `$Orphan/` 아래다 |
| ext2·3·4 ◆ | `disk.Ext4`: 익스텐트, 직접·간접 블록, 인라인 데이터. 해시 디렉터리는 선형으로 읽는다. 일반 파일만 멤버다(링크·장치 제외) | `/etc/hostname`·`/etc/timezone`이 같은 이미지의 로그에 호스트와 시간대를 준다. inode 수정 시각이 syslog 연도 힌트다 | 인라인 데이터 중 확장 속성에 넘친 부분은 읽지 않는다(그 파일은 `unreadable`) |
| 읽지 않는 것 ✕ | 암호화 볼륨(BitLocker, LUKS, ext4 암호화) `encrypted_volume`, APFS·HFS+·XFS·Btrfs·FAT·exFAT `unsupported_filesystem`. 분할 멤버 `p<n>`이 `blocked`로 남고 기준 표 `disk_image_partitions`에 보인다 | 추가 수집 요청 대상: 암호를 풀어 이미지를 다시 만들거나 그 안의 파일을 수집해 넣는다 | 비할당 영역, 삭제된 파일, 슬랙, 볼륨 섀도 사본, `$LogFile` 재생은 읽지 않는다. "이미지 안에 그 파일이 없다"는 할당된 파일 기준이다 |

실제 묶음을 넣으면: KAPE를 `--vhdx`로 돌린 수집본이 폴더 수집본과 같은 항목으로 해석된다(합성 테스트에서 이벤트가 계보 말고 같다). Windows 디스크 E01·VHD·VMDK는 기준 표의 Windows 항목(EVTX, 하이브, Prefetch, Amcache, $MFT, $J, LNK, 브라우저 등)이 경로로 잡혀 해석된다. 여전히 안 되는 것: 암호화 볼륨, APFS(macOS 이미지), XFS(RHEL 기본), FAT(EFI 분할, USB), 차등 VHD, 분할 VMDK.

### 3.11 읽지 않는 것

| 형식 | 이유 |
|---|---|
| 디스크 이미지 안의 암호화 볼륨, APFS·HFS+·XFS·Btrfs·FAT·exFAT, 비할당 영역 | 결정 22(ADR 004). 이미지 자체는 F18에서 읽는다(3.14). 이것들은 분할 멤버 `blocked`와 기준 표 `disk_image_partitions`로 보인다. 차등 VHD, VMDK 설명 파일·분할 VMDK, Ex01·AFF4도 읽지 않는다(`disk_images`) |
| 암호 ZIP, 7z, RAR | 결정 23(ADR 004): 풀지 않는다. 사람이 풀어서 다시 넣는다. 추가 수집 요청에 `locked_archive`(조치 `collect`)로 보인다. 7z·RAR은 기준 표 `locked_archives`, 암호 ZIP 멤버는 막힌 스트림(`blocked`, 사유 `encrypted`)에서 나온다 |
| 크래시 덤프(미니덤프, WER `.mdmp`·`.hdmp`) | 메모리 일부만 담아 Volatility로 볼 수 없다. WinDbg로 사람이 연다. 같은 충돌은 Application 1000·1001에 이벤트로 남는다(기준 표 `crash_dumps`) |
| 메모리 이미지, pagefile, hiberfil | 결정 24: 직접 풀지 않는다. 사람이 Volatility·MemProcFS를 돌려 결과를 넣는다. 원본이 있으면 커버리지와 추가 수집 요청에 그 조치로 보인다(F7) |
| 텍스트로 읽히는 그 밖의 파일 | 범용 텍스트 파서로 원문만(`raw_only`) |

## 4. 활용 경로의 빈틈 (2026-11-29 확인)

해석해도 도구 안에서 쓰는 곳이 좁다. 3장 "활용" 칸에 검색·타임라인만 있는 행이 그렇다.

1. **(F16에서 고침) 부재 판정 템플릿이 이벤트 로그뿐이었다.** 지금은 31개이고, 호스트 아티팩트 템플릿 19개(`policy/expectations/host_artifacts.yaml`)가 모두 `needs`로 기준 표 항목을 지목한다. 그 항목이 해석되지 않았거나 그 호스트에 수집되지 않았으면 `absent`가 아니다(F19 검수 뒤: 수집되지 않은 항목도 막는다).
2. **(F16에서 고침) 내장 규칙이 이벤트 로그·syslog·CloudTrail뿐이었다.** 지금은 23개이고 `host.yml` 15개가 자동 실행 값, 서비스, 예약 작업, PowerShell 기록 같은 호스트 아티팩트를 본다.
3. **(F0에서 고침) 이상 탐지가 실행 증거가 아닌 목록을 실행으로 셌다.** 같은 결함이 클라우드 반출 준비 순서와 관계 그래프의 `exec` 선에도 있었다. 지금은 모두 증거 등급 `execution`만 본다. 아래는 고치기 전의 기록이다. `analysis/anomaly.py`의 `detect`는 `process` 레인 이벤트를 모두 읽는다. `process_name`이 있으면 "드문 프로그램(rare_program)" 후보로 센다. ShimCache(`registry/shimcache.yaml`)와 RecentFileCache(`recentfilecache/_artifact.yaml`)는 `process` 레인이고 `process_name`을 채운다. 그래서 한 번도 실행되지 않은 파일 수백 개가 "드문 프로그램"으로 올라올 수 있다. Phase F에서 생긴 결함이다. 레인을 바꾸거나, 이상 탐지가 시각 종류 `executed`·`event`인 행만 세게 고친다.
4. **Evidence Atlas가 읽던 형식이 CaseStrata에서 빠졌다.** Evidence Atlas는 EZ Tools를 실행해 Amcache, ShimCache, BAM, UserAssist, SRUM, Jump List를 읽었다. M365 UAL, Entra, Azure 활동, UAC 라이브 응답, Volatility3, Velociraptor 결과도 읽었다. R2에서 외부 도구 실행을 뺐다(FR-01.2. 2026-12-01에 사람이 요청할 때만 돌리는 길을 다시 두었다, 결정 기록 006). 그런데 직접 파서를 같이 만들지 않았고, 재설계 때 이 표와 대조하지도 않았다. Phase F가 이 빈자리를 메운다. ◆는 메웠고 ◇는 아직이다.
5. **동반 파일은 같은 폴더에서만 찾는다.** (F17에서 ZIP은 해결: ZIP의 같은 폴더에서 찾는다. F18에서 디스크 이미지도 해결: 그 파일 시스템의 같은 폴더에서 찾는다. tar는 남았다.) ZIP·tar 안의 하이브 LOG1·LOG2와 SQLite `-wal`은 함께 읽히지 않는다.
6. **(F11에서 고침) XP 예약 작업 `.job`** 은 `job` 파서가 읽는다(기준 표 `scheduled_tasks_job`).
7. **(F10~F15에서 고침) 수집 도구가 가져오는데 기준 표에 없던 형식 60개쯤** 은 표에 넣고 해석하거나 이유를 적었다(PCA, 원격 제어 도구, 방화벽·DHCP·DNS 서버 로그, Defender, `known_hosts`, PAM, macOS, GCP·Okta·VPC 흐름, 경계 장비, EDR, 메일). 목적 검수(F19 뒤)가 아직 표에 없는 것으로 짚은 것(Chrome Bookmarks·Preferences, SQLite `-journal` 동반 파일 일부, `WebCacheV01.dat`, Windows 11 `Windows.db`, `/etc/audit` 규칙 등)은 원본 수집 목록과 대조하지 않은 추정이라 작업 기록에 남겼다.
8. **(F9·F14에서 고침) 기존 파서의 종류가 빈약했다.** auditd·syslog·journald·CloudTrail·Zeek·Suricata·Defender XDR의 종류를 F14에서 넓혔고, `setupapi`에는 `device_installed`가 있다.
9. **(F18에서 고침) KAPE VHDX 출력을 읽지 못했다.** 결정 22(ADR 004). 지금은 VHDX·VHD·VMDK·E01·raw 안의 NTFS·ext 파일을 읽는다(3.14).

1~9를 모두 Phase F 단계로 넣었다([PHASE_F_PLAN.md](PHASE_F_PLAN.md)). 1·2·3은 F16과 F0, 4는 F6~F8, 5·6은 F17과 F11, 7은 F10~F13·F15, 8은 F9·F14, 9는 F18(결정 22)이다. 기준 표의 원문만·안 읽음 24개 항목도 F11~F13에서 해석하거나, F18에서 결정하거나, 이유를 적어 남긴다.

## 5. 이 문서를 고치는 때

- 파서, 매핑, 기준 표, 템플릿, 규칙을 더하거나 바꾸면 해당 행의 다섯 칸과 구현 상태 표기를 같이 고친다.
- Phase F 단계가 끝나면 ◇를 ◆로, 커밋하면 ◆를 ●로 바꾼다.
- 4장의 빈틈을 메우면 그 항목을 지우고 3장 "활용" 칸에 옮긴다.

## 부록 A. 기준 표 항목

`casestrata/core/normalize/artifacts.yaml`의 항목 전부다. `tests/test_core_evidence_standard.py`가 이 표의 id와 기준 표의 id가 같은지 확인한다. 항목을 더하거나 지우면 이 표도 고친다. "맡은 곳"은 해석하는 파서, 그 파서를 만들 Phase F 단계(`plan`), 정하는 결정(`decision`), 이유를 적고 계속 읽지 않는 것(`kept`) 가운데 해당하는 것이다.

| id | 항목 | 상태 | 맡은 곳 |
|---|---|---|---|
| `evtx` | Windows 이벤트 로그(EVTX) | 해석 | 파서 `evtx` |
| `evt_legacy` | Windows XP·2003 이벤트 로그(EVT) | 해석 | 파서 `evt` |
| `registry_system` | SYSTEM 하이브(키, 호스트 이름, 시간대) | 해석 | 파서 `registry` |
| `registry_software` | SOFTWARE 하이브(키) | 해석 | 파서 `registry` |
| `registry_sam` | SAM 하이브(키) | 해석 | 파서 `registry` |
| `registry_security` | SECURITY 하이브(키) | 해석 | 파서 `registry` |
| `registry_default` | DEFAULT·COMPONENTS·BCD·Syscache 하이브(키) | 해석 | 파서 `registry` |
| `registry_ntuser` | NTUSER.DAT(키) | 해석 | 파서 `registry` |
| `registry_usrclass` | UsrClass.dat(키) | 해석 | 파서 `registry` |
| `registry_logs` | 하이브 트랜잭션 로그(LOG1·LOG2) | 해석 | 파서 `registry` |
| `shimcache` | ShimCache(AppCompatCache, 파일 수정 시각) | 해석 | 파서 `registry` |
| `bam` | BAM·DAM(마지막 실행 시각) | 해석 | 파서 `registry` |
| `services` | 서비스 설정(ImagePath, Start, ServiceDll) | 해석 | 파서 `registry` |
| `usb_devices` | USB·외부 저장장치(USBSTOR, Enum\USB, MountedDevices) | 해석 | 파서 `registry` |
| `shutdown_time` | 마지막 종료 시각(ShutdownTime) | 해석 | 파서 `registry` |
| `autoruns_machine` | 시스템 자동 실행(Run·RunOnce·Winlogon·IFEO·AppInit) | 해석 | 파서 `registry` |
| `task_cache` | 예약 작업 등록(TaskCache) | 해석 | 파서 `registry` |
| `network_profiles` | 네트워크 프로필(NetworkList) | 해석 | 파서 `registry` |
| `installed_programs` | 설치된 프로그램(Uninstall) | 해석 | 파서 `registry` |
| `sam_users` | 로컬 계정(SAM 사용자 F 값) | 해석 | 파서 `registry` |
| `userassist` | UserAssist(실행 횟수, 마지막 실행) | 해석 | 파서 `registry` |
| `autoruns_user` | 사용자 자동 실행(Run·RunOnce) | 해석 | 파서 `registry` |
| `mru_lists` | 최근 사용 목록(RecentDocs, RunMRU, TypedPaths, WordWheelQuery, OpenSave·LastVisited) | 해석 | 파서 `registry` |
| `shellbags` | ShellBags(폴더 열람 흔적) | 해석 | 파서 `registry` |
| `amcache` | Amcache(파일 존재, SHA-1) | 해석 | 파서 `registry` |
| `host_identity` | 호스트 정체(ComputerName, 인터페이스 IP·DHCP, Windows 판·설치일, 마지막 로그온 사용자) | 해석 | 파서 `registry` |
| `remote_access_config` | 원격 접근·자격 증명 설정(RDP 허용, WDigest, LSA 패키지, AppCertDlls, 인쇄 모니터, 공유, 방화벽 규칙) | 해석 | 파서 `registry` |
| `defender_config` | Defender 예외와 보호 끔 설정 | 해석 | 파서 `registry` |
| `autoruns_more` | 그 밖의 자동 실행(Active Setup, netsh 도우미, StartupApproved, PowerShell 실행 정책) | 해석 | 파서 `registry` |
| `execution_more` | 그 밖의 실행 흔적(MUICache, Compatibility Assistant Store, RecentApps, Sysinternals EULA) | 해석 | 파서 `registry` |
| `user_activity_more` | 그 밖의 사용자 활동(나간 RDP 대상, 네트워크 드라이브, MountPoints2, Office MRU·신뢰 문서, 사용자 COM 서버, CIDSizeMRU) | 해석 | 파서 `registry` |
| `pca` | Program Compatibility Assistant(Windows 11, PcaAppLaunchDic·PcaGeneralDb) | 해석 | 파서 `pca` |
| `windows_firewall_log` | Windows 방화벽 로그(pfirewall.log) | 해석 | 파서 `windows_firewall` |
| `dhcp_server_log` | DHCP 서버 로그(DhcpSrvLog) | 해석 | 파서 `dhcp_server` |
| `dns_server_log` | DNS 서버 디버그 로그 | 해석 | 파서 `dns_server` |
| `mssql_errorlog` | SQL Server ERRORLOG | 해석 | 파서 `mssql_errorlog` |
| `dotnet_usage` | .NET UsageLogs(처음 .NET을 적재한 프로그램) | 해석 | 파서 `dotnet_usage` |
| `exchange_tracking` | Exchange 메시지 추적 로그 | 해석 | 파서 `exchange_tracking` |
| `anydesk` | AnyDesk 기록(ad.trace, ad_svc.trace, connection_trace.txt) | 해석 | 파서 `anydesk` |
| `teamviewer` | TeamViewer 기록(Connections_incoming.txt, 로그) | 해석 | 파서 `teamviewer` |
| `remote_tools_other` | 그 밖의 원격 제어 도구 기록(ScreenConnect, Splashtop, RustDesk, Atera) | 안 읽음 | F19 |
| `windows_notifications` | Windows 알림(wpndatabase.db) | 해석 | 파서 `windows_notifications` |
| `sync_client_logs` | OneDrive·Teams 클라이언트 로그 | 안 읽음 | F19 |
| `recentfilecache` | RecentFileCache.bcf(Windows 7) | 해석 | 파서 `recentfilecache` |
| `mft` | $MFT | 해석 | 파서 `mft` |
| `usn_journal` | $UsnJrnl:$J | 해석 | 파서 `usn` |
| `ntfs_logfile` | $LogFile | 안 읽음 | F19 |
| `ntfs_other` | $Boot·$Secure·$Bitmap 등 NTFS 메타 파일 | 안 읽음 | 계속 안 읽음 |
| `ntfs_boot` | $Boot(볼륨 일련번호) | 해석 | 파서 `ntfs_boot` |
| `ntfs_meta` | $Volume·$Secure·$ObjId·$Reparse | 안 읽음 | F19 |
| `prefetch` | Prefetch | 해석 | 파서 `prefetch` |
| `lnk` | 바로 가기(LNK) | 해석 | 파서 `lnk` |
| `jumplist_automatic` | Jump List(AutomaticDestinations) | 해석 | 파서 `jumplist` |
| `jumplist_custom` | Jump List(CustomDestinations) | 해석 | 파서 `jumplist` |
| `recycle_bin_info` | 휴지통 $I(삭제 시각, 원래 경로) | 해석 | 파서 `recycle_bin` |
| `recycle_bin_data` | 휴지통 $R(삭제된 파일 자체) | 원문만 | F17 |
| `scheduled_tasks` | 예약 작업 XML(System32\Tasks) | 해석 | 파서 `task_xml` |
| `scheduled_tasks_job` | 예약 작업 .job(Windows XP·2003) | 해석 | 파서 `job` |
| `wmi_repository` | WMI 저장소(이벤트 구독) | 해석 | 파서 `wmi_repository` |
| `wmi_repository_index` | WMI 저장소 색인(INDEX.BTR, MAPPING*.MAP) | 안 읽음 | F19 |
| `powershell_history` | PowerShell 명령 기록(ConsoleHost_history.txt) | 해석 | 파서 `powershell_history` |
| `setupapi` | 장치 설치 기록(setupapi.dev.log) | 해석 | 파서 `setupapi` |
| `wer` | Windows 오류 보고(.wer) | 해석 | 파서 `wer` |
| `iis_logs` | IIS 접근 로그(W3C) | 해석 | 파서 `w3c` |
| `defender_mplog` | Defender MPLog | 해석 | 파서 `mplog` |
| `defender_detection_history` | Defender 탐지 기록(DetectionHistory) | 해석 | 파서 `defender_history` |
| `defender_quarantine` | Defender 격리 파일(Quarantine) | 안 읽음 | F19 |
| `srum` | SRUM(SRUDB.dat, 앱별 네트워크·자원 사용) | 해석 | 파서 `ese` |
| `ual` | UAL(서버 사용 기록, SUM) | 해석 | 파서 `ese` |
| `windows_search` | Windows 검색 색인(Windows.edb) | 해석 | 파서 `ese` |
| `ese_logs` | ESE 트랜잭션 로그(.jrs, edb*.log, sru*.log) | 안 읽음 | 계속 안 읽음 |
| `timeline` | Windows Timeline(ActivitiesCache.db) | 해석 | 파서 `activities_cache` |
| `rdp_bitmap_cache` | RDP 비트맵 캐시 | 안 읽음 | 계속 안 읽음 |
| `thumbcache` | 썸네일 캐시(thumbcache_*.db) | 안 읽음 | F19 |
| `etl` | ETW 추적(.etl) | 안 읽음 | 계속 안 읽음 |
| `hosts_file` | hosts 파일 | 해석 | 파서 `hosts_file` |
| `chromium_history` | Chromium 계열 방문·다운로드(Chrome, Edge, Brave, Opera) | 해석 | 파서 `chromium_history` |
| `firefox_places` | Firefox 방문·다운로드(places.sqlite) | 해석 | 파서 `firefox_places` |
| `sqlite_companions` | SQLite 동반 파일(-wal, -journal) | 해석 | 파서 `chromium_history`, `firefox_places`, `activities_cache` |
| `browser_credentials` | 브라우저 쿠키·저장된 로그인·자동 완성(Cookies, Login Data, Web Data, cookies.sqlite, formhistory.sqlite, logins.json) | 해석 | 파서 `chromium_cookies`, `chromium_logins`, `chromium_webdata`, `firefox_cookies`, `firefox_forms`, `firefox_logins` · 결정 25 |
| `browser_cache` | 브라우저 캐시(cache, cache2) | 안 읽음 | F19 |
| `safari_history` | Safari 방문 기록(History.db) | 해석 | 파서 `safari_history` |
| `syslog` | syslog·auth.log·secure·messages·ufw.log(Sysmon for Linux 포함) | 해석 | 파서 `syslog` |
| `auditd` | auditd | 해석 | 파서 `auditd` |
| `journal_file` | systemd journal(이진) | 해석 | 파서 `journal_file` |
| `journal_export` | journalctl -o json 내보내기 | 해석 | 파서 `journald` |
| `wtmp` | 로그온 기록(wtmp·btmp·utmp) | 해석 | 파서 `utmp` |
| `lastlog` | lastlog | 해석 | 파서 `lastlog` |
| `bodyfile` | UAC bodyfile(파일 시스템 시각) | 해석 | 파서 `bodyfile` |
| `live_response` | UAC 라이브 응답(명령 결과 전체) | 해석 | 파서 `uac_live` |
| `uac_log` | UAC 수집 기록(uac.log) | 해석 | 파서 `uac_log` |
| `hash_executables` | UAC 실행 파일 해시 목록(hash_executables) | 해석 | 파서 `hash_list` |
| `shell_history` | 셸 명령 기록(bash, zsh, sh) | 해석 | 파서 `shell_history` |
| `cron` | cron 작업 | 해석 | 파서 `linux_config` |
| `systemd_units` | systemd 유닛 | 해석 | 파서 `linux_config` |
| `linux_persistence` | 시작·적재 설정(rc.local, ld.so.preload, profile) | 해석 | 파서 `linux_config` |
| `ssh_keys` | SSH 허가 키(authorized_keys) | 해석 | 파서 `linux_config` |
| `sudoers` | sudoers | 해석 | 파서 `linux_config` |
| `passwd` | 계정(passwd, group, shadow) | 해석 | 파서 `linux_config` |
| `package_logs` | 패키지 설치 기록(dpkg, apt, yum, dnf) | 해석 | 파서 `package_log` |
| `docker_logs` | Docker 컨테이너 로그(json-file) | 해석 | 파서 `docker_json` |
| `web_access` | 웹 서버 접근 로그(combined) | 해석 | 파서 `web_access` |
| `web_error` | 웹 서버 오류 로그(nginx, Apache) | 해석 | 파서 `web_error` |
| `linux_tz` | 시간대(/etc/timezone, /etc/localtime) | 해석 | 파서 `etc_timezone`, `tzif` |
| `linux_identity` | 호스트 이름·OS 정보(hostname, os-release) | 해석 | 파서 `linux_config` |
| `ssh_client_files` | SSH 클라이언트 기록·설정(known_hosts, ssh_config) | 해석 | 파서 `linux_config` |
| `sshd_config` | SSH 서버 설정(sshd_config) | 해석 | 파서 `linux_config` |
| `pam_config` | PAM 설정(/etc/pam.d) | 해석 | 파서 `linux_config` |
| `linux_autostart_more` | 그 밖의 자동 실행(init.d, rc*.d, XDG autostart, update-motd.d, modules-load.d, profile.d) | 해석 | 파서 `linux_config` |
| `db_shell_history` | 다른 대화형 셸 기록(python, mysql, psql, sqlite3) | 해석 | 파서 `shell_history` |
| `editor_history` | 편집기·페이저 기록(.viminfo, .lesshst) | 해석 | 파서 `editor_history` |
| `faillog` | 로그인 실패 횟수(/var/log/faillog) | 해석 | 파서 `faillog` |
| `db_server_logs` | MySQL·MariaDB·PostgreSQL 서버 로그 | 해석 | 파서 `db_server_log` |
| `container_logs` | Kubernetes 컨테이너 로그(/var/log/pods, /var/log/containers) | 해석 | 파서 `cri_log` |
| `k8s_audit` | Kubernetes API 서버 감사 로그 | 해석 | 파서 `k8s_audit` |
| `macos_unified_log` | macOS 통합 로그 원본(tracev3, uuidtext, dsc) | 안 읽음 | F19 |
| `macos_unified_log_export` | macOS 통합 로그 내보내기(log show ndjson·json, unifiedlog_iterator) | 해석 | 파서 `macos_unified_log_json` |
| `macos_launchd` | macOS 자동 실행(LaunchAgents, LaunchDaemons) | 해석 | 파서 `launchd_plist` |
| `macos_fsevents` | macOS FSEvents(.fseventsd) | 해석 | 파서 `macos_fsevents` |
| `macos_plist_other` | macOS 설정 plist(로그인 항목·최근 항목·Wi-Fi·로그인 화면·Finder·블루투스·방화벽 포함) | 해석 | 파서 `macos_plist` |
| `macos_btm` | macOS 백그라운드 항목(backgrounditems.btm, BackgroundItems-v*.btm) | 해석 | 파서 `macos_plist` |
| `macos_knowledgec` | macOS KnowledgeC.db(앱 사용) | 해석 | 파서 `macos_knowledgec` |
| `macos_quarantine` | macOS 내려받은 파일 기록(QuarantineEventsV2) | 해석 | 파서 `macos_quarantine` |
| `macos_tcc` | macOS 개인정보 권한(TCC.db) | 해석 | 파서 `macos_tcc` |
| `macos_install_history` | macOS 설치 기록(InstallHistory.plist) | 해석 | 파서 `macos_install_history` |
| `macos_install_log` | macOS 설치 로그(install.log) | 해석 | 파서 `macos_install_log` |
| `pcap` | 패킷 캡처(pcap, pcapng) | 해석 | 파서 `pcap` |
| `zeek` | Zeek 로그 | 해석 | 파서 `zeek` |
| `suricata` | Suricata EVE | 해석 | 파서 `suricata` |
| `cloudtrail` | AWS CloudTrail | 해석 | 파서 `cloudtrail` |
| `m365_ual` | M365 통합 감사 로그 | 해석 | 파서 `m365_ual`, `m365_ual_csv` |
| `entra_logs` | Entra 로그인·감사 로그 | 해석 | 파서 `entra` |
| `azure_activity` | Azure 활동 로그 | 해석 | 파서 `azure_activity` |
| `pe_files` | 실행 파일(PE) | 해석 | 파서 `pe` |
| `velociraptor_results` | Velociraptor 결과(results/*.json) | 해석 | 파서 `velociraptor` |
| `velociraptor_meta` | Velociraptor 수집 정보(client_info, collection_context, uploads, log, requests) | 해석 | 파서 `velociraptor_meta` |
| `kape_logs` | KAPE 수집 기록(CopyLog, SkipLog, ConsoleLog) | 해석 | 파서 `kape_log` |
| `tool_output` | 도구 산출물(Hayabusa, Plaso, EZ Tools, Volatility, MemProcFS) | 해석 | 파서 `hayabusa_csv`, `hayabusa_json`, `plaso_csv`, `plaso_json`, `ezt_csv`, `volatility`, `memprocfs` |
| `edr_exports` | EDR·SIEM 내보내기(ECS, NXLog, Defender XDR, CrowdStrike, SentinelOne, Carbon Black, Elastic Defend) | 해석 | 파서 `export:ecs_winlog`, `export:nxlog_winlog`, `export:mde_logon`, `export:mde_network`, `export:mde_process`, `export:mde_file`, `export:mde_registry`, `export:mde_imageload`, `export:mde_events`, `export:mde_alert_info`, `export:mde_alert_evidence`, `export:crowdstrike_fdr`, `export:sentinelone_dv`, `export:sentinelone_dv_csv`, `export:carbonblack_edr`, `export:elastic_endpoint` |
| `gcp_audit` | GCP Cloud Audit Logs | 해석 | 파서 `gcp_audit` |
| `gworkspace` | Google Workspace 감사(Admin SDK Reports) | 해석 | 파서 `gworkspace` |
| `okta` | Okta System Log | 해석 | 파서 `okta` |
| `guardduty` | AWS GuardDuty 결과 | 해석 | 파서 `guardduty` |
| `azure_nsg_flow` | Azure NSG 흐름 로그 | 해석 | 파서 `azure_nsg_flow` |
| `vpc_flow` | AWS VPC Flow Logs | 해석 | 파서 `vpc_flow` |
| `s3_access` | S3 서버 접근 로그 | 해석 | 파서 `s3_access` |
| `elb_access` | ELB·ALB 접근 로그 | 해석 | 파서 `elb_access` |
| `fortigate` | FortiGate 로그 | 해석 | 파서 `fortigate` |
| `panos` | Palo Alto PAN-OS 로그(GlobalProtect 포함) | 해석 | 파서 `panos` |
| `cisco_asa` | Cisco ASA 로그 | 해석 | 파서 `cisco_asa` |
| `checkpoint` | Check Point 로그(Log Exporter) | 해석 | 파서 `checkpoint` |
| `squid` | Squid 접근 로그 | 해석 | 파서 `squid` |
| `netflow` | NetFlow·IPFIX(nfdump CSV) | 해석 | 파서 `nfdump_csv` |
| `mail_files` | 메일 파일(EML, mbox) | 해석 | 파서 `mail_eml`, `mail_mbox` |
| `cloudfront_logs` | CloudFront 접근 로그(W3C) | 해석 | 파서 `w3c` |
| `mail_pst` | Outlook PST·OST | 안 읽음 | F19 |
| `zscaler_nss` | Zscaler NSS 로그 | 안 읽음 | F19 |
| `netflow_binary` | NetFlow·IPFIX 이진 수집 파일(nfcapd) | 안 읽음 | F19 |
| `disk_images` | 디스크 이미지 중 열리지 않은 것과 분할 조각 | 안 읽음 | 결정 22 |
| `disk_image_partitions` | 디스크 이미지의 읽지 않은 파티션 | 안 읽음 | 결정 22 |
| `locked_archives` | 7z·RAR 아카이브 | 안 읽음 | 결정 23 |
| `crash_dumps` | 크래시 덤프(미니덤프, WER 덤프) | 안 읽음 | 계속 안 읽음 |
| `memory_images` | 메모리 이미지와 페이지 파일 | 안 읽음 | F7 · 결정 24 |
