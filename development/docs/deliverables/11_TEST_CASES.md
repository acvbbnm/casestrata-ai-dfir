# 테스트 케이스와 QA 시트

| 항목 | 내용 |
|---|---|
| 문서 ID | DOC-11 |
| 작성일 | 2026-11-29 |
| 대상 | 커밋 `920a251`(Phase E)과 그 뒤 실데이터 QA 반영분 |
| 환경 | Windows 11 Pro x64, CPython 3.13, SQLite 내장판, ego lite 브라우저(1440×900) |
| 관련 문서 | DOC-02 요구사항(REQ), DOC-05 기능명세서(FUNC) |

## 1. 검증 방식

| 구분 | 방법 | 범위 | 결과 |
|---|---|---|---|
| 자동 회귀 | `pytest` 전체(합성 데이터와 픽스처) | 테스트 2,261개 | 2,257 통과, 4 건너뜀(플랫폼 조건) |
| 실데이터 QA 1 | alpha-ctf 수집본으로 적재부터 봉인·반출까지 | 실데이터 TC 34개 | 통과 33, 부분 1 |
| 실데이터 QA 2 | APT29 Day1 공개 데이터셋(호스트 4대, 이벤트 196,546건)을 MCP만으로 수사, 수사 화면 재설계 확인 | 실데이터 TC 18개 | 통과 18 |
| 실데이터 QA 3 | flaws.cloud CloudTrail(이벤트 1,939,207건) 적재 규모 | 실데이터 TC 4개 | 통과 3, 미달 1(저장 크기) |
| 독립 검수 | 별도 컨텍스트의 `reviewer`가 변경을 읽기 전용으로 검수 | QA 반영 변경, 연도 처리 재설계 | QA 반영: 1회차 확인 3건 수정, 2회차 해소 확인. 연도 처리: 1회차 확인 6건 수정, 2회차에서 6건 해소 확인과 새 문제 3건. 새 문제는 고친 뒤 테스트로 확인했다(검수는 2회차까지만 한다) |

실데이터 QA의 진행:

- 사건 규칙에 따라 원본(`original/`)은 CaseStrata의 등록·적재와 MCP 도구로만 읽었다. 원본 파일을 직접 열지 않았다.
- AI 역할은 MCP stdio 클라이언트가 했다(`casestrata mcp CASE --no-viewer`, JSON-RPC 한 줄씩). 이 문서를 만든 Claude 세션이 그 클라이언트로 도구를 불러 실제로 수사했다.
- 분석가 역할은 뷰어 HTTP API(화면이 보내는 것과 같은 요청)와 ego lite 브라우저 화면으로 했다. 승인 암호구는 이 QA 사건 전용 값을 썼다.
- 사건 폴더: alpha-ctf QA 사건(사건 ID `bd2153fb…a6`).
- QA에서 찾은 문제는 고친 뒤 같은 데이터로 다시 시험했다. 표에는 다시 시험한 결과를 적었다.

원본 구성(13MB, 파일 59개):

| 폴더 | 내용 | 스트림 |
|---|---|---|
| `01-windows-sysmon` | Sysmon EVTX 1개(1.1MB) | 1 |
| `02-network-mta` | 트래픽 분석 연습 PCAP 1개(7.7MB) | 1 |
| `03-aws-cloudtrail` | CloudTrail JSON 55개(Stratus Red Team 실행 기록) | 55 |
| `04-linux-ssh` | Linux syslog 1개(연도 없는 시각) | 1 |

## 2. 실데이터 테스트 케이스 (alpha-ctf)

| TC ID | 요구사항·기능 | 절차 | 기대 결과 | 실제 결과 | 판정 |
|---|---|---|---|---|---|
| RT-01 | REQ-001 · FUNC-001 | `casestrata init`으로 QA 사건 생성(암호구는 표준 입력) | 사건 ID 한 줄, 종료 코드 0 | `bd2153fb1dc644e2a332823f06af12a6`, 0 | 통과 |
| RT-02 | REQ-002 · FUNC-002 | `root add … original --label alpha`(서명) 뒤 엔진 1회 | 등록 작업 `finished` | `register_root finished` | 통과 |
| RT-03 | REQ-004~008 · FUNC-005 | `ingest alpha` 뒤 엔진 1회 | 모든 스트림이 끝까지 읽힌다 | 스트림 58개 모두 `completed`, 이벤트 6,052건. 사건 생성부터 적재 끝까지 38초 | 통과 |
| RT-04 | REQ-004, REQ-052 | 적재 전후 원본 목록(이름·크기·수정 시각) 비교 | 같다. 새 파일 0개 | 63개 항목 모두 같다 | 통과 |
| RT-05 | REQ-016 · FUNC-005 | 같은 루트를 다시 적재 | 다시 파싱하지 않고 ID·건수가 같다 | 0.66초, 이벤트 6,052건, 그래프 73·70 그대로 | 통과 |
| RT-06 | REQ-023 · FUNC-010 | 적재 결과의 그래프 요약 | 개체·관계가 생긴다 | 개체 73, 관계 70, 훑은 이벤트 6,052 | 통과 |
| RT-07 | REQ-054 | MCP 도구 호출 시간 측정 | 1.5초 이하 | 1~151ms(가장 느린 것은 `triage_brief` 151ms) | 통과 |
| RT-08 | REQ-024, 026, 027, 032, 033 · FUNC-020~026 | AI가 MCP로 수사(가설 5, 체인 3, 공격자 제안 3) | 지도에 점·선·관측 지점·공격자별 띠 | 점 22(증거 14, 가설 5, 개체 3), 선 19, 관측 지점 6, 띠 3(단계 4·5·2) | 통과 |
| RT-09 | REQ-026 · FUNC-022 | `from`·`because`를 단 호출 | 탐색 선이 생긴다 | 탐색 선 8개 | 통과 |
| RT-10 | REQ-029 · FUNC-046 | 22건 질의를 한 번에 요청 | 예산에 맞춰 줄이고 다음 쪽을 알린다 | 10건 반환, `has_more: true` | 통과 |
| RT-11 | REQ-003 · FUNC-003 | AI가 `//fileserver/share/evidence` 제안 | 서명 전 거부, 작업 없음 | `E_INVALID_PARAMS`, 작업 생성 안 됨 | 통과 |
| RT-12 | REQ-003 · FUNC-004 · POP-05 | AI가 로컬 폴더 제안 → 화면의 확인 창에서 거절(이유) | 창이 뜨고 거절하면 `cancelled` | 머리글 폴링으로 창이 떴고 "거절했습니다", 작업 `cancelled` | 통과 |
| RT-13 | REQ-034 · FUNC-029 | 단계 6개, 연결 3개, 가설 1개, 공격자 1명 채택 | 모두 서명된다 | 모두 200 | 통과 |
| RT-14 | REQ-046 · FUNC-029 | 판정 창을 연 뒤 AI가 가설 본문을 고치고 판정 | 409, 다시 읽고 판정하면 통과 | 409 `E_DIGEST_MISMATCH`(`refresh: true`), 재판정 200 | 통과 |
| RT-15 | REQ-013, 036 · FUNC-008 · POP-08 | 시간대 미정 점의 호스트 `combo`에 UTC 지정 | 점이 시간축으로 옮겨 간다 | 시간대만 주면 "2026-07-10 … (추정 · 원본에 연도 없음, 파일 날짜로 추정)"으로 남는다. 연도 2005를 함께 주면 이벤트 1,992건이 2005년으로 옮겨 가고 `user_override`·`derived`가 된다. 엔진 0.4초 | 통과 |
| RT-16 | REQ-043 · FUNC-035, 036 | AI 의견 4건 → 1건 반영, 3건 한 번에 무시 | 열린 의견 0, 처리 기록 2행 | 열린 의견 0, 무시 3건이 서명 1행 | 통과 |
| RT-17 | REQ-049 · FUNC-038 | 봉인 미리보기와 봉인 | stale 0이면 봉인 | stale 0, 봉인 200. 기록: 점 8, 선 3, 공격자 1, 근거 6 | 통과 |
| RT-18 | REQ-050 · FUNC-039 | 봉인본 DOCX 받기 | 첫 쪽에 봉인 번호·승인 ID·해시, 킬체인 표 | 3,247바이트. 봉인 번호 17, 승인 ID, 스냅숏 해시, 공격자별 킬체인, 영향 범위. Word·한글에서 열기는 미확인 | 부분 |
| RT-19 | REQ-050, 051 · FUNC-039 | 봉인본 CSV 3종 받기 | 첫 줄 스냅숏 해시, 수식 주입 차단 | 타임라인 1,225B, IOC 102B, 영향 범위 965B. 첫 줄 해시 확인. 채택하지 않은 공격자는 DOCX와 같이 "공격자 미구분"으로 찍힌다 | 통과 |
| RT-20 | REQ-049 · FUNC-031 | 봉인 뒤 단계 채택 철회 | 봉인이 stale | 보고서 봉인(17번) `stale`, 나머지 18행 `valid` | 통과 |
| RT-21 | REQ-045 · FUNC-043 | `verify-seals` | 위조 0, 머리 출력 | 위조 0, 머리 `19:007a5c…a334`, 종료 코드 0 | 통과 |
| RT-22 | REQ-051 · FUNC-044 | `export` 뒤 `verify-export`, 1바이트 바꾼 사본 검증 | 원본 통과, 사본은 해시 불일치와 종료 코드 3 | 원본 통과(0). 사본 "해시가 다릅니다: analysis.sqlite"(재시험 문구), 종료 코드 3 | 통과 |
| RT-23 | REQ-051 · FUNC-044 | 없는 폴더로 `export` | 에러 코드와 한 줄 메시지 | `E_NOT_FOUND: 반출 폴더가 없습니다. 폴더를 먼저 만드세요` 한 줄, 종료 코드 1, 파일 생기지 않음 | 통과 |
| RT-24 | REQ-056 | 화면 11개(Light)와 지도(Dark)를 브라우저로 열기 | 모두 그려진다 | 모두 그려졌다(DOC-06의 캡처). 콘솔 오류는 이번에 세지 않았다 | 통과 |
| RT-25 | REQ-032 · POP-03 | 지도의 AWS 점 고르기 | 판단·시각·호스트·참조·공격자·AI가 지나간 길 | 모두 보인다(2023-07-10 11:57:22Z, exact) | 통과 |
| RT-26 | REQ-029 | MCP 응답의 한국어 요약 전송 | UTF-8 클라이언트에서 깨지지 않는다 | JSON이 ASCII 이스케이프로 나가 깨지지 않는다 | 통과 |
| RT-27 | REQ-031 · FUNC-025 | AI가 근거 점 2개를 강조 | 공유 시야의 AI 칸에 저장 | `suggested: true`. 지도 위 강조 표시는 눈으로 확인하지 않았다 | 통과 |
| RT-28 | REQ-005 · FUNC-005 | combo 호스트의 `pam_unix` 인증 실패 줄 적재 | 실패로 읽고 출발 주소를 뽑는다 | `pam_auth_failure` 490건이 `failure`. 출발 IP 300건(최다 `150.183.249.110` 80회), 나머지 190건은 호스트 이름. `sshd(pam_unix)` 나머지 188줄은 `check pass` 116, 세션 열기·닫기 각 36 | 통과 |
| RT-29 | REQ-032 · SCR-01 | 사건 기간이 2018~2026년인 지도를 처음 열기 | 전체가 화면에 맞고 글자가 읽힌다 | "전체 맞춤"이 켜진 채 배율 약 0.69로 열리고, 글자는 `--k` 1.233배로 키워 약 14px로 보인다. 공격자 이름은 띠 위 한 줄에 잘리지 않고 나온다 | 통과 |
| RT-30 | REQ-056 · SCR-01 | 지도를 접근성 트리로 읽기 | 점 단추가 하나씩 읽힌다 | 지도는 `role="group"`, 점마다 "증거 … (AI 근거)" 같은 이름의 단추. Tab·Enter로 패널이 열린다 | 통과 |
| RT-31 | REQ-034 · POP-02 | 채택 판정 창 열기 | 대상 항목 이름이 한국어 | "대상 · 판 · 구성원 · 지금 상태 · 인용"으로 나온다 | 통과 |
| RT-32 | REQ-027 · POP-10 | 채택한 공격자 이름을 "Windows WMI 실행자(사내 PC)", 색을 6번으로 바꾸기 | 바뀌고 채택은 그대로 | 이름·색이 지도와 띠에 바로 반영되고, 채택 상태 `valid` 유지 | 통과 |
| RT-33 | REQ-043 · SCR-02 | 한 번에 무시한 의견 3건의 처리를 이유를 적어 철회 | 의견 3건이 다시 열린다 | 열린 의견 0/4 → 3/4. 이유를 적지 않으면 철회되지 않는다 | 통과 |
| RT-34 | REQ-056 | 화면에서 잘못된 필터로 조회 | 한국어 문장과 코드 | "모르는 필터 필드입니다 (E_INVALID_PARAMS)". 응답에 쓸 수 있는 필드 목록이 함께 온다 | 통과 |

AI가 찾은 공격 흐름(검증한 사실 관계):

| 공격자(제안) | 흐름 | 주요 근거 |
|---|---|---|
| AWS 공격자(192.168.10.20) | EC2 역할(steal-credentials) 임시 자격 증명을 인스턴스 주소(3.225.16.109)가 아닌 192.168.10.20에서 사용 → 인스턴스 목록 조회 → `bert-jan`이 CloudTrail 삭제·로깅 중지 | `ev:bc75b548…`, `ev:0517517a…`, `ev:94dfa15f…`, `ev:431f4ebc…` |
| Windows WMI 실행자 | Outlook이 유사 도메인(contozo.com) 조회 → WmiPrvSE가 cmd를 세 번 띄워 whoami, PowerShell, shutdown 실행 | `ev:a46b79ee…`, `ev:70e1401d…`, `ev:885021af…`, `ev:64595c88…`, `ev:1f54e05b…` |
| PCAP 감염 호스트 | 10.22.15.119가 95.181.198.116:80 접속 뒤 tmencedfur.com(95.181.198.115:443)에 반복 접속 | `ev:c5f47bca…`, `ev:dada2c2d…` |
| (미구분) | combo 호스트의 ftpd 916건, `pam_unix` 인증 실패 490건(출발 IP 300건, 최다 `150.183.249.110` 80회) | `ev:37bd47fe…` |

접은 가설: AI는 "sethc.exe로 스티키 키 백도어를 심었다"는 가설을 기각했다. 부모 프로세스가 winlogon에서 AtBroker로 이어지는 정상 접근성 경로였고 파일 교체 기록이 없었다. 이 가설은 지도에 끊긴 길로 남는다.

## 3. 실데이터 테스트 케이스 (APT29 Day1, MCP만 쓴 수사)

alpha-ctf는 이벤트가 6,052건이라 지도와 분석이 작은 사건에서만 확인됐다. 그래서 공개 데이터셋 하나를 더 받아 같은 절차를 밟았다.

- 데이터: OTRF Security-Datasets의 `apt29_evals_day1_manual` 호스트 로그(NXLog JSON 한 줄씩, 385MB)와 같은 실험의 PCAP(`NASHUA.pcap`). 받은 PCAP의 SHA-1은 데이터셋이 밝힌 값과 같다.
- 사건 폴더: `C:\dev\cases\apt29-day1\work\case-blind`. 원본은 `original/`에 두고 읽기만 했다.
- 수사: 이 문서를 만든 세션의 맥락을 받지 않은 별도 AI 세션(서브에이전트)이 MCP 도구만으로 수사했다. 원본 파일, 다른 사건, 웹 검색은 쓰지 않았다. 다음 단서는 앞 도구 결과에 나온 값에서만 골랐다. 판정·채택·봉인은 하지 않았다.
- 한계: 서브에이전트도 같은 모델이라 MITRE APT29 평가 시나리오를 학습으로 알고 있을 수 있다. 그래서 이 수사를 "사전 지식 없는 수사"라고 하지 않는다. 확인할 수 있는 것은 모든 주장에 사건 안의 인용 키(`ev:`)가 붙어 있다는 점이다.
- 규칙 위반 기록: 서브에이전트는 필터와 기대 증거의 매개변수 이름을 알아내려고 CaseStrata 소스(증거가 아님)를 읽었다. 이 문제는 RT-A09·RT-A10에서 오류 응답을 고쳐 없앴다.

| TC ID | 요구사항·기능 | 절차 | 기대 결과 | 실제 결과 | 판정 |
|---|---|---|---|---|---|
| RT-A01 | REQ-004~008 · FUNC-005 | NXLog JSON과 PCAP 적재 | 모든 스트림을 끝까지 읽는다 | 이벤트 196,546건, 호스트 4대(scranton, nashua, newyork, utica), PCAP 흐름 465건. 사건 생성부터 적재 끝까지 21~27초 | 통과 |
| RT-A02 | REQ-010 · FUNC-005 | NXLog 내보내기 프로필 자동 선택 | EVTX 매핑을 그대로 쓴다 | `export:nxlog_winlog`로 읽혔다. Sysmon 이벤트(73%)는 `UtcTime`, 나머지는 수집 서버가 받은 시각(`@timestamp`, 최대 84초 늦음)을 쓰고 신뢰도 `assumed` | 통과 |
| RT-A03 | REQ-024~027 · FUNC-020~026 | MCP만 쓴 AI 수사 | 가설·인용·킬체인·공격자 제안이 지도에 남는다 | 도구 호출 약 228회. 가설 11(지지 6, 기각 4, 판단 보류 1), 기대 증거 15, 인용 42, 공백 6, 킬체인 2(단계 13·9), 공격자 제안 2. 지도에 점 101, 선 179 | 통과 |
| RT-A04 | REQ-032 · SCR-01 | 점 101개 지도를 처음 열기 | 점 이름이 겹치지 않는다 | 이웃 점의 이름이 두 높이로 엇갈려 나온다(그림은 DOC-06 SCR-01) | 통과 |
| RT-A05 | REQ-023 · FUNC-012 | `triage_brief`의 횡이동 항목 | 출발지가 기록과 맞는다 | 172.18.39.2발 RDP가 `172.18.39.2 -> scranton`(주소). 컴퓨터 계정 대상(`scranton$`)은 자기 자신이라 빠진다 | 통과 |
| RT-A06 | REQ-017 · FUNC-012 | `triage_brief`의 메모와 이상 징후 | 건수가 서로 맞고 시각이 있다 | 이상 징후는 20건만 넣고 "anomalies_top 20/50"을 적는다. 하위 분석의 메모에는 `from`이 붙는다. 이상 징후 항목에 처음·마지막 시각이 있다 | 통과 |
| RT-A07 | REQ-017 · FUNC-012 | `cross_reference`로 192.168.0.5 조회 | 건수 차이가 설명된다 | 스캔 3건 + 본문 언급 3건 = 6건, 메모 `text_mentions` 3 | 통과 |
| RT-A08 | REQ-025 · FUNC-016 | 확장자 없이 `process: "sdclt"`로 기대 증거 검사 | `sdclt.exe`와 같은 결과 | 둘 다 `present`, 3건 | 통과 |
| RT-A09 | REQ-025 · FUNC-016 | 템플릿이 안내하는 `window`로 기간 주기 | 받아들인다. 모르는 매개변수에는 허용 목록 | `window: {from_us, to_us}`를 받는다. 틀린 이름에는 `allowed` 목록이 온다 | 통과 |
| RT-A10 | REQ-017, 056 | 잘못된 필터 필드, 다른 필터의 커서 | 한국어 문장과 허용 목록 | "모르는 필터 필드입니다"와 `allowed`. 커서 오류도 "다른 필터의 커서입니다. 같은 필터로 이어 읽으세요" | 통과 |
| RT-A11 | REQ-014, 017 · FUNC-011 | scranton Security의 1100(로그 서비스 종료) 공백 | 재부팅과 로그 중단을 구분한다 | 1.1초 뒤 4608(Windows 시작)이 있어 `logging_stopped:restart`. 공백 목록에 재시작 근거 `ev:` 인용 | 통과 |
| RT-A12 | REQ-017 · SCR 머리글 | 내보내기만 있는 사건의 완결성 | "완결"을 원본 범위로 한정해 말한다 | MCP `case_overview`에 `not_counted`(25단위, 불완전 1). 화면 배지는 "원본 범위 완결 · 내보내기 25단위 판정 밖(불완전 1)" | 통과 |
| RT-A13 | REQ-005 · FUNC-005 | 요약이 번호뿐이던 Windows 이벤트 | 요약과 속성이 나온다 | System 1074·6005·6006, Security 4608·4662·4702·4799, Sysmon 12에 매핑을 더했다. 예: "종료·재시작 요청 restart 요청자 dmevals\pbeesly …" | 통과 |
| RT-A14 | REQ-032, 033 · SCR-01 | 수사 화면 재설계 뒤 같은 사건의 수사 지도 열기 | 관측 지점을 뿌리로 갈래가 펼쳐지고 공격 경로가 지난다 | 점 101개가 관측 지점(172.18.39.2발 RDP 로그온)을 뿌리로 위아래로 퍼진다. 공격 경로 21토막이 가지를 따라 그려진다. 나무 밖 선은 점을 골랐을 때만 보인다 | 통과(그 뒤 시간축 재배치로 RT-A19가 대신한다) |
| RT-A15 | REQ-060 · SCR-12 | 공격 흐름 탭 열기 | 장소와 이동, 킬체인 카드, ATT&CK 표 | 장소 scranton(단계 18)과 nashua(5), 이동 scranton → nashua 1개. 트랙 2개(공격자 6단계, 미구분 17단계). ATT&CK 표 13열 중 11열에 단계. 기법 ID는 이 사건이 칸을 만들기 전에 수사돼 모두 "기법 미지정" | 통과 |
| RT-A16 | REQ-060 · SCR-01, SCR-12 | 공격 흐름에서 PsExec 카드를 고르고 수사 지도로 가기 | 두 화면에서 같은 단계가 골라져 있다 | 카드와 scranton 장소가 강조되고, 수사 지도에서 같은 점(`ev:c206029a…`)이 골라진 채 패널이 열린다 | 통과 |
| RT-A17 | REQ-056 · POP-04 | 원문 창 열기 | 닫는 단추가 하나 | 보이는 단추: 지도에 사실로 올리기, 메모 · IOC, 닫기 | 통과 |
| RT-A18 | REQ-057 | 스키마 3판 사건 두 개에 `casestrata migrate` | 4판으로 올라가고 분석 DB가 백업된다 | 세 DB 3→4, `backups\analysis.v3.sqlite` 생성. 다시 실행하면 `current` | 통과 |
| RT-A19 | REQ-032, 033 · SCR-01 | 시간축 재배치 뒤 같은 사건의 수사 지도 열기(스키마 4판 사건의 사본을 6판으로 마이그레이션해 씀) | 왼쪽에서 오른쪽으로 시간 순서, 점 이름이 겹치지 않는다 | 점 101개가 1440×900 화면에 스크롤 없이 들어온다(전체 맞춤 배율 약 0.53). 배치 함수에 같은 응답을 넣어 같은 행에서 이름이 겹친 점을 세면 0쌍이다. 앞선 기록으로 거슬러 간 선 37개(기록에서 12개, 값·시각 없는 증거에서 25개)가 점선이고, 날짜 표시 2곳(2020-04-30, 2020-05-02), 공격 경로 21토막이 왼쪽에서 오른쪽으로 이어진다 | 통과 |

AI가 찾은 공격 흐름(인용은 앞 16자리):

| 호스트 | 흐름 | 주요 근거 |
|---|---|---|
| scranton | pbeesly가 오른쪽→왼쪽 문자로 확장자를 숨긴 `cod.3aka3.scr`를 실행하고 192.168.0.5:1234에 연결했다. sdclt와 `Folder\shell\open\command`로 UAC를 우회해 고무결성 PowerShell을 띄우고 443으로 연결했다 | `ev:3cc4552087c3e71a`, `ev:f22583e9c970967a`, `ev:e61bdfea7a40e8ee` |
| scranton | sdelete로 흔적을 지우고 탐색했다. 서비스 `javamtsup`, StartUp의 `hostui.lnk`, `HKLM\SOFTWARE\Javasoft`로 지속성을 심고 인증서를 pfx로 내보냈다. 화면·클립보드·키 입력을 모아 `OfficeSupplies.7z`로 `\\192.168.0.4\webdav`에 보냈다 | `ev:fe72582663cd3d9d`, `ev:27b803a37e69b4c6`, `ev:01c90ae7394fbe77` |
| scranton → nashua | Ad-Search로 대상을 찾고 WinRM, SMB, PsExec로 `python.exe`를 실행했다. 명령줄에 pbeesly 암호가 평문으로 있다 | `ev:c206029a6c3f292a`, `ev:b61b8168103ce635` |
| nashua | python.exe가 192.168.0.4:8443에 연결하고, 문서를 `working.zip`과 암호 건 Rar로 묶은 뒤 sdelete로 지웠다. 밖으로 나갔는지는 기록이 없다 | `ev:8e66b3412dd25ac7`, `ev:8038156ed82ad819`, `ev:5ff0032237c07183` |
| scranton | 재부팅(1074 → 1100 → 6006/6005 → 4608) 뒤 172.18.39.2에서 pbeesly로 RDP 로그온하자 `hostui`가 Javasoft 값을 실행해 192.168.0.4:443에 다시 연결했다 | `ev:06a28792dc1b95c3`, `ev:3b54f671a53b02df` |

접은 가설: 로그 삭제(재부팅이었다), DC(newyork) 침해(DSC 구성 관리였다), utica 침해, 10.0.1.10발 공격(로그 수집기의 `wec$`). 판단을 보류한 것: 172.18.39.2 RDP의 주체, nashua 압축물의 유출 여부.

관찰(제품 결함 아님):

- 원본 데이터셋 자체에 확장자 위장 문자(U+202E)가 깨진 채(`â€®cod…`) 들어 있고, 일부 명령줄은 XML 엔티티(`&amp;`)가 풀리지 않은 채 들어 있다. CaseStrata는 원문을 그대로 보인다.
- NXLog는 Sysmon 12의 `EventType`(키 생성·삭제)을 자기 봉투의 `EventType`("INFO")으로 덮어써 이 데이터셋에는 생성과 삭제의 구분이 없다.
- PCAP 시각은 2020-04-30이고 같은 주소쌍의 호스트 로그보다 약 50.6시간 앞선다. 데이터셋의 성질이다. 증거끼리의 시계 차이를 자동으로 찾는 기능은 아직 없다(5장).

### 3.1 100만 건이 넘는 실데이터 (flaws.cloud CloudTrail)

Summit Route가 공개한 flaws.cloud 실습장의 CloudTrail 로그로 적재 규모를 쟀다. tar 하나(251,688,960바이트, SHA-256 `f26c2b8d…ca2a96aa`) 안에 `.json.gz` 20개가 있고, 풀면 2.39GB, 이벤트 1,939,207건이다. IP 주소는 배포 때 무작위로 바꾼 값이다. 증거 보호 규칙 때문에 측정은 내려받은 폴더를 증거 루트로 읽어 측정용 사건(`work\perf-check2`)에서 했다. 메모리는 2초마다 Python 프로세스의 작업 집합을 표본으로 읽었다.

| TC ID | 요구사항·기능 | 절차 | 기대 결과 | 실제 결과 | 판정 |
|---|---|---|---|---|---|
| RT-F01 | REQ-005, 009 · FUNC-005 | tar 안의 `.json.gz` 읽기 | 낱개 gzip을 풀어 CloudTrail로 읽는다 | 스트림 41개(tar 1, gzip 20, 멤버 20) 모두 `completed`. 계보 예: `flaws_cloudtrail_logs.tar!…/flaws_cloudtrail00.json.gz!flaws_cloudtrail00.json` | 통과 |
| RT-F02 | REQ-008, 009 | 파일 하나가 200MB 안팎인 CloudTrail 문서 적재 | 워커 메모리 안에서 끝까지 읽는다 | 첫 측정에서 13개 스트림이 `worker_died`(문서를 통째로 파싱)로 63만 9천 건만 들어왔다. 파서를 이벤트 단위 스트리밍으로 바꾼 뒤 1,939,207건이 모두 들어왔고 데이터셋 건수와 같다 | 통과 |
| RT-F03 | REQ-054 | 적재 시간과 메모리 | 초당 5,000건 이상 | 원문 압축 전 227초(초당 약 8,540건), 프로세스 합 최대 837MB(고치기 전 2,238MB). 원문 압축(zstd)을 넣은 뒤 221초, 초당 약 8,770건(zlib로는 323초) | 통과 |
| RT-F04 | REQ-054 | 증거 DB 크기 | 원문의 1.2배 이하 | 원문 압축 전: flaws 원문 2.39GB에 증거 DB 5.36GB(2.24배), APT29 Day1 원문 394MB에 662MB(1.68배). 원인은 원문을 압축하지 않은 것(설계 7.2를 미뤄 둠)이었다. 스트림별 사전 압축(zstd)을 넣은 뒤: flaws 3.08GB(1.29배, 원문 기록은 24%로 줄어 567MB), APT29 191MB(0.49배). 남은 flaws의 크기는 `events` 1.31GB(그중 `attrs` 774MB), 원문 567MB, 전문 색인 416MB, 색인과 페이지 여유분이다. EVTX 위주 사건은 목표 안이고, 속성이 큰 CloudTrail은 목표를 7% 넘는다 | 미달(근접) |

## 4. 자동 회귀 테스트 케이스

2026-11-29 전체 실행(Phase F 검수 수정 뒤): 3,156 통과, 4 건너뜀(6분 57초). 아래는 요구사항별 대표 케이스다.

| TC ID | 요구사항 | 확인하는 것 | 테스트 | 결과 |
|---|---|---|---|---|
| AT-01 | REQ-001 | 동기화 폴더의 사건은 아무것도 건드리기 전에 거부 | `test_core_ingest_lock::test_a_case_on_a_synced_folder_is_refused_before_anything_is_touched` | 통과 |
| AT-02 | REQ-002 | 사건 폴더와 겹치는 경로를 양방향으로 거부, 링크를 따라가 판단 | `test_core_overlap::test_nested_places_are_refused_in_both_directions`, `test_a_link_into_the_case_folder_is_followed` | 통과 |
| AT-03 | REQ-003 | AI 제안은 글자로만 판단하고 서명 뒤에야 폴더를 본다 | `test_core_launch::test_a_proposal_is_judged_by_its_text_and_the_folder_is_looked_at_only_after_the_signature` | 통과 |
| AT-04 | REQ-003 | 확인 한 번으로 등록과 적재, 거절하면 아무것도 등록 안 됨 | `test_core_launch::test_an_ai_proposal_takes_one_signature_to_register_and_read_the_folder`, `test_a_person_can_turn_an_ai_folder_down_and_nothing_is_registered` | 통과 |
| AT-05 | REQ-006 | 두 번째 엔진은 아무것도 하지 않는다 | `test_core_engine::test_the_second_engine_of_a_case_does_nothing` | 통과 |
| AT-06 | REQ-005, 008 | 혼합 수집본의 모든 스트림이 읽히고 실패 0 | `test_core_phase_b_gates::test_every_stream_of_the_mixed_collection_is_read_and_none_failed` | 통과 |
| AT-07 | REQ-012 | naive 시각이 UTC 열에 들어가지 않는다 | `test_core_phase_b_gates::test_no_naive_time_is_in_ts_us` | 통과 |
| AT-08 | REQ-012 | 일광절약 전환 구간의 벽시계는 1시간 불확실과 `assumed` | `test_core_timeliner::test_a_wall_clock_in_a_dst_change_is_lowered_with_an_hour_of_doubt` | 통과 |
| AT-09 | REQ-013 | 지정한 시간대가 시간대 미정 이벤트를 시간축에 올리고 세대를 올린다 | `test_core_host_tz::test_a_zone_a_person_gives_moves_the_undated_event_onto_the_time_axis` | 통과 |
| AT-10 | REQ-016 | 다른 폴더·OS에서 같은 증거는 같은 ID | `test_core_ids::test_same_evidence_from_another_folder_and_os_gets_the_same_ids` | 통과 |
| AT-11 | REQ-016 | 재정규화 뒤에도 ID가 같다 | `test_core_phase_b_gates::test_identities_are_the_same_after_renormalize` | 통과 |
| AT-12 | REQ-017 | 쪽 제한은 자르기가 아니라 다음 쪽 | `test_core_phase_c_gates::test_a_page_limit_is_paging_not_a_cut` | 통과 |
| AT-13 | REQ-017 | 시간을 넘긴 스캔은 하한값과 이어 세기 | `test_core_phase_c_gates::test_a_scan_that_runs_out_of_time_says_lower_bound_and_carries_on` | 통과 |
| AT-14 | REQ-017 | 적재 중 0건은 "없음"으로 읽히지 않는다 | `test_core_phase_c_gates::test_zero_rows_while_ingesting_never_reads_as_none` | 통과 |
| AT-15 | REQ-023 | 관계마다 근거 이벤트가 있고 다시 만들어도 같다. 로그오프·실패는 로그온이 아니다 | `test_core_graph::test_every_line_has_its_events_and_a_second_run_gives_the_same_graph` | 통과 |
| AT-16 | REQ-025 | 엔진 층 정확도: 틀린 `absent` 0, 맞는 `absent` 모두 찾음 | `test_core_phase_c_gates::test_the_engine_layer_says_no_wrong_absent_and_finds_every_right_one` | 통과 |
| AT-17 | REQ-025 | 자유 술어는 `absent`가 될 수 없다 | `test_core_expect::test_a_free_predicate_is_never_absent` | 통과 |
| AT-18 | REQ-025 | 창을 덮는 공백이 있으면 판정 불가와 그 공백 | `test_core_expect::test_a_gap_across_the_window_makes_it_unverifiable_and_names_the_gap` | 통과 |
| AT-19 | REQ-026 | 호출마다 출발 단서를 이은 탐색 단계 | `test_core_explore::test_each_call_is_a_step_that_follows_on_from_the_clue_it_started_from` | 통과 |
| AT-20 | REQ-026 | 아무것도 못 찾은 조회는 막다른 길 | `test_core_explore::test_a_look_that_finds_nothing_is_a_dead_end_and_a_made_record_never_is` | 통과 |
| AT-21 | REQ-027 | AI는 공격자를 제안·지정하지만 채택하지 못한다 | `test_core_actors::test_the_ai_proposes_and_assigns_through_mcp_but_cannot_adopt` | 통과 |
| AT-22 | REQ-027 | 구성원이 바뀌면 stale, 이름만 바뀌면 아님 | `test_core_actors::test_an_adopted_attacker_goes_stale_when_its_members_change_but_not_when_it_is_renamed` | 통과 |
| AT-23 | REQ-028 | MCP에 사람 전용 도구가 없다 | `test_core_mcp_server::test_it_has_no_tool_a_person_alone_may_use` | 통과 |
| AT-24 | REQ-028 | MCP 연결은 승인 행을 쓸 수 없다 | `test_core_approval::test_the_mcp_connection_cannot_write_an_approval` | 통과 |
| AT-25 | REQ-029 | 증거 응답에 표지, 예산에 맞춰 행을 줄인다 | `test_core_mcp_server::test_an_answer_of_evidence_is_marked_and_fits_its_budget_by_asking_for_fewer_rows` | 통과 |
| AT-26 | REQ-030 | 떠 있는 뷰어를 찾아 다시 쓰고, 다른 사건의 뷰어에는 붙지 않는다 | `test_core_launch::test_a_running_viewer_is_found_and_reused_and_the_mcp_process_has_no_key`, `test_a_state_file_left_behind_never_leads_to_another_cases_viewer` | 통과 |
| AT-27 | REQ-032, 035 | 세션이 상태 넷·순서·관측 지점을 가진 지도가 되고 버전이 바뀐다 | `test_core_map::test_a_session_becomes_a_map_with_four_states_order_and_a_star`, `test_the_viewer_gives_the_map_and_a_version_that_moves_when_the_ai_works` | 통과 |
| AT-28 | REQ-036 | 시간대 없는 점은 시간대 미정 줄로 | `test_core_map::test_a_point_without_a_zone_goes_to_the_undated_lane` | 통과 |
| AT-29 | REQ-043 | 50건을 한 번에 무시하면 서명 1행, 그 행을 지우면 드러난다 | `test_core_review_notes::test_fifty_notes_dismissed_at_once_are_one_signed_row_and_deleting_it_shows` | 통과 |
| AT-30 | REQ-043 | 의견 처리를 승인 ID로 철회 | `test_core_review_notes::test_handling_a_note_can_be_taken_back_by_naming_the_approval` | 통과 |
| AT-31 | REQ-044 | 5번 실패하면 잠기고 대기가 두 배 | `test_core_approval::test_five_failures_lock_unlocking_and_the_wait_doubles` | 통과 |
| AT-32 | REQ-045 | 키 없이 넣은 행은 위조, 중간 변경·삭제는 체인 끊김, 끝 자르기는 머리로 | `test_core_approval::test_a_row_put_in_directly_without_the_key_is_forged`, `test_a_row_changed_or_taken_out_of_the_middle_breaks_the_chain`, `test_rows_cut_off_the_end_show_against_the_head_written_down_before` | 통과 |
| AT-33 | REQ-046 | 화면과 클릭 사이 변경은 409 | `test_core_approval::test_a_change_between_the_screen_and_the_click_is_409` | 통과 |
| AT-34 | REQ-046 | 새 인용이나 바뀐 본문은 승인을 stale로 | `test_core_approval::test_a_new_citation_or_a_changed_body_makes_an_approval_stale` | 통과 |
| AT-35 | REQ-048 | "흔적 없음" 주장은 부재 검사에 근거해야 한다 | `test_core_report::test_a_no_trace_claim_must_rest_on_an_absent_check` | 통과 |
| AT-36 | REQ-049 | 봉인은 채택한 기록을 담고, 철회하면 stale. 옛 봉인은 아님 | `test_core_phase_e_report::test_the_seal_holds_the_adopted_record_and_a_revoked_adoption_makes_it_stale`, `test_a_report_sealed_before_the_record_was_part_of_the_seal_is_not_called_stale` | 통과 |
| AT-37 | REQ-050 | DOCX·CSV는 봉인본에서 나오고 봉인 정보가 찍힌다. 증거 문자열은 DOCX에서 텍스트로 남는다 | `test_core_phase_e_report::test_the_docx_and_csv_come_from_the_snapshot_with_its_seal_on_them`, `test_a_string_from_the_evidence_stays_text_in_the_docx` | 통과 |
| AT-38 | REQ-051 | CSV 셀은 수식으로 시작할 수 없다 | `test_core_report::test_csv_cells_cannot_start_a_formula` | 통과 |
| AT-39 | REQ-051 | 사건 패키지 검증, 바뀐 사본은 실패 | `test_core_phase_d_gates::test_p0_3_the_case_package_verifies_and_a_changed_copy_does_not` | 통과 |
| AT-40 | REQ-055 | 다른 Host·Origin 거부, 세션 없는 쓰기 거부, 페이지가 토큰을 주지 않음 | `test_core_viewer::test_a_host_or_origin_not_the_viewers_own_is_refused`, `test_core_viewer_human::test_no_write_without_the_session_and_the_page_hands_out_no_token` | 통과 |
| AT-41 | REQ-055, 056 | 페이지에 인라인 스크립트·스타일이 없고 문자열로 HTML을 만들지 않는다 | `test_core_ui_static::test_the_page_has_no_inline_script_or_style`, `test_no_html_is_built_from_strings_and_nothing_is_evaluated` | 통과 |
| AT-42 | REQ-059 | import 경계 규칙 6개 | `test_import_boundaries`(20개) | 통과 |
| AT-43 | REQ-013 | 시간대만 주면 연도는 파일 날짜로 추정. 연도를 주면 가장 이른 줄 기준으로 모든 줄을 같은 햇수만큼 옮겨 회전 순서를 지킨다. 순서가 몇 초 어긋난 줄도 한 해 밀리지 않고, 시간대를 바꾸면 호스트의 시각이 모두 새 시간대로 옮겨 가며, 놓을 수 없는 시각은 엔진을 멈추지 않고 시각 미정으로 돌아가며, 서머타임으로 건너뛴 시각은 원문에서 다시 읽는다 | `test_core_host_tz`(16개) | 통과 |
| AT-44 | REQ-005 | `pam_unix` 인증 실패의 두 형식에서 실패·계정·출발 주소 | `test_core_linux_cloud_net`의 pam 케이스, 골든 `syslog/pam_auth_failure.yaml` | 통과 |
| AT-45 | REQ-050 | 채택하지 않은 공격자는 CSV에서도 "공격자 미구분" | `test_core_phase_e_report`의 CSV 케이스 | 통과 |
| AT-46 | REQ-051 | 없는 폴더로 반출하면 API와 CLI 모두 `E_NOT_FOUND` 한 줄 | `test_core_phase_d_gates`의 반출 케이스 | 통과 |
| AT-47 | REQ-010 | NXLog JSON은 원래 이벤트 필드를 `EventData`로 옮기고 `UtcTime`을 쓴다 | `test_core_exports::test_an_nxlog_record_puts_its_own_fields_under_event_data_and_takes_the_utc_time` | 통과 |
| AT-48 | REQ-023 | 주소가 든 workstation 칸은 장비 이름이 아니고, 컴퓨터 계정은 그 장비다 | `test_core_analysis::test_a_workstation_field_holding_an_address_names_no_machine_and_a_machine_account_is_its_machine` | 통과 |
| AT-49 | REQ-017 | 이상 징후 시각과 메모 출처, 교차 조회의 본문 언급 건수 | `test_core_analysis::test_an_anomaly_carries_the_time_of_its_records_into_the_brief_and_its_notes_say_where_they_came_from`, `test_a_cross_reference_says_how_many_hits_the_text_index_found_beside_the_scan` | 통과 |
| AT-50 | REQ-014 | 재시작으로 멈춘 로그는 재시작 공백 | `test_core_analysis::test_the_event_log_stopping_at_a_restart_is_a_gap_said_as_a_restart` | 통과 |
| AT-51 | REQ-025 | `window` 매개변수, 확장자 없는 프로그램 이름 | `test_core_expect::test_the_window_the_template_names_can_be_given_as_one_parameter`, `test_a_program_named_without_its_extension_is_the_program` | 통과 |
| AT-52 | REQ-017 | 사건 개요가 판정에서 빠진 내보내기 단위를 말한다 | `test_core_mcp_server::test_the_overview_says_how_many_export_units_its_completeness_leaves_out` | 통과 |
| AT-53 | REQ-005 | 새 Windows 매핑 8개(1074, 6005, 6006, 4608, 4662, 4702, 4799, Sysmon 12) | `test_core_golden_mappings`의 해당 골든 파일 | 통과 |
| AT-54 | REQ-060 | 공격 흐름: 시각순 트랙, 한 킬체인 안의 이동만 화살표, 전술·기법 표, 기법 ID 형식, 기법이 없던 채택은 그대로이고 나중에 생기면 stale, `migrate`가 최신 사건에 `current`, AI는 MCP `edit_step`으로 자기 단계의 기법만 고친다 | `test_core_flow`(11개) | 통과 |
| AT-55 | REQ-056 | 화면 12개마다 모듈과 메뉴 항목 | `test_core_ui_static::test_every_screen_has_a_module_and_a_menu_entry` | 통과 |
| AT-56 | REQ-005, 009 | 낱개 `.gz`는 멤버 하나(`.gz`를 뗀 이름)이고, 이어 붙인 멤버를 한 파일로 풀며, 깨진 데이터는 `blocked`, 한도와 압축비 알림은 다른 아카이브와 같다. tar 안의 `.json.gz`와 회전된 `auth.log.2.gz`가 끝까지 읽히고, 연도 없는 시각은 gzip이 남긴 시각으로 연도를 추정한다 | `test_core_archive`의 gzip 케이스, `test_core_engine::test_gzip_files_are_read_inside_a_tar_and_on_their_own`, `test_a_rotated_syslog_in_gzip_takes_its_year_from_the_time_gzip_kept` | 통과 |
| AT-57 | REQ-008 | 읽기 단위보다 큰 CloudTrail 문서를 이벤트 하나씩 빠짐없이 읽고, 이상한 이벤트 하나는 그것만 잃으며, 깨진 이벤트에서는 상한 안에서 멈추고, 깊은 중첩도 오류로 말한다 | `test_core_linux_cloud_net`의 `larger_than_a_read`, `one_odd_event_is_lost_alone`, `broken_event_stops_the_reading_within_its_ceiling`, `nesting_past_what_can_be_followed`, `known_past_leading_space_and_a_line_has_a_ceiling`, `number_cut_at_the_edge_of_a_read`, `carriage_return_alone`, `integer_of_thousands_of_digits` | 통과 |
| AT-58 | REQ-054 | 원문은 스트림마다 첫 배치로 만든 사전으로 압축되고 바이트 그대로 돌아온다. 뒤 배치는 같은 사전을 쓰고, 바이트가 같은 사전은 한 행을 같이 쓴다. `zstandard`가 없으면 zlib로 쓰고 읽는다. 사전은 고칠 수 없다(트리거). 사전이 zstd 학습 사전의 매직으로 시작해도 원문 내용 사전으로 읽는다. 규칙 일치가 있는 중간 배치 뒤에도 스트림이 끝까지 쓰인다 | `test_core_writer::test_raw_records_are_deflated_with_one_dictionary_per_stream_and_read_back_whole`, `test_without_zstandard_the_records_are_deflated_and_read_back`, `test_a_dictionary_cannot_be_changed_once_written`, `test_a_dictionary_that_begins_like_a_trained_zstd_one_still_reads_back`, `test_core_rules::test_matches_in_a_batch_before_the_seal_are_stored_and_the_batches_after_it_read` | 통과 |
| AT-59 | REQ-005 | 기준 표의 해석 항목마다 그 판 이상의 파서가 있고, 수집 도구별 표본 수집본에 표가 모르는 파일이 없다(Phase F0) | `test_core_evidence_standard::test_every_interpreted_entry_names_a_parser_that_exists_at_that_version_or_later`, `test_a_collection_of_each_tool_has_no_file_the_table_does_not_know` | 통과 |
| AT-60 | REQ-005, 023 | ShimCache 목록은 드문 프로그램(실행)이 아니고 실행 기록은 맞다(증거 등급) | `test_core_evidence_standard::test_a_shimcache_list_is_no_rare_program_and_a_run_is` | 통과 |
| AT-61 | REQ-025 | 호스트 아티팩트 부재 판정: Prefetch로 실행 여부, 텍스트로만 읽은 Prefetch는 `absent`가 되지 않는다(Phase F16) | `test_core_f16_use::test_prefetch_says_a_program_ran_and_did_not`, `test_prefetch_kept_as_text_is_not_interpreted_so_never_absent` | 통과 |
| AT-62 | REQ-009 | ZIP 멤버가 같은 폴더의 동반 파일과 함께 읽히고, ZIP·tar 멤버가 보관된 시각으로 연도를 정하며, KAPE CopyLog를 SHA-1로 대조한다(Phase F17) | `test_core_f17_loading`의 6건 | 통과 |
| AT-63 | REQ-005, 009 | 디스크 이미지 컨테이너 10종(VHD 고정·동적, VHDX, VMDK sparse·stream·flat, E01 단일·무압축·3조각, 분할 raw)이 같은 파일을 같은 바이트로 낸다(Phase F18) | `test_core_f18_images::test_every_container_of_the_disk_gives_the_same_files` | 통과 |
| AT-64 | REQ-005, 009 | KAPE VHDX 모양의 이미지가 같은 파일을 폴더로 넣었을 때와 계보 말고 같은 이벤트를 내고, 컨테이너 자체의 `$MFT`는 증거로 읽지 않는다 | `test_core_f18_images::test_a_kape_vhdx_gives_the_events_its_files_give_as_a_folder` | 통과 |
| AT-65 | REQ-002, 009 | 이미지를 읽은 뒤 원본 이미지 파일의 바이트와 수정 시각이 그대로이고, E01 해시 절 MD5를 대조한다 | `test_core_f18_images::test_an_e01_in_the_evidence_is_read_file_by_file_and_left_as_it_was` | 통과 |
| AT-66 | REQ-009 | 잘리거나 바이트가 바뀐 이미지 6종을 읽어도 막힘 사유만 남고 예외가 나지 않는다 | `test_core_f18_images::test_a_damaged_image_is_said_and_never_raises` | 통과 |
| AT-67 | REQ-009 | 차등 VHDX를 옆의 부모와 함께 읽고(부분 존재 블록 포함), 부모가 없거나 바뀌었으면 그렇게 말한다 | `test_core_f18_images::test_a_differencing_vhdx_is_read_with_its_parent`, `test_a_differencing_vhdx_says_what_it_lacks_or_that_its_parent_changed` | 통과 |
| AT-68 | REQ-005 | 같은 이벤트 ID라도 공급자로 종류가 갈린다(System 1 시각 변경·절전 해제, Application 1000 충돌)(Phase F19) | `test_core_f19_provider` 8건 | 통과 |

## 5. 결함

실데이터 QA에서 찾은 문제는 모두 고쳤고, 같은 데이터로 다시 시험한 결과를 2장과 3장에 적었다. 남은 결함은 없다.

관찰(결함 아님): PCAP 단위와 syslog 일부 줄에는 호스트가 없다(`host` 비어 있음). 패킷과 호스트 이름 없는 줄의 성질이다. CloudTrail의 호스트 자리에는 계정 ID가 들어간다.

## 6. 아직 확인하지 않은 것

| 항목 | 이유 | 다음 확인 방법 |
|---|---|---|
| DOCX를 Word와 한글에서 열기 | 이 PC에서 사람이 열어 봐야 한다 | RT-18의 `report.docx`를 Word·한글에서 연다 |
| Claude Code에 MCP를 등록해 쓰는 경로(뷰어 자동 실행 포함) | 이번 QA는 `--no-viewer`로 stdio를 직접 불렀다 | `claude mcp add`로 등록하고 "이 폴더 수사해"부터 실행(DOC-12) |
| 화면의 콘솔 오류 | 캡처만 했다 | 화면 11개를 열고 콘솔을 확인한다 |
| 194만 건에서 MCP 조회 시간 | 적재까지만 쟀다 | 새 세션에서 flaws 사건을 MCP로 수사하며 첫 페이지 시간을 본다(`C:\dev\cases\flaws-cloudtrail\START_HERE.md`) |
| 저장 크기 목표(REQ-054) | 원문 압축 뒤 CloudTrail 1.29배, EVTX 0.49배 | `attrs` JSON(이벤트당 약 400바이트, 키 이름 반복)을 줄이는 방법을 정하거나, 목표를 아티팩트 종류별로 나눌지 정한다 |
| 증거끼리의 시계 차이 | APT29의 PCAP과 호스트 로그가 약 50.6시간 어긋나지만 자동으로 찾는 기능이 없다 | 같은 주소쌍의 흐름과 연결 이벤트를 맞춰 차이를 내는 분석을 만든 뒤 이 사건으로 시험한다 |
| 지도 위 AI 강조 표시 | 저장만 확인했다 | 점을 고른 채 질문하고 강조가 보이는지 본다 |
