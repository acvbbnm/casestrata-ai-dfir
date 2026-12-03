# 운영 매뉴얼

CaseStrata를 설치하고 사건을 운영하는 분석가를 위한 문서다.

## 1. 시스템 요구 사항

| 항목 | 기준 |
|---|---|
| 운영체제 | Windows 11 x64(1등급). Linux는 CI 스모크만, Windows on ARM 미지원 |
| Python | 3.11~3.13(권장 3.13). 이 PC에서 `python`이 3.8을 가리키면 `py -3.13`이나 가상환경의 실행 파일을 쓴다 |
| 메모리·디스크 | RAM 16GB 이상, SSD. 사건 DB는 EVTX 위주 사건에서 원문 바이트의 절반 안팎, CloudTrail처럼 필드가 많은 로그에서 약 1.3배(2026-11-29 실측). 디스크 이미지(E01, VHDX 등)를 넣을 때는 사건 폴더의 스풀이 있는 볼륨에 이미지 크기(분할 조각과 차등 디스크의 부모 포함)만큼 여유가 더 필요하다. 이미지는 한 번 스풀에 복사되고, 그 안에서 파서가 읽는 파일도 복사된다 |
| 브라우저 | Chrome 또는 Edge(뷰어 화면). 데스크톱 앱(`desktop/`)은 선택 |
| AI 클라이언트 | MCP를 지원하는 클라이언트(예: Claude Code). AI 없이도 쓸 수 있다 |
| 네트워크 | CaseStrata는 외부 연결이 필요 없다. AI 클라이언트만 모델 API에 연결한다 |

## 2. 설치

### 2.1 온라인 설치(잠금 파일 기준)

```powershell
uv venv .venv --python 3.13
uv pip install --python .venv\Scripts\python.exe --require-hashes -r requirements.lock
uv pip install --python .venv\Scripts\python.exe --no-deps -e .
```

### 2.2 오프라인 설치

인터넷이 되는 PC에서 wheel 묶음을 만들고, 분석 PC로 옮겨 설치한다.

```powershell
.\.venv\Scripts\python.exe scripts\release.py wheelhouse dist\wheelhouse
.\.venv\Scripts\python.exe scripts\release.py offline dist\wheelhouse
```

- `offline`은 네트워크 없이 새 환경에 설치되고 `casestrata init`까지 되는지 확인한다.
- 의존성 라이선스는 `scripts\release.py check`로 확인한다. copyleft 라이선스(GPL·LGPL·AGPL·EUPL·SSPL·CC-BY-SA)와 라이선스를 적지 않은 패키지를 거부한다.

### 2.3 설치 확인

```powershell
.\.venv\Scripts\casestrata.exe --help
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider tests
```

## 3. 사건 시작

### 3.1 폴더 배치

| 폴더 | 예 | 규칙 |
|---|---|---|
| 증거 폴더(원본) | `C:\cases\INC-001\original` | 읽기만 한다. 사건 폴더와 겹치면 안 된다 |
| 사건 폴더 | `C:\cases\INC-001\case` | 로컬 디스크. OneDrive 같은 동기화 폴더와 네트워크 경로는 거부된다 |
| 반출 폴더 | `C:\cases\INC-001\out` | 사건 폴더 밖. 미리 만들어 둔다(없으면 `E_NOT_FOUND`) |

증거 폴더에 넣는 법(Phase F 결정 22~24):

- 디스크 이미지: E01, VHDX·AVHDX, VHD, VMDK, dd·img·raw를 그대로 넣는다. 분할 E01(`.E02` …)과 분할 raw(`.002` …), 차등 VHDX의 부모는 첫 파일과 같은 폴더에 둔다. VMDK는 설명 파일만으로는 읽지 못하니 하나로 합친 VMDK나 `-flat.vmdk`를 넣는다. BitLocker·LUKS 볼륨, APFS·XFS·FAT 파티션은 읽지 않고 커버리지에 그렇게 보인다.
- 암호 ZIP, 7z, RAR: 풀지 않는다. 사람이 풀어서 증거 폴더에 넣는다. 넣은 아카이브는 추가 수집 요청에 "사람이 풀어서 다시 적재"로 보인다.
- 메모리 원본: 직접 풀지 않는다. Volatility 3나 MemProcFS를 돌려 결과(JSON·CSV)를 넣는다.

### 3.2 사건 폴더 만들기

```powershell
.\.venv\Scripts\casestrata.exe init C:\cases\INC-001\case
```

- 승인 암호구(12자 이상)를 두 번 묻는다. 명령 인자·환경 변수·파일로는 받지 않는다.
- 암호구는 사건 폴더에 저장되지 않는다(검증값만 저장). 잃으면 이전 서명을 검증할 수 없다.
- 출력되는 사건 ID를 기록해 둔다.

## 4. AI와 함께 쓰기

### 4.1 Claude Code에 등록

```powershell
claude mcp add casestrata -- C:\dev\repos\dfir\.venv\Scripts\casestrata.exe mcp C:\cases\INC-001\case
```

- 클라이언트가 MCP 서버를 stdio로 띄운다. MCP 서버는 시작할 때 같은 사건의 뷰어를 찾아 다시 쓰거나, 없으면 별도 프로세스로 띄우고 브라우저로 수사 지도를 연다.
- 브라우저를 열지 않으려면 `--no-browser`, 뷰어를 띄우지 않으려면 `--no-viewer`를 붙인다.
- 엔진은 창 하나에 따로 띄워 둔다(`casestrata.exe engine C:\cases\INC-001\case`). AI가 제안한 폴더는 분석가가 확인해야 엔진이 처리한다.

### 4.2 수사 진행

1. Claude 창에서 증거 폴더 경로와 함께 지시한다. 예: "CaseStrata로 C:\cases\INC-001\original 수사해".
2. 화면의 "AI가 증거 폴더를 적재하려 합니다" 창에서 경로를 확인하고 암호구로 확인한다. 아니면 이유를 적어 거절한다.
3. 수사 지도에서 AI가 지나간 길을 지켜본다. 점을 눌러 원문을 확인한다.
4. 궁금한 것은 점을 고른 채 Claude 창에서 묻는다. AI는 근거 로그를 붙여 답하고 지도에 강조한다.
5. 확인된 점·선·공격자를 채택한다. 킬체인이 비었으면 추가 수집 폴더를 맥락과 함께 넘긴다.
6. "내 결론을 검토해 줘"라고 하면 AI가 교차 검토 의견을 남긴다. 보고서 화면에서 반영하거나 한꺼번에 무시한다.
7. 보고서를 봉인하고 DOCX·CSV를 받아 Word·한글에서 캡처를 더해 완성한다.

### 4.3 AI 사용 시 보안 주의

- AI 클라이언트는 MCP 응답(증거의 일부 문자열)을 모델 API로 보낸다. 외부 반출이 금지된 사건은 AI 없이 쓰거나 승인된 사내 모델을 쓴다.
- 증거 속 문자열이 AI를 속이려 할 수 있다. CaseStrata는 증거 문자열을 데이터로만 보내고(`untrusted_evidence`), AI에게 판정·봉인 도구를 주지 않는다. AI의 폴더 제안은 네트워크·장치 경로를 거부한다.
- MCP를 `--http`로 열면 실행마다 바뀌는 베어러 토큰이 표준 출력에 한 번 나온다. 그 토큰을 다른 곳에 남기지 않는다.

## 5. AI 없이 쓰기

```powershell
.\.venv\Scripts\casestrata.exe root add C:\cases\INC-001\case C:\cases\INC-001\original --label kape
.\.venv\Scripts\casestrata.exe engine C:\cases\INC-001\case --once
.\.venv\Scripts\casestrata.exe ingest C:\cases\INC-001\case kape
.\.venv\Scripts\casestrata.exe engine C:\cases\INC-001\case --once
.\.venv\Scripts\casestrata.exe viewer C:\cases\INC-001\case
```

- `root add`는 암호구로 서명하고 등록 작업만 넣는다. 일은 엔진이 한다.
- EDR·SIEM에서 내보낸 질의 결과는 `--query-export`를 붙여 등록한다(원본 관측으로 세지 않는다).
- 뷰어가 출력한 주소를 브라우저로 연다. 타임라인·검색·파일시스템에서 찾은 이벤트는 "지도에 사실로 올리기"로 지도에 올린다.

### 5.1 Sigma 규칙 폴더

```powershell
.\.venv\Scripts\casestrata.exe engine C:\cases\INC-001\case --rules C:\tools\sigma\rules --rules C:\team\rules
```

- 내장 규칙 23개에 더해 그 폴더(하위 폴더 포함)의 Sigma 규칙을 읽는다. SigmaHQ 저장소를 받아 두었으면 그 `rules` 폴더를 가리킨다. 규칙은 CaseStrata에 들어 있지 않고 내려받지도 않는다.
- `--rules` 대신 환경 변수 `CASESTRATA_RULES`에 폴더들을 `;`로 이어 적어도 된다(Linux는 `:`). 폴더는 16개까지다.
- 읽지 못한 규칙은 엔진을 멈추지 않는다. "원본 검색 · 탐지" 화면의 "Sigma · 사본 대조" 탭 맨 위에 "활성 N개, 건너뜀 M개"가 항상 같이 나오고, "건너뛴 사유"를 펴면 사유마다 규칙 수와 예가 나온다(`unmapped_field:<이름>`, `unmapped_logsource:<제품>/<분류>`, `unsupported:<무엇>`, `duplicate_id:<ID>`). 집계와 상관 규칙은 건너뛴다. 끝나지 않는 꼴의 정규식(`(a+)+$` 같은 것)을 쓴 규칙은 `unsupported:regex_backtracking`, 1바이트 이하 값에 `base64offset`을 쓴 규칙은 `unsupported:base64offset_short`로 건너뛴다. 규칙을 고쳐 쓰면서 `id`를 그대로 두면 먼저 읽힌 것만 돌고 다른 하나는 `duplicate_id`로 건너뛴다. AI에게는 `case_overview`와 탐지 조회 응답의 `rules`로 같은 수가 간다.
- SigmaHQ의 이름으로 적은 필드(`TargetUserName`, `IpAddress` 등)는 로그에 적힌 값 그대로 비교한다. EDR·SIEM에서 CSV로 내보낸 기록은 원래 값을 다시 꺼낼 수 없어 표준 필드(계정은 `도메인\이름`)로 비교하므로, 계정 이름만 적은 규칙은 그 기록에서 맞지 않는다.
- 엔진이 떠 있는 동안 규칙 폴더의 파일을 고치거나 더했으면 엔진을 다시 띄운다. 엔진은 뜰 때 읽은 규칙으로 돌고, 재탐지와 재정규화는 폴더가 그때와 다르면 실패한다(`E_INVALID_PARAMS`, "탐지 규칙을 이 증거에 평가할 수 없습니다").
- 규칙이 수천 개인 폴더는 스트림마다 1초쯤 더 든다(규칙 3,000개 기준). 맞는 규칙이 없는 종류의 파일에는 규칙을 읽지 않는다.
- 이미 적재한 사건에 새 규칙을 적용하려면 그 폴더를 준 엔진을 띄워 두고, 같은 탭의 "지금 규칙으로 다시 탐지"를 누른다(잠금 해제 필요). `rescan_rules` 작업이 들어가고 엔진이 탐지를 다시 계산한다. 진행은 `jobs CASE`로 본다. 결과의 `given_up`이 0이 아니면 그만큼의 이벤트는 규칙 평가가 30초 안에 끝나지 않아 포기한 것이다(`given_up_events`에 이벤트 번호). 어느 규칙의 패턴이 그 이벤트의 글에서 끝나지 않는지 확인한다.

### 5.2 외부 도구 (선택)

```powershell
$env:CASESTRATA_TOOL_HAYABUSA = "C:\tools\hayabusa\hayabusa.exe"
.\.venv\Scripts\casestrata.exe tool C:\cases\INC-001\case hayabusa "root:kape/C/Windows/System32/winevt/Logs/Security.evtx"
.\.venv\Scripts\casestrata.exe engine C:\cases\INC-001\case --once
```

- 도구 이름은 `hayabusa`(EVTX), `evtxecmd`(EVTX), `mftecmd`(`$MFT`), `plaso`(어느 원본이든) 넷이다.
- CaseStrata는 외부 도구를 싣지 않고 찾지도 않는다. 엔진을 띄우는 셸에서 `CASESTRATA_TOOL_<프로그램>`에 실행 파일의 전체 경로를 적은 프로그램만 돌린다. 이름은 `HAYABUSA`, `EVTXECMD`, `MFTECMD`, `LOG2TIMELINE`, `PSORT`다(`plaso` 어댑터는 뒤의 둘을 쓴다).
- 도구는 원본이 아니라 사건 폴더 안의 사본을 읽는다. 출력은 그 스트림의 파생 출처(`tool_output`)로 들어가 검색·타임라인·리드에 쓰이고, "흔적 없음"의 근거로는 쓰이지 않는다.
- 도구에는 엔진을 띄운 셸의 환경 변수가 그대로 가지 않는다. 시스템·사용자 폴더 위치, `PATH`, 로캘, `DOTNET_ROOT`만 넘어가고 `CASESTRATA_*`(MCP 토큰 포함)와 클라우드 키 같은 값은 넘어가지 않는다. 도구가 다른 환경 변수를 요구하면 그 값을 읽는 래퍼 스크립트를 `CASESTRATA_TOOL_<프로그램>`에 지정한다. 임시 폴더는 그 실행의 작업 폴더다.
- 도구는 프로세스마다 메모리 4GiB 한도와 한 시간 제한 아래에서 돈다. 도는 중에 작업을 취소하면(`casestrata jobs CASE <작업 ID> --cancel`) 엔진이 도구와 그 자식 프로세스를 끝내고 작업은 `cancelled`가 된다. 출력 파일이 한 멤버 한도(기본 16GiB)를 넘거나 다시 읽을 수 없으면 출력 스트림은 생기지 않고 작업 로그에 사유가 남는다.
- 실행마다 도구 판, 실행 파일과 입력·출력의 SHA-256, 인자, 종료 코드가 증거 DB의 `external_tool_runs`에 남는다. `jobs CASE <작업 ID>`의 결과 `tool_run`에서 종료 코드를 본다. 도구가 실패 종료해도 작업은 `finished`이므로 `exit_code`를 확인한다.
- 대상은 루트 바로 아래의 원본 파일이다. 아카이브나 디스크 이미지 안의 파일에는 아직 돌리지 못한다.
- 인자는 각 도구 문서의 "파일 하나를 읽어 파일 하나로 쓰기"로 정해 두었고, 실제 도구로 확인하지는 않았다. 판이 달라 실패하면 `CASESTRATA_TOOL_<도구>_ARGS`에 JSON 목록으로 인자를 적는다(`{input}`과 `{output}` 또는 `{outdir}`을 넣는다. `plaso`는 바꿀 수 없다).

## 6. 작업 상태 확인

```powershell
.\.venv\Scripts\casestrata.exe jobs C:\cases\INC-001\case
.\.venv\Scripts\casestrata.exe jobs C:\cases\INC-001\case <작업 ID>
.\.venv\Scripts\casestrata.exe jobs C:\cases\INC-001\case <작업 ID> --cancel
```

`--cancel`은 그 작업을 멈춘다. 기다리는 작업은 바로 `cancelled`가 된다. 도는 작업은 엔진이 취소 요청을 알아채 워커, 외부 도구, 규칙 평가 프로세스를 끝낸 뒤 `cancelled`로 닫는다. 화면에는 취소 버튼이 없다.

- 적재와 외부 도구 실행은 0.25초마다 취소 요청을 본다(큰 ZIP의 목록을 읽는 동안은 2,000항목마다).
- 재탐지는 규칙에 물은 이벤트 200건마다, 재정규화는 레코드 200건마다 본다. 보통 1초 안이지만, 규칙 평가가 끝나지 않는 이벤트를 만나면 그 답을 기다리는 동안(한 번에 최대 30초) 늦어진다.
- 재정규화는 읽고 있던 스트림을 다시 쓰지 않고 멈춘다. 그 전에 다시 쓴 스트림은 바뀐 채로 남고, 그 이벤트에 기댄 승인은 stale이 된다.
- 루트 등록, 관계 그래프 만들기, 호스트 시간대 지정 작업은 도는 중에 취소 요청을 보지 않고 끝까지 돈다.

| 상태 | 뜻 | 할 일 |
|---|---|---|
| `awaiting_human` | AI 요청이 사람 확인을 기다린다 | 화면의 확인 창이나 도구 화면에서 승인·거절 |
| `queued` | 엔진을 기다린다 | 엔진이 떠 있는지 확인 |
| `running` | 처리 중 | 진행 로그 확인 |
| `finished` | 끝남 | 결과 요약의 스트림 상태별 수 확인 |
| `failed` | 오류 | 에러 코드 확인(7장) |
| `cancelled` | 취소·거절 | 필요하면 다시 요청 |

스트림 상태는 도구 화면의 스트림 원장에서 본다. `partial`·`failed`·`blocked`·`unsupported`가 있으면 그 범위의 "흔적 없음"은 판정 불가로 나온다.

## 7. 백업과 반출

### 7.1 승인 체인 머리 기록

```powershell
.\.venv\Scripts\casestrata.exe seal-head C:\cases\INC-001\case
```

출력(`seq`, `mac`)을 사건 폴더 밖(보고서 표지, 별도 기록)에 적어 둔다. 끝 행을 잘라 낸 변조도 이 값으로 찾는다.

### 7.2 승인 체인 검증

```powershell
.\.venv\Scripts\casestrata.exe verify-seals C:\cases\INC-001\case --head <적어 둔 mac>
```

- 행마다 `valid`·`stale`·`forged`·`unverifiable_key`. 위조나 머리 불일치면 종료 코드 3.
- `stale`은 위조가 아니다. 승인 뒤 근거가 바뀌었다는 뜻이다. 다시 판정하거나 사유를 기록한다.

### 7.3 사건 패키지

```powershell
.\.venv\Scripts\casestrata.exe export C:\cases\INC-001\case C:\cases\INC-001\out\case.zip
.\.venv\Scripts\casestrata.exe verify-export C:\cases\INC-001\out\case.zip --head <적어 둔 mac>
```

- 패키지는 세 DB의 일관된 사본과 `manifest.json`(해시, 세대, 체인 머리)이다. 백업과 동료 전달에 같이 쓴다.
- 받은 쪽은 `verify-export`로 확인한다. 1바이트만 바뀌어도 "해시가 다릅니다"와 종료 코드 3이 나온다. 승인 기록의 중간 행을 지우고 해시를 다시 맞춘 패키지는 "승인 체인이 끊겼습니다"로 걸린다. 암호구를 아는 사람은 `--passphrase`를 붙여 행마다 서명까지 확인한다(행을 지운 뒤 번호를 다시 이어 붙인 패키지는 이때만 드러난다).

## 8. 장애 대응

| 증상 | 원인 | 조치 |
|---|---|---|
| `E_DB_PATH_UNSAFE` | 사건 폴더가 동기화 폴더나 네트워크 경로다 | 로컬 디스크의 다른 폴더에 사건을 만든다 |
| `E_OUTPUT_UNDER_INPUT` | 증거 폴더와 사건 폴더(또는 반출 경로)가 겹친다 | 두 폴더를 분리한다. junction·링크도 실제 위치로 판단한다 |
| AI가 폴더를 제안했는데 `E_INVALID_PARAMS` | 네트워크·장치·상대 경로, 네트워크 드라이브 | 증거를 로컬 폴더로 복사한 뒤 그 경로를 알려 준다 |
| 확인한 폴더의 작업이 `failed`(`E_NOT_FOUND`) | 서명 뒤 엔진이 경로를 찾지 못했다 | 경로를 확인하고 다시 지시한다 |
| `E_UNLOCK_LOCKED` | 암호구를 5번 틀렸다 | `retry_after_s`만큼 기다린다(매번 두 배) |
| 판정 시 409 | 창을 연 사이 대상이 바뀌었다 | 창에 새로 그려진 내용을 읽고 다시 판정한다 |
| 봉인 시 `E_SEAL_STALE` | 근거가 바뀐 판정이 있다 | 봉인 창의 안내대로 그 항목을 다시 판정한다 |
| 엔진을 띄웠는데 바로 끝난다 | 그 사건의 엔진이 이미 떠 있다(사건당 하나) | 떠 있는 엔진을 쓴다. 표준 오류의 한 줄을 확인한다 |
| `E_STORAGE` | 디스크 부족·입출력 오류. 엔진도 멈춘다 | 공간을 확보하고 엔진을 다시 띄운다. 봉인 안 된 행은 재기동 때 정리된다 |
| 시간대 미정 줄에 점이 남는다 | 그 호스트의 시간대 근거가 없다 | 수집 맥락에서 시간대를 확인해 "시간대 지정"(POP-08) |
| 점 패널에 "원본에 연도 없음, 파일 날짜로 추정"이 붙는다 | 연도 없이 적힌 syslog를 파일 날짜의 연도로 읽었다(Plaso와 같은 방식) | 수집 맥락(로그 회전 날짜, 고객사 확인)으로 가장 이른 줄의 연도를 정해 "연도·시간대 지정"(POP-08). 회전된 로그는 같은 햇수만큼 함께 옮겨진다 |
| MCP가 다른 사건 화면을 연다 | (고침) 남은 `viewer.json`을 다른 사건 뷰어가 쓰는 경우 | 지금은 사건 ID와 PID가 모두 맞을 때만 다시 쓴다. 의심되면 뷰어를 끄고 `viewer.json`을 지운다 |
| 암호구 분실 | 키를 복구할 수 없다 | 새 암호구로 다시 시작한다. 이전 행은 `unverifiable_key`로 남는다. 적어 둔 체인 머리로 끝 자르기만은 확인할 수 있다 |
| 전체 테스트에서 감독자 60초 한도 실패 | PC가 바쁠 때(다른 테스트·검수와 동시 실행) | 그 파일만 다시 돌린다 |
| `export`가 `E_NOT_FOUND: 반출 폴더가 없습니다` | 출력 폴더가 없다 | 출력 폴더를 먼저 만든다 |

## 9. 배포와 업데이트

| 작업 | 명령 |
|---|---|
| 잠금 파일 갱신 | `.\.venv\Scripts\python.exe scripts\release.py lock` |
| 라이선스 보고·검사 | `scripts\release.py licenses`, `scripts\release.py check` |
| wheel 묶음 | `scripts\release.py wheelhouse dist\wheelhouse` |
| 오프라인 설치 확인 | `scripts\release.py offline dist\wheelhouse` |
| 문서 다시 만들기 | `py -3.13 scripts\build_spec_docs.py`(설계 명세), `py -3.13 scripts\build_deliverables.py`(이 문서 세트) |

- 스키마 변경은 순방향 마이그레이션이다. 새 판으로 올린 뒤 기존 사건을 열면 `E_SCHEMA_UNSUPPORTED`가 나온다. 이때 `casestrata.exe migrate C:\cases\INC-001\case`를 한 번 실행한다. 분석 DB는 `backups\analysis.v<이전 판>.sqlite`로 먼저 복사된다.
- 이전 설계로 만든 사건 DB는 열지 않는다. 원본에서 다시 적재한다.

## 10. 운영 점검표

| 시점 | 확인할 것 |
|---|---|
| 사건 시작 | 사건 폴더가 로컬 디스크이고 증거 폴더와 겹치지 않는다. 암호구를 정했다 |
| 적재 뒤 | 작업 `finished`, 스트림 원장에 `failed`·`blocked`가 없는지, 있으면 사유 |
| AI 수사 중 | 지도가 갱신된다. AI 요청 승인 대기를 처리했다 |
| 봉인 전 | stale 판정 0, 남은 후보와 교차 검토 의견을 처리했다 |
| 봉인 뒤 | 체인 머리를 사건 폴더 밖에 적었다. `verify-seals` 위조 0 |
| 전달 전 | `export` 뒤 `verify-export` 통과. DOCX의 봉인 번호와 해시를 보고서 표지에 남겼다 |
