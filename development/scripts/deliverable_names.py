"""Korean logical names of the schema's tables and columns, for the table definition (docs/deliverables/08).

A column name means the same thing in every table it appears in; where a table gives it a narrower
meaning, the table's role (from docs/spec/03_ERD_DATA_MODEL.md) says so. A name missing here is a test
failure of scripts/build_deliverables.py --check, so a new column is named when it is added.
"""
from __future__ import annotations

TABLES = """
meta 메타 정보
evidence_roots 증거 루트
source_manifests 내보내기 조건 선언
imports 적재 실행
hosts 호스트
host_aliases 호스트 별칭
streams 스트림 원장
import_streams 적재-스트림 연결
ingest_warnings 적재 경고
external_tool_runs 외부 도구 실행 기록
log_units 로그 단위
unit_streams 로그 단위-스트림 연결
codec_dicts 압축 사전
records_raw 원문 레코드
events 표준 이벤트
raw_fts 원문 전문 색인
unit_gaps 로그 공백
interp_revisions 재해석 기록
fs_sources 파일시스템 출처
fs_rows $MFT 행
usn_rows $J 변경 기록
nodes 그래프 개체
edges 그래프 관계
edge_events 관계 근거 이벤트
rulesets 규칙셋
rules 규칙
detections 탐지 후보
candidates 남은 후보
derive_runs 파생 실행
seal_keys 봉인 키
approvals 승인 체인
report_snapshots 보고서 스냅숏
agent_sessions AI 세션
tool_runs 도구 호출 기록
focus_state 공유 시야
inv_hypotheses 가설
inv_expectations 기대 증거
inv_expectation_runs 기대 증거 검사 결과
inv_citations 인용
inv_reviews 판정 표시
inv_decisions 분기 판단
inv_gaps 확인 불가 공백
inv_checks 체인 검증 기록
candidate_reviews 후보 처리 표시
candidate_proposals 후보 연결 제안
pins 증거 핀
annotations 메모·태그·IOC
saved_searches 저장 검색
causal_chains 킬체인
chain_steps 킬체인 단계
chain_links 인과 연결
chain_step_refs 단계-추론 연결
case_memory 사건 메모리
report_sections 보고서 절
static_findings 정적 분석 결과
coverage_matrix 공격 영역 커버리지
audit_reports 반증 감사 보고
explore_steps AI 탐색 단계
actors 공격자
actor_members 공격자 구성원
review_notes AI 교차 검토 의견
engine_state 엔진 상태
jobs 작업 큐
job_events 작업 진행 로그
inflight_streams 처리 중 스트림
"""

COLUMNS = """
active 활성 여부
actor 행위자
actor_account 행위자 계정
actor_id 공격자 번호
actor_uid 공격자 ID
adopted_at 채택 시각(표시용)
adopted_by 채택자(표시용)
alias 별칭
args_json 인자(JSON, 경로는 자리 이름)
annotation_id 메모 번호
annotation_uid 메모 ID
approval_uid 승인 ID
approved_at 승인 시각
approver 승인자
artifact 아티팩트 종류
artifact_guess 추정 아티팩트
at 시각
attempt 시도 차수
attempts 시도 횟수
attr_mask 속성 비트
attrs 2차 속성(JSON)
audit_id 감사 번호
author 작성 주체
basis 근거 등급
because 이유
blockers_json 막는 요인(JSON)
body 본문
boot_token 기동 토큰
byte_size 바이트 크기
cancel_requested 취소 요청 여부
candidate_id 후보 번호
candidate_uid 후보 ID
chain_id 킬체인 번호
chain_uid 킬체인 ID
channel 채널
check_id 검증 번호
check_kind 검증 종류
checked_at 검증 시각
chosen 선택한 안
citation_id 인용 번호
cite 인용 키
cite_rev 인용 대상 판
cites 인용 키 목록
cites_json 인용 키 목록(JSON)
client 클라이언트 이름
codec 압축 방식
color 색 슬롯
command_line 명령줄
comment 메모
computed_gen 계산한 세대
count 건수
coverage_basis 커버리지 근거
coverage_json 커버리지(JSON)
created_at 생성 시각
dead_end 막다른 길 여부
decision 결정
decision_id 판단 번호
derive_id 파생 실행 번호
description 설명
detail 상세
details_json 상세(JSON)
detection_id 탐지 번호
dict 사전 바이트
dict_id 사전 번호
digest_input 다이제스트 재료
digest_version 다이제스트 형식 판
discovered_at 발견 시각
display 표시 이름
domain 도메인·대상 서버
dst 도착 개체
dst_ip 목적지 IP
dst_port 목적지 포트
duplicate_of 같은 내용의 스트림
edge_id 관계 번호
end_us 끝 시각(UTC µs)
ended_at 끝난 시각
engine_version 엔진 판
entry MFT 엔트리
entry_type 항목 종류
error_code 에러 코드
error_detail 에러 상세
event_code 이벤트 코드
event_count 이벤트 수
event_id 이벤트 번호
event_type 이벤트 유형
event_uid 이벤트 ID
events_emitted 낸 이벤트 수
evidence_event_id 근거 이벤트 번호
expectation_id 기대 증거 번호
expectation_uid 기대 증거 ID
exported_at 내보낸 시각
exported_by 내보낸 도구
fidelity 보존 수준
file_hash 파일 해시
file_path 파일 경로
filter_kind 필터 종류
finding_id 결과 번호
finding_type 결과 종류
finding_uid 결과 ID
exit_code 종료 코드
finished_at 끝난 시각
first_ref 첫 위치
first_seen_gen 처음 본 세대
first_us 첫 시각(UTC µs)
fn_accessed_us $FN 접근 시각
fn_changed_us $FN 메타 변경 시각
fn_created_us $FN 생성 시각
fn_modified_us $FN 수정 시각
found_count 찾은 수
found_refs 찾은 단서(JSON)
fqdn 정규 도메인 이름
from_refs 출발 단서(JSON)
from_step_id 앞 단계 번호
fs_id 파일 행 번호
fs_source_id 파일시스템 출처 번호
fs_uid 파일 행 ID
gap_id 공백 번호
generation 세대
heartbeat_at 생존 신호 시각
hits_total 일치 건수
host_basis 호스트 근거
host_id 호스트 번호
hosts_json 호스트 목록(JSON)
hypothesis_id 가설 번호
hypothesis_uid 가설 ID
id 번호
import_id 적재 실행 번호
in_use 사용 중 여부
input_sha256 입력 SHA-256
input_stream_id 입력 스트림 번호
interp_rev 재해석 판
ioc_type IOC 종류
ioc_value IOC 값
iocs_json IOC 목록(JSON)
is_dir 폴더 여부
job_id 작업 번호
job_uid 작업 ID
kdf 키 유도 함수
kdf_params 키 유도 매개변수
key 키
key_id 봉인 키 번호
key_text 키 문자열
kind 종류
label 라벨
lane 활동 레인
last_ref 끝 위치
last_us 끝 시각(UTC µs)
level 수준
license 라이선스
lineage 계보
link_id 연결 번호
link_key 연결 키
link_uid 연결 ID
linked_to 연결 대상
loaded_at 엔진이 마지막으로 쓴 시각
logon_type 로그온 유형
mac 메시지 인증 코드
manifest_id 선언 번호
matched 일치 여부
member_id 구성원 번호
memory_id 메모리 번호
message 메시지
name 이름
negative_claims_json 부정 주장 근거(JSON)
node_id 개체 번호
norm_hash 정규화 설정 해시
note 메모·이유
note_id 의견 번호
note_uid 의견 ID
options_json 선택지(JSON)
ordinal 순번
origin 출처
outcome 결과(성공·실패)
params_json 매개변수(JSON)
parent_entry 부모 엔트리
parent_id 상위 번호
parent_name 부모 프로세스 이름
parent_pid 부모 PID
parent_sequence 부모 시퀀스
output_sha256 출력 SHA-256
output_stream_id 출력 스트림 번호
parent_stream_id 상위 스트림 번호
parser 파서
parser_version 파서 판
passed_checks_json 통과한 조건(JSON)
path 경로
payload 내용(JSON)
pid 프로세스 ID
pin_id 핀 번호
pin_uid 핀 ID
polarity 방향(있어야/없어야)
policy_hash 정책 해시
policy_origin 정책 출처
position 순서
predicate_json 술어(JSON)
prev_mac 직전 MAC
process_name 프로세스 이름
process_path 프로세스 경로
product 제품
proposal 제안 본문
proposal_id 제안 번호
props 속성(JSON)
query_proofs_json 질의 증명(JSON)
query_text 질의문
question 질문
rationale 근거·이유
raw_id 원문 번호
reason 사유
reason_mask 사유 비트
reasons_json 사유 목록(JSON)
record_ref 레코드 위치
records 레코드 수
records_failed 실패 레코드 수
records_ok 성공 레코드 수
ref 참조
ref_id 참조 번호
registered_at 등록 시각
registered_path 등록 경로
registry_key 레지스트리 키
rel_path 상대 경로
renderer_version 렌더러 판
requested_by 요청자
result 결과
result_json 결과(JSON)
retired_at 은퇴 시각
rev 판
review_id 판정 번호
root_id 루트 번호
rows_changed 바뀐 행 수
rows_scanned 훑은 행 수
rows_total 전체 행 수
rule_id 규칙 번호
rule_uid 규칙 ID
ruleset_id 규칙셋 번호
run_id 검사 번호
salt 솔트
sample_json 표본(JSON)
scan_complete 스캔 완료 여부
scope 범위
scope_json 범위(JSON)
score 점수
search_id 검색 번호
sealed 봉인 여부
sealed_digest 봉인 다이제스트
section_id 절 ID
section_row_id 절 행 번호
seq 체인 번호
sequence MFT 시퀀스
session_id 세션 ID
severity 심각도
sha1 SHA-1
sha256 SHA-256
si_accessed_us $SI 접근 시각
si_changed_us $SI 메타 변경 시각
si_created_us $SI 생성 시각
si_lt_fn $SI<$FN 여부
si_modified_us $SI 수정 시각
size 크기
skip_reason 건너뛴 사유
slot 칸(사람·AI)
snapshot_id 스냅숏 번호
source 출처
source_class 출처 종류
source_tool 출처 도구
src 출발 개체
src_ip 출발지 IP
src_port 출발지 포트
stage 단계
stance 입장(지지·반박·맥락)
start_us 시작 시각(UTC µs)
started_at 시작 시각
state 상태
state_reason 상태 사유
statement 주장
status 상태
status_reason 상태 사유
step_id 단계 번호
step_num 단계 순번
step_uid 단계 ID
stream_id 스트림 번호
stream_uid 스트림 ID
summary 요약
tag 태그
technique ATT&CK 기법 ID
target 대상
target_account 대상 계정
target_id 대상 ID
target_kind 대상 종류
target_name 대상 이름
target_path 대상 경로
target_ref 대상 참조
target_sha256 대상 SHA-256
template_id 템플릿 ID
text 텍스트
time_kind 시각 종류
title 제목
to_step_id 뒤 단계 번호
tags 태그(JSON 배열)
tool 외부 도구 이름
tool_name 도구 이름
tool_run_id 외부 도구 실행 번호
tool_sha256 실행 파일 SHA-256
tool_version 도구가 말한 판
total 전체 수
total_kind 전체 수 종류
transport 전송 방식
ts_field 시각 필드 이름
ts_naive_us 벽시계 시각(µs)
ts_raw 원본 시각 문자열
ts_unc_us 시각 불확실 폭(µs)
ts_us 시각(UTC µs)
type 유형
tz_basis 시간대 근거
tz_conf 시각 신뢰도
tz_evidence 시간대 근거 출처
tz_name 시간대 이름
unit_id 로그 단위 번호
updated_at 갱신 시각
usec_zero 초 미만 0 여부
usn USN 오프셋
usn_id USN 행 번호
usn_uid USN 행 ID
value 값
value_json 값(JSON)
verdict 판정 결과
verifier 검증값
version 판
volume 볼륨
warning_id 경고 번호
warnings_json 경고(JSON)
why 이유
window_from_us 검사 창 시작(UTC µs)
window_to_us 검사 창 끝(UTC µs)
worker_pid 워커 PID
"""


def _parse(text: str) -> dict[str, str]:
    out = {}
    for line in text.strip().splitlines():
        key, _, value = line.partition(" ")
        out[key] = value
    return out


TABLE_KO = _parse(TABLES)
COLUMN_KO = _parse(COLUMNS)
