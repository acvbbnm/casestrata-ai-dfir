// The names the server has for things, as a person reads them: one place for the screens. A name that is
// not listed is shown as it is (a new code is better read raw than not at all).
export const count = (n) => Number(n || 0).toLocaleString("ko-KR");

export const CANDIDATE_KIND = { detection: "규칙 탐지 미연결", timestomp: "타임스톰핑", ran_unlogged: "실행 흔적만 있음",
  log_gap: "로그 공백", export_only: "내보내기에만 있음" };
export const CANDIDATE_STATE = { open: "미처리", proposed: "AI 연결 제안", explained: "설명됨", handled: "사람 처리" };
// what a log unit is missing (core/ingest/gaps.py)
export const GAP = { log_cleared: "로그 삭제", logging_stopped: "기록 중단", chunk_lost: "읽지 못한 구간",
  record_id_jump: "레코드 번호가 빔", time_jump: "시간 공백", rotation_missing: "회전 파일 없음" };
// the states of a stream (core/store/schema/evidence.sql) and why one was not read (core/accessor/disk.py)
export const STREAM_STATE = { pending: "대기", running: "읽는 중", completed: "완료", partial: "일부만 읽음", failed: "실패",
  unsupported: "미지원", parser_missing: "파서 없음", blocked: "막힘", cancelled: "취소", rebuilding: "다시 만드는 중" };
export const STREAM_REASON = { unsupported_filesystem: "지원하지 않는 파일시스템", unknown_filesystem: "알 수 없는 파일시스템",
  unsupported_lvm: "LVM 볼륨(직접 읽지 못함)", encrypted_volume: "암호화된 볼륨", empty_partition: "빈 파티션",
  reserved_partition: "예약 파티션(MSR, 데이터 없음)", efi_partition: "EFI 시스템 파티션(부트 로더)",
  damaged_filesystem: "손상된 파일시스템", damaged_image: "손상된 이미지", separate_extents: "조각 파일이 따로 있음",
  unsupported_archive: "지원하지 않는 압축 파일(7z·RAR)",
  engine_stopped: "엔진이 멈춤", not_found: "파일을 찾지 못함" };

// Why something could not be confirmed: the reasons of the policy (core/policy/policy.yaml), which a written
// gap (inv_gaps.reason), a check that could not be made and a collection request all name.
export const REASON = { not_collected: "수집 안 됨", log_not_retained: "보존 기간 밖", log_gap: "로그 공백", log_cleared: "로그 삭제",
  incomplete_ingest: "읽지 못한 파일", parser_gap: "파서 없음", not_interpreted: "해석 안 됨", untyped: "종류 없음",
  no_records: "기록 없음", derived_source: "원본 없는 사본", ambiguous_time: "시간대 미정", event_not_logged: "기록 설정 꺼짐",
  scan_incomplete: "검사 미완", free_predicate: "자유 술어", memory_not_analyzed: "메모리 미분석",
  memory_plugin_missing: "메모리 플러그인 없음", locked_archive: "잠긴 압축 파일", collection_failed: "수집 실패",
  collected_file_changed: "수집 뒤 바뀜", collected_file_missing: "수집본에 없음", unified_log_not_exported: "통합 로그 미변환",
  lvm_not_read: "LVM 볼륨 못 읽음", read_no_records: "미해석(0건)", pcap_payload_not_read: "패킷 내용 미분석",
  skipped_os_triage: "트리아지 밖 파일", mail_pst_not_read: "PST 메일 미해석", out_of_scope: "범위 밖", other: "기타",
  unverifiable: "판정 불가" };

// Why a query or a log unit is not complete (core/coverage.py): a word, or ``kind:what``.
const COVERAGE = { partial_stream: "일부만 읽은 파일 있음", degraded_warning: "해석 경고 있음", no_observed_unit: "해당 로그 단위 없음",
  no_sealed_stream: "다 읽은 파일 없음" };
const COVERAGE_OF = { gap: (what) => `공백(${GAP[what] || what})`, lost: (what) => `읽지 못한 파일 있음(${STREAM_STATE[what] || what})`,
  maybe_lost: (what) => `읽지 못한 파일이 이 범위일 수 있음(${STREAM_STATE[what] || what})`,
  unread: (what) => `아직 읽지 않은 파일 있음(${STREAM_STATE[what] || what})` };
export function coverageReason(reason) {
  const text = typeof reason === "string" ? reason : (reason && (reason.code || reason.reason)) || "";
  const [kind, what] = String(text).split(":");
  if (what !== undefined && COVERAGE_OF[kind]) return COVERAGE_OF[kind](what);
  return COVERAGE[text] || REASON[text] || text;
}

// How one machine was reached from another (core/analysis/lateral.py), and what says where it came from
export const LATERAL_METHOD = { network_logon: "네트워크 로그온", rdp: "원격 데스크톱(RDP)", ssh: "SSH", smb_share: "SMB 공유",
  explicit_credentials: "명시적 자격 증명", rdp_client: "RDP 클라이언트 접속", ssh_client: "SSH 클라이언트 접속" };
export const LATERAL_BASIS = { address: "주소", record_host: "기록한 호스트", workstation: "워크스테이션 이름" };
// what an AI proposes of a hypothesis (inv_hypotheses.status)
export const HYPOTHESIS = { open: "열림", supported: "뒷받침됨", refuted: "반박됨", inconclusive: "결론 못 냄" };
// the stages of a kill chain (core/flow.py, TACTICS), and what a link of a chain rests on
export const TACTIC = { reconnaissance: "정찰", initial_access: "최초 침투", execution: "실행", persistence: "지속",
  privilege_escalation: "권한 상승", defense_evasion: "방어 회피", credential_access: "자격 증명 접근", discovery: "내부 탐색",
  lateral_movement: "횡이동", collection: "수집", command_and_control: "명령 제어", exfiltration: "유출", impact: "영향" };
export const LINK_BASIS = { direct_reference: "이웃 단계와 같은 값으로 직접 이어짐",
  cross_artifact_corroboration: "다른 종류의 증거로 교차 확인됨", temporal_hypothesis: "이웃 단계와는 시간 순서뿐" };
// the screens, as the menu names them
export const SCREEN = { map: "AI MAP", flow: "공격 흐름", report: "보고서", reasoning: "추론 검증", candidates: "남은 후보",
  timeline: "타임라인", search: "원본 검색 · 탐지", files: "파일시스템", brief: "브리프 · 커버리지",
  mission: "AI 호출 이력", tools: "실행 이력" };
// Why a file whose creation times disagree is a candidate (core/analysis/contradictions.py, stomp_reasons)
export const STOMP_REASON = { si_created_missing: "$SI 생성 시각이 지워져 있습니다",
  si_out_of_range: "$SI 생성 시각이 있을 수 없는 때입니다(1995년 이전이거나 먼 미래)",
  si_after_fn: "이름이 기록된 뒤의 시각으로 $SI 생성이 바뀌었습니다",
  usec_zero_exec: "실행되는 파일인데 초 미만이 0입니다(도구로 시각을 적은 흔적)",
  user_path_exec: "사용자가 쓰는 폴더나 임시 폴더의 실행 파일입니다",
  root_exec: "폴더 없이 디스크 맨 위에 놓인 실행 파일입니다",
  usec_zero: "초 미만이 0입니다(도구로 시각을 적은 흔적)",
  si_before_fn: "한꺼번에 설치된 파일이 아닌데 두 생성 시각이 다릅니다" };

// A kind the report counts by (core/docx.py): a gap's kind, a candidate's kind, or a stream's state and why
// (``blocked: unsupported_lvm``).
export function countedKind(kind) {
  const [code, why] = String(kind).split(": ");
  const named = GAP[code] || CANDIDATE_KIND[code] || STREAM_STATE[code] || REASON[code] || code;
  return why ? `${named}: ${STREAM_REASON[why] || why}` : named;
}
export const COMPLETENESS = { complete: "완결", incomplete: "불완전", unknown: "판단 불가" };
// how sure the UTC time of an event is (events.tz_conf): the timeline said "(assumed)" as the server writes it
export const TZ_CONF = { exact: "시간대 확정", derived: "근거로 계산한 시간대", assumed: "시간대 추정",
                         ambiguous: "시간대 미정" };
export const LEVEL = { critical: "치명", high: "높음", medium: "중간", low: "낮음", informational: "참고" };

export function label(names, code) {
  if (code === null || code === undefined || code === "") return "";
  return Object.hasOwn(names, code) ? names[code] : String(code);
}
