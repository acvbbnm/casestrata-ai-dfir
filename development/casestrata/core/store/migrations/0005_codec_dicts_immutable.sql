-- db: evidence
-- 원문 압축(2026-11-29)부터 봉인된 원문은 codec_dicts의 사전으로만 풀린다. records_raw처럼 사전도 고칠 수 없게 한다.
-- 지우기는 외래 키가 막는다(가리키는 원문이 있는 사전).
CREATE TRIGGER codec_dicts_no_update
BEFORE UPDATE ON codec_dicts
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE codec dictionary'); END;
