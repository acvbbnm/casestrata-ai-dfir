-- db: evidence
-- 스풀 SHA-1(2026-11-29, PHASE_F_PLAN F17): 수집 도구가 SHA-1만 적는 경우(KAPE CopyLog의 SourceFileSha1)와
-- 대조하려고 스트림의 SHA-1도 둔다. 스트림 정체의 일부라 SHA-256처럼 한 번 정하면 바꿀 수 없다.

ALTER TABLE streams ADD COLUMN sha1 BLOB CHECK (sha1 IS NULL OR length(sha1) = 20);

DROP TRIGGER streams_identity_frozen;
CREATE TRIGGER streams_identity_frozen
BEFORE UPDATE OF stream_uid, root_id, lineage, sha256, sha1, byte_size ON streams
WHEN OLD.stream_uid IS NOT NULL
BEGIN SELECT RAISE(ABORT, 'E_IMMUTABLE stream identity'); END;
