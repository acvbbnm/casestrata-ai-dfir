-- db: analysis
-- 수사 화면 재설계(2026-11-29): 킬체인 단계의 MITRE ATT&CK 기법 ID. 공격 흐름 화면의 전술별 표가 쓴다.
-- AI가 단계 초안에 적고 사람이 채택하거나 고친다. 기법 ID(T1059)나 하위 기법 ID(T1059.001)만 받는다.

ALTER TABLE chain_steps ADD COLUMN technique TEXT
  CHECK (technique IS NULL OR technique GLOB 'T[0-9][0-9][0-9][0-9]'
         OR technique GLOB 'T[0-9][0-9][0-9][0-9].[0-9][0-9][0-9]');
