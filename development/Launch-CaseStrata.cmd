@echo off
setlocal
cd /d "%~dp0desktop"
if exist "node_modules\electron\dist\electron.exe" (
  start "" "node_modules\electron\dist\electron.exe" "%~dp0desktop"
) else (
  echo [CaseStrata] Electron이 아직 설치되지 않았습니다. desktop 폴더에서 npm install을 먼저 실행하세요.
  pause
)
