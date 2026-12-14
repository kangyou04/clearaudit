@echo off
chcp 65001 >nul
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
  echo [오류] Node.js가 설치되어 있지 않습니다.
  echo https://nodejs.org 에서 Node.js LTS 버전을 먼저 설치한 뒤 다시 실행해 주세요.
  pause
  exit /b 1
)

echo ========================================================
echo   ClearAudit (클리어오딧) 실행 중...
echo   브라우저가 자동으로 열립니다: http://127.0.0.1:4180
echo   종료하려면 이 창을 닫거나 Ctrl+C를 누르세요.
echo ========================================================
echo.

start /b "" cmd /c "timeout /t 1 /nobreak >nul && start http://127.0.0.1:4180"
node server.mjs
pause
