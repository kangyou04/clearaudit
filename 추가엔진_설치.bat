@echo off
chcp 65001 >nul
cd /d "%~dp0"

echo ============================================================
echo   2단계 확장 엔진(Nuclei / Trivy) 선택 설치 도우미
echo   - 기본 1단계 + 전체 페이지 크롤러 + GitHub 정적 점검은
echo     이 설치 없이도 바로 작동합니다.
echo ============================================================
echo.

echo [1/2] Nuclei 설치 및 최신 CVE 보안 템플릿 갱신 중 (MIT, 무료)...
if not exist "tools\nuclei\nuclei.exe" (
  powershell -NoProfile -Command "$d='tools\nuclei'; New-Item -ItemType Directory -Force -Path $d | Out-Null; $r=Invoke-RestMethod 'https://api.github.com/repos/projectdiscovery/nuclei/releases/latest' -Headers @{'User-Agent'='OwnerSecCheck'}; $a=$r.assets | Where-Object {$_.name -match 'windows_amd64\.zip$'} | Select-Object -First 1; Invoke-WebRequest $a.browser_download_url -OutFile \"$d\n.zip\"; Expand-Archive \"$d\n.zip\" -DestinationPath $d -Force; Remove-Item \"$d\n.zip\" -Force"
) else (
  echo - Nuclei가 이미 설치되어 있어 최신 CVE 템플릿만 빠르게 업데이트합니다.
)
if exist "tools\nuclei\nuclei.exe" (
  echo Nuclei 최신 보안 템플릿(CVE) 내려받는 중...
  tools\nuclei\nuclei.exe -update-templates -ud tools\nuclei-templates
)

echo.
echo [2/2] Trivy 설치 중 (Apache-2.0, 무료)...
winget install --id AquaSecurity.Trivy --exact --accept-package-agreements --accept-source-agreements --silent

echo.
echo 설치가 완료되었습니다! 이제 시작하기.bat을 실행해 주세요.
pause
