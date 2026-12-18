# ClearAudit

**Free, Zero-Dependency, 100% Local Web Security Audit & GitHub Pre-Download Safety Workbench**

[한국어](#한국어) · [English](#english) · [中文](#中文) · [日本語](#日本語)

---

<a id="한국어"></a>
## 한국어

**ClearAudit(클리어오딧)**은 소상공인·자영업자·1인 개발자가 **내 PC에서 무료로 바로 실행**할 수 있는 웹사이트 보안 건강검진 및 GitHub 다운로드 전 안전 점검 도구입니다.

- **외부 npm 의존성 0개 · MIT 라이선스** (무료 공개)
- **4개 국어 네이티브 UI:** 한국어 · English · 中文 · 日本語
- **100% 로컬 실행 (`127.0.0.1:4180`):** 진단 이력과 업로드한 소스코드 ZIP은 외부 서버로 전송되지 않습니다.

### 1분 만에 바로 시작하기
1. **Node.js 20 이상** 설치 ([nodejs.org](https://nodejs.org))
2. 상단 **`Code` -> `Download ZIP`** 클릭 후 압축 해제
3. **Windows:** `시작하기.bat` 더블클릭 / **macOS·Linux:** `chmod +x start.sh && ./start.sh`
4. 브라우저에서 `http://127.0.0.1:4180` 자동 실행

### 핵심 기능 (3개 탭)
1. **1단계 5초 검진 (비침투 · 읽기 전용):** SSL/TLS 만료·암호화, HTTPS 자동 전환, Observatory 기준 보안 헤더(HSTS/CSP/X-Frame-Options/nosniff), 쿠키·CORS, 이메일 사칭 방지(SPF·DMARC), HTML 혼합 콘텐츠·API 키 노출·구버전 jQuery/CMS·`robots.txt` 점검, **플랫폼별 외주사 요청 문구 + A4 PDF 인쇄**
2. **2단계 정밀 진단 (소유권 인증 전용):** DNS TXT / HTML 메타태그 / `.well-known` 인증 + 동의 감사 로그 후 실행. **전체 페이지 BFS 크롤러(SPA 자동 렌더링 · URL 패턴 중복 제거 · 1회용 세션 쿠키)** + 선택 엔진(**Nuclei**, **Trivy GitHub/.zip**, **Strix AI**) 중복 제거 연동 · **Trivy 미설치 시 ZIP 업로드 내장 OSV CVE + 정적 보안 자동 폴백** · 이전 이력 비교 · **SARIF 2.1.0** 내보내기
3. **GitHub 사전 점검 (다운 전 안전 확인):** 코드 실행·심볼릭 링크·경로 탈출 차단 하에 `postinstall`/`setup.py` 훅, `curl | bash`, 인코딩 PowerShell, 난독화 `eval`, 웹훅 유출, 자격증명 접근, **프레임워크 위험 설정(Vite `VITE_*`·개발서버 외부노출·ASP.NET `machineKey`·Wrangler `vars`·Nginx `autoindex`·Spring Actuator·Express/Flask 세션·TLS/CORS/쿠키)**, 숨은 실행파일(`.exe`/`.bat`/`.ps1`), **내장 OSV 14종 락파일 CVE 점검(Trivy 없이 무료 동작)** 및 Trivy 검사

> **OS별 추가 안내**
> - **선택 엔진 (Nuclei · Trivy):** Windows는 `추가엔진_설치.bat` 1회 실행, macOS·Linux는 `brew install nuclei trivy`로 설치하면 자동 연동됩니다. *(미설치 시에도 내장 OSV CVE 스캐너가 자동 동작합니다.)*
> - **Git 필요 여부:** 1단계 5초 검진과 2단계 웹 크롤링·ZIP 업로드는 Git 없이 동작하며, 3단계(GitHub 저장소 사전 점검)만 PC에 **Git**([git-scm.com](https://git-scm.com)) 설치가 필요합니다.

---

<a id="english"></a>
## English

**ClearAudit** is a zero-dependency, 100% local web security workbench and GitHub pre-download safety inspector for small businesses, indie makers, and developers.

- **Zero npm dependencies · MIT License** (Free & Open Source)
- **Native 4-Language UI:** Korean, English, Chinese, Japanese
- **100% Local (`127.0.0.1:4180`):** Reports and uploaded `.zip` archives never leave your machine.

### Quick Start (1 Minute)
1. Install **Node.js 20+** ([nodejs.org](https://nodejs.org))
2. Download ZIP (`Code` -> `Download ZIP`) or `git clone`
3. **Windows:** Double-click `시작하기.bat` / **macOS & Linux:** `chmod +x start.sh && ./start.sh` (or `npm start`)
4. Open `http://127.0.0.1:4180`

### Features (3 Tabs)
1. **Stage 1 — 5-Second Passive Check:** Non-intrusive SSL/TLS, HTTPS redirect, Mozilla Observatory-aligned headers, cookies/CORS, SPF/DMARC, HTML mixed content, client API key leaks, outdated jQuery/CMS, `robots.txt` leaks, platform-tailored fix requests, and printable A4 PDF reports.
2. **Stage 2 — Authorized Deep Audit:** Requires verified domain ownership (DNS TXT, HTML meta tag, or `.well-known` file) and legal consent logging. Runs Full-Site BFS Crawler (auto Chrome/Edge headless SPA rendering, URL pattern dedup, optional 1-time in-memory session cookie) + **Nuclei (MIT)** + **Trivy (Apache-2.0, GitHub or .zip)** + **Built-in OSV Lockfile CVE & Static Fallback (when Trivy is not installed)** + **Strix AI (Apache-2.0)** with cross-engine deduplication, before/after history diff, and **SARIF 2.1.0** export.
3. **GitHub Pre-Download Safety Check:** Read-only static check (zero code execution, git hooks/symlinks/path-escape blocked) for `postinstall`/`setup.py` hooks, remote pipe-to-shell, encoded PowerShell, obfuscated `eval`, Discord/Telegram webhooks, credential paths, **framework security misconfigurations (Vite `VITE_*` secrets & exposed dev server, ASP.NET hardcoded `machineKey`, Cloudflare Wrangler `vars`, Nginx `autoindex`, Spring Actuator `*`, Express/Flask session secrets, TLS/CORS/cookie/DEBUG)**, bundled executables, **built-in OSV 14-format lockfile CVE scan (works without Trivy)**, and optional Trivy scan.

```bash
npm start   # Start local server (http://127.0.0.1:4180)
npm test    # Run 24 automated unit tests
```

> **OS Notes & Optional Engines**
> - **Optional engines (Nuclei & Trivy):** Run `추가엔진_설치.bat` once on Windows, or `brew install nuclei trivy` on macOS/Linux. *(Without Trivy, the built-in OSV lockfile CVE scanner runs automatically.)*
> - **Git requirement:** Stage 1 and Stage 2 (including `.zip` uploads) work without Git. Only the **GitHub Pre-Download Safety Check** tab requires **Git** ([git-scm.com](https://git-scm.com)).
> - Safe-open symlink refusal and zero-dependency OSV lockfile parsing patterns are inspired by [cloudflare/security-audit-skill](https://github.com/cloudflare/security-audit-skill) (MIT).

---

<a id="中文"></a>
## 中文

**ClearAudit** 是一款零外部 npm 依赖、100% 本地运行的开源网站安全健康体检与 GitHub 下载前安全预检工具。

- **零依赖 · MIT 开源协议**（完全免费）
- **原生 4语界面：** 韩语 · English · 中文 · 日本語
- **100% 本地运行 (`127.0.0.1:4180`)：** 诊断历史与上传的源码 ZIP 仅在本地处理，不上传外部服务器。

### 1分钟快速启动
1. 安装 **Node.js 20+** ([nodejs.org](https://nodejs.org))
2. 点击右上角 **`Code` -> `Download ZIP`** 下载并解压
3. **Windows：** 双击 `시작하기.bat` / **macOS·Linux：** 运行 `chmod +x start.sh && ./start.sh`（或 `npm start`）
4. 浏览器自动打开 `http://127.0.0.1:4180`（右上角可切换为「中文」）

### 核心功能（3个标签页）
1. **第1阶段 5秒体检（无侵入只读）：** SSL/TLS 证书、HTTPS 自动跳转、安全响应头(HSTS/CSP/X-Frame-Options/nosniff)、Cookie 与 CORS、邮件防伪(SPF/DMARC)、HTML 混合内容·密钥泄露·旧版 jQuery/CMS·`robots.txt` 检测，自动生成修复文案与 PDF 报告。
2. **第2阶段 深度诊断（仅限域名所有权验证后）：** 通过 DNS TXT / HTML Meta / `.well-known` 验证与审计日志记录后运行。整合**全站 BFS 爬虫（自动 SPA 渲染 · URL 模式去重 · 一次性内存 Cookie）** + **Nuclei** + **Trivy (GitHub / .zip)** + **Strix AI**（未安装 Trivy 时 ZIP 上传自动回退至内置 OSV CVE + 静态检查），支持跨引擎去重、历史前后对比与 **SARIF 2.1.0** 导出。
3. **GitHub 下载前安全检测：** 零代码执行并拦截符号链接与路径穿越，静态检测 `postinstall`/`setup.py` 钩子、`curl | bash`、混淆 PowerShell/`eval`、Webhook 外传、敏感凭证访问、**框架危险配置（Vite `VITE_*`·Wrangler `vars`·Nginx `autoindex`·Spring Actuator·Express/Flask·TLS/CORS/Cookie）**、隐藏可执行文件、**内置 OSV 14种锁文件 CVE 扫描（无需 Trivy 即可免费使用）**及 Trivy 检测。

> **跨平台说明**
> - **可选扩展引擎 (Nuclei · Trivy)：** Windows 运行一次 `추가엔진_설치.bat`，macOS/Linux 运行 `brew install nuclei trivy` 即可自动接入（未安装时内置 OSV CVE 扫描自动生效）。
> - **Git 依赖：** 第1阶段和第2阶段（含 `.zip` 上传）无需 Git；仅第3阶段（GitHub 下载前检测）需要安装 **Git** ([git-scm.com](https://git-scm.com))。

---

<a id="日本語"></a>
## 日本語

**ClearAudit** は、外部 npm 依存ゼロ・100% ローカル環境で動作する無料の Web サイトセキュリティ診断＆GitHub ダウンロード前安全チェックツールです。

- **外部依存パッケージ 0個 · MIT ライセンス**（完全無料）
- **4言語ネイティブ対応:** 韓国語 · English · 中文 · 日本語
- **100% ローカル実行 (`127.0.0.1:4180`):** 診断履歴やアップロードしたソースコード ZIP は外部送信されません。

### 1分でクイックスタート
1. **Node.js 20 以上**をインストール ([nodejs.org](https://nodejs.org))
2. **`Code` -> `Download ZIP`** でダウンロードして展開
3. **Windows:** `시작하기.bat` をダブルクリック / **macOS・Linux:** `chmod +x start.sh && ./start.sh`（または `npm start`）
4. ブラウザで `http://127.0.0.1:4180` が開きます（右上の言語メニューから「日本語」を選択可能）

### 主な機能（3タブ構成）
1. **第1段階 5秒診断（非侵襲・読み取り専用）:** SSL/TLS 期限・暗号強度、HTTPS 自動転送、セキュリティヘッダー(HSTS/CSP/X-Frame-Options/nosniff)、Cookie・CORS、メールなりすまし対策(SPF/DMARC)、HTML 混在コンテンツ・API キー露出・旧版 jQuery/CMS・`robots.txt` を診断し、修正依頼文と PDF レポートを生成。
2. **第2段階 精密診断（所有権認証済みドメイン専用）：** DNS TXT / HTML メタタグ / `.well-known` 認証と監査ログ記録後に実行。**全ページ BFS クローラー（SPA 自動描画・URL パターン重複排除・1回限りセッション Cookie）** + **Nuclei** + **Trivy (GitHub / .zip)** + **Strix AI**（Trivy 未導入時も ZIP は内蔵 OSV CVE + 静的チェックに自動フォールバック）を重複なく連携し、過去履歴比較と **SARIF 2.1.0** 出力に対応。
3. **GitHub ダウンロード前安全チェック：** コード実行・シンボリックリンク・パストラバーサルを遮断し、`postinstall`/`setup.py` フック、`curl | bash`、難読化 PowerShell/`eval`、Webhook 送信、認証情報アクセス、**フレームワーク危険設定（Vite `VITE_*`・Wrangler `vars`・Nginx `autoindex`・Spring Actuator・Express/Flask・TLS/CORS/Cookie）**、同梱実行ファイル、**内蔵 OSV 14種ロックファイル CVE 検査（Trivy 不要で無料動作）**および Trivy 検査を実行。

> **OS別補足**
> - **オプションエンジン (Nuclei · Trivy)：** Windows は `추가엔진_설치.bat` を1回実行、macOS・Linux は `brew install nuclei trivy` で自動連携します（未導入でも内蔵 OSV CVE 検査が自動動作します）。
> - **Git の要否：** 第1段階と第2段階（`.zip` アップロード含む）は Git 不要です。第3段階（GitHub 事前チェック）のみ **Git** ([git-scm.com](https://git-scm.com)) のインストールが必要です。

---

## Legal Notice / 법적 고지
Stage 1 performs passive public-information checks only. Stage 2 must be executed **strictly on domains you own or hold written authorization to audit**. Unauthorized scanning of third-party systems is strictly prohibited and solely the user's legal responsibility. Automated diagnostics are preventive tools and cannot guarantee 100% immunity against all cyberattacks.
