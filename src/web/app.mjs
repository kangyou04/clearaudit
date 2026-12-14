/**
 * SMB Security Health Check Frontend Controller (4-Language Native i18n)
 */

import { detectInitialLang, getDict } from '/i18n.mjs';

const $ = (id) => document.getElementById(id);

let currentLang = detectInitialLang();

function applyLanguage(lang) {
  currentLang = lang;
  try {
    localStorage.setItem('smb_sec_lang', lang);
  } catch {
    // ignore
  }
  const dict = getDict(lang);
  document.documentElement.lang = lang;
  document.title = dict.pageTitle;

  const sel = $('lang-select');
  if (sel && sel.value !== lang) sel.value = lang;

  document.querySelectorAll('[data-i18n]').forEach((el) => {
    const key = el.dataset.i18n;
    if (dict[key]) el.textContent = dict[key];
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
    const key = el.dataset.i18nPlaceholder;
    if (dict[key]) el.placeholder = dict[key];
  });

  // Also refresh Stage 2 text buttons that are outside data-i18n
  if ($('btn-s2-verify')) $('btn-s2-verify').textContent = dict.s2VerifyBtn;
  if ($('btn-s2-run') && !$('btn-s2-run').disabled) $('btn-s2-run').textContent = dict.s2RunBtn;
  if ($('btn-s2-sarif')) $('btn-s2-sarif').textContent = dict.s2SarifBtn;
  if ($('btn-s2-print')) $('btn-s2-print').textContent = dict.printPdf;
  if ($('s2-history-title')) $('s2-history-title').textContent = dict.s2HistoryTitle;
  if ($('btn-s2-refresh-history')) $('btn-s2-refresh-history').textContent = dict.s2Refresh;
  if ($('trust-title')) $('trust-title').textContent = dict.trustTitle;
}

if ($('lang-select')) {
  $('lang-select').addEventListener('change', (e) => {
    applyLanguage(e.target.value);
    if (!$('panel-stage2').hidden) {
      loadStage2Engines();
      loadStage2History();
    }
  });
}

applyLanguage(currentLang);

function showAlert(msg) {
  const el = $('scan-alert');
  if (!msg) {
    el.hidden = true;
    el.textContent = '';
    return;
  }
  el.textContent = msg;
  el.hidden = false;
}

function announce(msg) {
  const live = $('status-live');
  live.textContent = '';
  requestAnimationFrame(() => {
    live.textContent = msg;
  });
}

function renderResult(data) {
  $('empty-guide').hidden = true;
  $('result-section').hidden = false;

  const gradeBox = $('grade-box');
  gradeBox.textContent = data.grade;
  gradeBox.className = `grade-box grade-${String(data.grade || 'f').toLowerCase()}`;

  $('result-domain').textContent = data.displayTarget || data.hostname;
  $('result-score').textContent = `${data.score}점`;
  const platformText = (data.platforms || []).join(', ');
  const scopeText = data.targetPath && data.targetPath !== '/' ? `도메인 공통 + 지정 페이지(${data.targetPath})` : '도메인 공통 + 메인 페이지(/)';
  $('result-meta').textContent =
    `범위: ${scopeText} · 환경: ${platformText || '일반 웹서버'} · 상태: ${data.httpStatus ?? '확인 불가'} · ${data.durationMs}ms`;

  const counts = data.statusCounts || { danger: 0, warn: 0, info: 0, pass: 0 };
  $('result-counts').textContent =
    `위험 ${counts.danger}건 · 주의 ${counts.warn}건 · 권장/참고 ${counts.info}건 · 안전 ${counts.pass}건`;

  const list = $('checks-list');
  list.innerHTML = '';

  for (const check of data.checks || []) {
    const row = document.createElement('div');
    row.className = 'check-row';

    const status = document.createElement('span');
    status.className = `status-cell status-${check.status}`;
    status.textContent = check.statusLabel;

    const body = document.createElement('div');

    const cat = document.createElement('p');
    cat.className = 'check-cat';
    cat.textContent = check.category;

    const summary = document.createElement('p');
    summary.className = 'check-summary';
    summary.textContent = check.summary;

    const detail = document.createElement('p');
    detail.className = 'check-detail';
    detail.textContent = check.detail;

    body.append(cat, summary, detail);

    if (check.fixGuide) {
      const fix = document.createElement('p');
      fix.className = 'check-fix';
      fix.textContent = `조치 가이드: ${check.fixGuide}`;
      body.appendChild(fix);
    }

    row.append(status, body);
    list.appendChild(row);
  }

  $('vendor-message').value = data.requestMessage || '';
  $('ownership-token').textContent = data.ownershipToken || '';
  announce(`${data.hostname} 보안 점검 완료. ${data.score}점, ${data.grade}등급.`);
}

async function runScan(domainValue) {
  const domain = String(domainValue || '').trim();
  if (!domain) {
    showAlert('점검할 홈페이지 도메인 주소를 입력해 주세요.');
    return;
  }

  showAlert('');
  const btn = $('btn-scan');
  btn.disabled = true;
  btn.textContent = getDict(currentLang).s1Scanning;

  try {
    const res = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain }),
    });
    const payload = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(payload.error || '점검에 실패했습니다.');
    }
    renderResult(payload);
  } catch (err) {
    showAlert(err?.message || '서버 통신 중 오류가 발생했습니다.');
  } finally {
    btn.disabled = false;
    btn.textContent = getDict(currentLang).s1Btn;
  }
}

$('scan-form').addEventListener('submit', (e) => {
  e.preventDefault();
  runScan($('domain-input').value);
});

document.querySelectorAll('[data-example]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const domain = btn.dataset.example;
    $('domain-input').value = domain;
    runScan(domain);
  });
});

$('btn-copy-request').addEventListener('click', async () => {
  const text = $('vendor-message').value;
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    const btn = $('btn-copy-request');
    const prev = btn.textContent;
    btn.textContent = getDict(currentLang).vendorCopied;
    announce('수정 요청 문구를 복사했습니다.');
    setTimeout(() => {
      btn.textContent = prev;
    }, 1500);
  } catch {
    showAlert('클립보드 복사에 실패했습니다. 직접 선택해 복사해 주세요.');
  }
});

$('btn-print-report').addEventListener('click', () => {
  window.print();
});

/* ================= Stage Switching & Stage 2 Controller ================= */
let lastStage2Sarif = null;
let lastStage2Domain = '';

function switchStage(stage) {
  document.querySelectorAll('.stage-tab').forEach((tab) => {
    const active = tab.dataset.stage === stage;
    tab.classList.toggle('is-active', active);
    tab.setAttribute('aria-selected', String(active));
  });
  $('panel-stage1').hidden = stage !== 'stage1';
  $('panel-stage2').hidden = stage !== 'stage2';
  $('panel-github').hidden = stage !== 'github';
  if (stage === 'stage2') {
    loadStage2Engines();
    loadStage2History();
  }
}

document.querySelectorAll('.stage-tab').forEach((tab) => {
  tab.addEventListener('click', () => switchStage(tab.dataset.stage));
});

function showStage2Alert(msg) {
  const el = $('s2-alert');
  if (!msg) {
    el.hidden = true;
    el.textContent = '';
    return;
  }
  el.textContent = msg;
  el.hidden = false;
}

async function loadStage2Engines() {
  try {
    const res = await fetch('/api/stage2/engines');
    const data = await res.json();
    const tbody = $('s2-engines-tbody');
    tbody.innerHTML = '';
    for (const eng of data.engines || []) {
      const tr = document.createElement('tr');
      const tdName = document.createElement('td');
      tdName.textContent = eng.name;
      const tdLic = document.createElement('td');
      tdLic.textContent = eng.license;
      const tdRole = document.createElement('td');
      tdRole.textContent = eng.role;
      const tdCost = document.createElement('td');
      tdCost.textContent = eng.apiCost;
      const tdStatus = document.createElement('td');
      const d = getDict(currentLang);
      tdStatus.textContent = eng.installed
        ? d.statusReady
        : `${d.statusMissing} (${eng.installHint || ''})`;
      tr.append(tdName, tdLic, tdRole, tdCost, tdStatus);
      tbody.appendChild(tr);
    }
  } catch {
    showStage2Alert('엔진 상태를 불러오지 못했습니다.');
  }
}

$('s2-challenge-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  showStage2Alert('');
  const domain = $('s2-domain-input').value.trim();
  if (!domain) {
    showStage2Alert('소유권을 인증할 본인 도메인을 입력해 주세요.');
    return;
  }
  try {
    const res = await fetch('/api/stage2/challenge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || '인증 정보 발급 실패');

    $('s2-challenge-box').hidden = false;
    $('s2-dns-host').textContent = data.instructions.dnsTxt.host;
    $('s2-dns-val').textContent = data.instructions.dnsTxt.value;
    $('s2-meta-val').textContent = data.instructions.metaTag;
    $('s2-file-url').textContent = data.instructions.wellKnownFile.url;

    const statusEl = $('s2-verify-status');
    if (data.verified) {
      statusEl.textContent = `인증 완료 (${data.verifiedMethod}) · 바로 2단계 정밀 진단을 실행할 수 있습니다.`;
      statusEl.className = 'verify-status is-verified';
    } else {
      statusEl.textContent = `대상 도메인: ${data.hostname} · 인증 대기 중`;
      statusEl.className = 'verify-status';
    }
  } catch (err) {
    showStage2Alert(err?.message || '인증 토큰 발급 오류');
  }
});

$('btn-s2-verify').addEventListener('click', async () => {
  showStage2Alert('');
  const domain = $('s2-domain-input').value.trim();
  if (!domain) return;
  const btn = $('btn-s2-verify');
  btn.disabled = true;
  btn.textContent = '확인 중...';
  try {
    const res = await fetch('/api/stage2/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain, method: 'auto' }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || '소유권 확인 실패');

    const statusEl = $('s2-verify-status');
    if (data.verified) {
      statusEl.textContent = `소유권 인증 성공 (${data.method}) · 24시간 유효합니다.`;
      statusEl.className = 'verify-status is-verified';
      announce(`${data.hostname} 소유권 인증 완료.`);
    } else {
      statusEl.textContent = '소유권 미확인';
      statusEl.className = 'verify-status';
      showStage2Alert(data.reason || '인증 토큰을 찾을 수 없습니다.');
    }
  } catch (err) {
    showStage2Alert(err?.message || '소유권 확인 중 오류 발생');
  } finally {
    btn.disabled = false;
    btn.textContent = '소유권 확인';
  }
});

if ($('chk-stage1-required')) {
  $('chk-stage1-required').addEventListener('change', (e) => {
    e.target.checked = true;
  });
}

$('btn-s2-run').addEventListener('click', async () => {
  showStage2Alert('');
  const domain = $('s2-domain-input').value.trim();
  const repoUrl = $('s2-repo-input').value.trim();
  const sessionCookie = $('s2-cookie-input')?.value?.trim() || '';
  const zipFile = $('s2-zip-input')?.files?.[0] || null;
  const agreedTerms = $('s2-consent-chk').checked;
  const selectedEngines = Array.from(document.querySelectorAll('input[name="s2-engine"]:checked')).map(
    (el) => el.value
  );

  if (!domain) {
    showStage2Alert('정밀 진단할 본인 도메인을 먼저 입력하고 인증해 주세요.');
    return;
  }

  const btn = $('btn-s2-run');
  const progressBox = $('s2-progress-box');
  const progressLabel = $('s2-progress-label');
  const progressPct = $('s2-progress-pct');
  const progressBar = $('s2-progress-bar');

  btn.disabled = true;
  btn.textContent = getDict(currentLang).s2RunningBtn;
  progressBox.hidden = false;
  progressLabel.textContent = '진단 작업 요청 중...';
  progressPct.textContent = '5%';
  progressBar.style.width = '5%';

  try {
    let zipUploadId = null;
    if (zipFile) {
      progressLabel.textContent = `소스코드 ZIP(${zipFile.name}) 업로드 중...`;
      const uploadRes = await fetch('/api/stage2/upload-zip', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/octet-stream',
          'X-Filename': encodeURIComponent(zipFile.name),
        },
        body: zipFile,
      });
      const uploadData = await uploadRes.json();
      if (!uploadRes.ok) throw new Error(uploadData.error || 'ZIP 업로드 실패');
      zipUploadId = uploadData.uploadId;
    }

    const startRes = await fetch('/api/stage2/jobs', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ domain, repoUrl, zipUploadId, sessionCookie, agreedTerms, selectedEngines, maxPages: 100 }),
    });
    if ($('s2-cookie-input')) $('s2-cookie-input').value = '';
    const startData = await startRes.json();
    if (!startRes.ok) throw new Error(startData.error || '2단계 진단 시작 실패');

    const jobId = startData.jobId;
    while (true) {
      await new Promise((r) => setTimeout(r, 1200));
      const pollRes = await fetch(`/api/stage2/jobs/${encodeURIComponent(jobId)}`);
      const job = await pollRes.json();
      if (!pollRes.ok) throw new Error(job.error || '진단 상태 조회 실패');

      const sec = Math.floor((job.elapsedMs || 0) / 1000);
      progressLabel.textContent = `${job.stepLabel} (${sec}초 경과)`;
      progressPct.textContent = `${job.pct}%`;
      progressBar.style.width = `${job.pct}%`;

      if (job.status === 'completed' && job.result) {
        lastStage2Sarif = job.result.sarif;
        lastStage2Domain = job.result.hostname;
        renderStage2Result(job.result);
        loadStage2History();
        announce(`${job.result.hostname} 2단계 정밀 진단 완료.`);
        break;
      }
      if (job.status === 'failed') {
        throw new Error(job.error || '2단계 정밀 진단 실패');
      }
    }
  } catch (err) {
    showStage2Alert(err?.message || '2단계 정밀 진단 오류');
    progressBox.hidden = true;
  } finally {
    btn.disabled = false;
    btn.textContent = '2단계 정밀 진단 실행';
  }
});

function renderStage2Result(data) {
  $('s2-result-section').hidden = false;
  const gradeBox = $('s2-grade-box');
  gradeBox.textContent = data.baselineGrade;
  gradeBox.className = `grade-box grade-${String(data.baselineGrade || 'f').toLowerCase()}`;

  $('s2-result-domain').textContent = data.hostname;
  $('s2-result-meta').textContent =
    `인증: ${data.verificationMethod} · 점검 페이지: ${data.scannedPagesCount}개 · 중복 제거: ${data.deduplicatedCount}건 · 소요: ${data.durationMs}ms`;
  const sc = data.severityCounts || { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  $('s2-result-counts').textContent =
    `치명 ${sc.critical} · 높음 ${sc.high} · 보통 ${sc.medium} · 낮음 ${sc.low} · 참고 ${sc.info}`;

  const compBox = $('s2-comparison-box');
  if (data.comparison) {
    const c = data.comparison;
    const sign = c.scoreDelta > 0 ? `+${c.scoreDelta}` : String(c.scoreDelta);
    compBox.hidden = false;
    compBox.textContent =
      `이전 진단 대비 비교: ${c.previousScore}점 -> ${c.currentScore}점 (${sign}점) · 해결된 이슈 ${c.resolvedCount}건 · 새로 발견된 이슈 ${c.newCount}건`;
  } else {
    compBox.hidden = true;
  }

  const runsEl = $('s2-runs-list');
  runsEl.innerHTML = '';
  for (const r of data.engineRuns || []) {
    const div = document.createElement('div');
    div.className = 's2-run-item';
    const strong = document.createElement('strong');
    strong.textContent = `[${r.engine}] `;
    div.append(strong, document.createTextNode(`${r.status}: ${r.message}`));
    runsEl.appendChild(div);
  }

  const pagesDetails = $('s2-pages-details');
  const pagesList = $('s2-pages-list');
  const scannedPages = data.scannedPages || [];
  if (scannedPages.length > 0) {
    pagesDetails.hidden = false;
    $('s2-pages-summary').textContent = `점검한 전체 페이지 목록 보기 (${scannedPages.length}개)`;
    pagesList.innerHTML = '';
    for (const p of scannedPages) {
      const li = document.createElement('li');
      li.textContent = p;
      pagesList.appendChild(li);
    }
  } else {
    pagesDetails.hidden = true;
  }

  const listEl = $('s2-findings-list');
  listEl.innerHTML = '';
  if (!data.findings || data.findings.length === 0) {
    const p = document.createElement('p');
    p.className = 'block-desc';
    p.textContent = '발견된 보안 이슈가 없습니다.';
    listEl.appendChild(p);
    return;
  }

  const sevClassMap = { critical: 'danger', high: 'danger', medium: 'warn', low: 'info', info: 'info' };
  for (const f of data.findings) {
    const row = document.createElement('div');
    row.className = 'check-row';

    const status = document.createElement('span');
    status.className = `status-cell status-${sevClassMap[f.severity] || 'info'}`;
    status.textContent = f.severityLabel;

    const body = document.createElement('div');
    const cat = document.createElement('p');
    cat.className = 'check-cat';
    cat.textContent = `${f.id} · ${f.category}${f.crossVerified ? ' (다중 엔진 교차검증)' : ''}`;

    const summary = document.createElement('p');
    summary.className = 'check-summary';
    summary.textContent = f.title;

    const detail = document.createElement('p');
    detail.className = 'check-detail';
    detail.textContent = `위치: ${f.location} · 탐지 엔진: ${(f.sources || []).join(', ')}${f.evidence ? ` · 근거: ${f.evidence}` : ''}`;

    body.append(cat, summary, detail);
    if (f.remediation) {
      const fix = document.createElement('p');
      fix.className = 'check-fix';
      fix.textContent = `조치 가이드: ${f.remediation}`;
      body.appendChild(fix);
    }
    row.append(status, body);
    listEl.appendChild(row);
  }
}

$('btn-s2-sarif').addEventListener('click', () => {
  if (!lastStage2Sarif) return;
  const blob = new Blob([JSON.stringify(lastStage2Sarif, null, 2)], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `${lastStage2Domain || 'report'}_stage2.sarif.json`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

$('btn-s2-print').addEventListener('click', () => window.print());

async function loadStage2History() {
  const listEl = $('s2-history-list');
  if (!listEl) return;
  try {
    const res = await fetch('/api/stage2/reports');
    const data = await res.json();
    listEl.innerHTML = '';
    const reports = data.reports || [];
    if (reports.length === 0) {
      const p = document.createElement('p');
      p.className = 'helper-text';
      p.textContent = '아직 저장된 2단계 진단 이력이 없습니다.';
      listEl.appendChild(p);
      return;
    }

    for (const rep of reports) {
      const row = document.createElement('div');
      row.className = 'history-row';

      const info = document.createElement('div');
      const title = document.createElement('strong');
      title.textContent = `${rep.hostname} (${rep.baselineScore}점 · ${rep.baselineGrade}등급)`;
      const meta = document.createElement('div');
      meta.className = 'history-meta';
      const dateStr = rep.checkedAt ? new Date(rep.checkedAt).toLocaleString('ko-KR') : '';
      meta.textContent = `${dateStr} · 점검 페이지 ${rep.scannedPagesCount}개 · 이슈 ${rep.findingsCount}건`;
      info.append(title, meta);

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'text-action';
      btn.textContent = getDict(currentLang).loadReport;
      btn.addEventListener('click', async () => {
        try {
          const r = await fetch(`/api/stage2/reports/${encodeURIComponent(rep.filename)}`);
          const full = await r.json();
          if (!r.ok) throw new Error(full.error || '불러오기 실패');
          lastStage2Sarif = full.sarif;
          lastStage2Domain = full.hostname;
          renderStage2Result(full);
          $('s2-result-section').scrollIntoView({ behavior: 'smooth', block: 'start' });
        } catch (err) {
          showStage2Alert(err?.message || '리포트 불러오기 오류');
        }
      });

      row.append(info, btn);
      listEl.appendChild(row);
    }
  } catch {
    // ignore history load errors
  }
}

$('btn-s2-refresh-history').addEventListener('click', loadStage2History);

/* ================= Stage 3: GitHub Pre-Download Safety Scanner ================= */
function showGitHubAlert(msg) {
  const el = $('gh-alert');
  if (!msg) {
    el.hidden = true;
    el.textContent = '';
    return;
  }
  el.textContent = msg;
  el.hidden = false;
}

function renderGitHubResult(data) {
  $('gh-result-section').hidden = false;
  const box = $('gh-verdict-box');
  box.textContent = `${data.score}`;
  const gradeClass = data.verdictLevel === 'pass' ? 'grade-a' : data.verdictLevel === 'warn' ? 'grade-c' : 'grade-f';
  box.className = `grade-box ${gradeClass}`;

  $('gh-result-repo').textContent = data.repoUrl;
  $('gh-result-verdict').textContent = data.verdict;
  $('gh-result-meta').textContent =
    `전체 파일 ${data.totalFiles}개 중 코드 ${data.scannedCodeFiles}개 정적 검사 · 실행파일 ${data.executablesCount}개 · ${data.trivyMessage} · ${(data.durationMs / 1000).toFixed(1)}초`;

  const listEl = $('gh-findings-list');
  listEl.innerHTML = '';

  if (!data.findings || data.findings.length === 0) {
    const p = document.createElement('p');
    p.className = 'block-desc';
    p.textContent = '악성 설치 스크립트, 원격 셸 실행, 난독화, 숨은 실행파일, Trivy 고위험 취약점이 발견되지 않았습니다.';
    listEl.appendChild(p);
    return;
  }

  const sevLabels = { critical: '치명', high: '높음', medium: '보통', low: '낮음' };
  const sevClasses = { critical: 'danger', high: 'danger', medium: 'warn', low: 'info' };

  for (const f of data.findings) {
    const row = document.createElement('div');
    row.className = 'check-row';

    const status = document.createElement('span');
    status.className = `status-cell status-${sevClasses[f.severity] || 'info'}`;
    status.textContent = sevLabels[f.severity] || '참고';

    const body = document.createElement('div');
    const cat = document.createElement('p');
    cat.className = 'check-cat';
    cat.textContent = f.category;

    const summary = document.createElement('p');
    summary.className = 'check-summary';
    summary.textContent = f.title;

    const detail = document.createElement('p');
    detail.className = 'check-detail';
    detail.textContent = `파일: ${f.location}${f.evidence ? ` · 근거: ${f.evidence}` : ''}`;

    body.append(cat, summary, detail);
    if (f.remediation) {
      const fix = document.createElement('p');
      fix.className = 'check-fix';
      fix.textContent = `조치 가이드: ${f.remediation}`;
      body.appendChild(fix);
    }

    row.append(status, body);
    listEl.appendChild(row);
  }
}

async function runGitHubScan(repoUrl) {
  const val = String(repoUrl || '').trim();
  if (!val) {
    showGitHubAlert('점검할 공개 GitHub 저장소 주소를 입력해 주세요.');
    return;
  }
  showGitHubAlert('');
  const btn = $('btn-gh-scan');
  btn.disabled = true;
  btn.textContent = getDict(currentLang).ghScanning;

  try {
    const res = await fetch('/api/github/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ repoUrl: val }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'GitHub 점검 실패');
    renderGitHubResult(data);
    announce(`${data.repoUrl} 사전 안전 점검 완료. ${data.score}점.`);
  } catch (err) {
    showGitHubAlert(err?.message || 'GitHub 점검 중 오류가 발생했습니다.');
  } finally {
    btn.disabled = false;
    btn.textContent = getDict(currentLang).ghBtn;
  }
}

$('gh-scan-form').addEventListener('submit', (e) => {
  e.preventDefault();
  runGitHubScan($('gh-repo-input').value);
});

document.querySelectorAll('[data-gh-example]').forEach((btn) => {
  btn.addEventListener('click', () => {
    const url = btn.dataset.ghExample;
    $('gh-repo-input').value = url;
    runGitHubScan(url);
  });
});

$('btn-gh-print').addEventListener('click', () => window.print());

$('btn-copy-token').addEventListener('click', async () => {
  const text = $('ownership-token').textContent;
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    announce('소유권 인증 TXT 값을 복사했습니다.');
  } catch {
    showAlert('클립보드 복사에 실패했습니다.');
  }
});
