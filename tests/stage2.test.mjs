import test from 'node:test';
import assert from 'node:assert/strict';
import { deduplicateFindings, buildSarifReport } from '../src/stage2/deduplicator.mjs';
import {
  extractSameOriginPaths,
  extractSitemapPaths,
  normalizeUrlPattern,
  looksLikeSpaShell,
  sanitizeSessionCookie,
} from '../src/stage2/site-crawler.mjs';
import { getOwnershipChallenge } from '../src/stage2/ownership.mjs';
import {
  detectEngineStatus,
  runStage2Assessment,
  validateRepoUrl,
  stageUploadedZip,
  compareWithPreviousReport,
  validateUnixZipListing,
} from '../src/stage2/orchestrator.mjs';

test('deduplicateFindings: 다중 엔진에서 동일 위치·동일 이슈가 잡히면 1건으로 병합하고 교차검증 표시한다', () => {
  const raw = [
    {
      source: 'deep-crawler',
      severity: 'medium',
      category: '비암호화 폼',
      title: '로그인 폼 평문 전송',
      location: 'https://shop.kr/login/',
      evidence: 'http://shop.kr/auth',
      remediation: 'https로 변경',
      fingerprint: 'insecure-form:http://shop.kr/auth',
    },
    {
      source: 'nuclei',
      severity: 'high',
      category: '비암호화 폼',
      title: 'Insecure Login Form',
      location: 'https://shop.kr/login',
      evidence: 'template:insecure-form',
      remediation: '',
      fingerprint: 'insecure-form:http://shop.kr/auth',
    },
    {
      source: 'strix',
      severity: 'critical',
      category: '인증 우회',
      title: '관리자 API 권한 검증 누락',
      location: 'https://shop.kr/api/admin',
      evidence: 'HTTP 200 without session',
      remediation: '세션/권한 미들웨어 적용',
      fingerprint: 'auth-bypass:/api/admin',
    },
  ];

  const res = deduplicateFindings(raw);
  assert.equal(res.rawCount, 3);
  assert.equal(res.deduplicatedCount, 1);
  assert.equal(res.findings.length, 2);

  // Sorted critical -> high
  assert.equal(res.findings[0].severity, 'critical');
  assert.equal(res.findings[1].severity, 'high');
  assert.equal(res.findings[1].crossVerified, true);
  assert.deepEqual(res.findings[1].sources, ['deep-crawler', 'nuclei']);

  const sarif = buildSarifReport({ hostname: 'shop.kr', findings: res.findings });
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].results.length, 2);
});

test('extractSameOriginPaths & extractSitemapPaths: 동일 도메인 페이지만 추출하고 정적 파일과 외부 링크는 제외한다', () => {
  const html = `
    <a href="/login">로그인</a>
    <a href="https://shop.kr/order">주문</a>
    <a href="https://evil.com/phish">외부</a>
    <a href="/logo.png">이미지</a>
    <a href="mailto:a@shop.kr">메일</a>
  `;
  const paths = extractSameOriginPaths(html, 'shop.kr');
  assert.deepEqual(paths.sort(), ['/login', '/order']);

  const xml = `
    <urlset>
      <url><loc>https://shop.kr/mypage</loc></url>
      <url><loc>https://other.kr/x</loc></url>
      <url><loc>https://shop.kr/brochure.pdf</loc></url>
    </urlset>
  `;
  assert.deepEqual(extractSitemapPaths(xml, 'shop.kr'), ['/mypage']);
});

test('normalizeUrlPattern: 숫자·날짜·UUID·해시 세그먼트를 패턴으로 통합해 반복 상품/게시글을 중복 제거한다', () => {
  assert.equal(normalizeUrlPattern('/product/12345'), '/product/:num');
  assert.equal(normalizeUrlPattern('/product/99999'), '/product/:num');
  assert.equal(normalizeUrlPattern('/news/2026-12-14/notice'), '/news/:date/notice');
  assert.equal(normalizeUrlPattern('/order/550e8400-e29b-41d4-a716-446655440000'), '/order/:uuid');
  assert.equal(normalizeUrlPattern('/login'), '/login');
});

test('Stage 2 보안 게이트: 법적 동의 미체크 또는 소유권 미인증 도메인은 실행을 차단한다', async () => {
  const challenge = getOwnershipChallenge('example.com');
  assert.equal(challenge.verified, false);
  assert.match(challenge.token, /^smb-sec-verify=/);

  await assert.rejects(
    () => runStage2Assessment({ domain: 'example.com', agreedTerms: false }),
    /동의에 체크/
  );
  await assert.rejects(
    () => runStage2Assessment({ domain: 'example.com', agreedTerms: true }),
    /소유권 인증이 완료되지 않았습니다/
  );
});

test('detectEngineStatus: 5개 역할 분리 엔진 목록을 반환한다', async () => {
  const res = await detectEngineStatus();
  assert.equal(res.engines.length, 5);
  assert.equal(res.engines.find((e) => e.id === 'stage1-passive').installed, true);
  assert.equal(res.engines.find((e) => e.id === 'deep-crawler').installed, true);
});

test('validateRepoUrl: 공개 GitHub/GitLab HTTPS 저장소만 허용하고 위험 입력을 차단한다', () => {
  assert.equal(validateRepoUrl(''), null);
  assert.equal(validateRepoUrl('https://github.com/kangyou04/upscale-web.git'), 'https://github.com/kangyou04/upscale-web');
  assert.throws(() => validateRepoUrl('http://github.com/a/b'), /https:\/\//);
  assert.throws(() => validateRepoUrl('https://evil.com/a/b'), /GitHub/);
  assert.throws(() => validateRepoUrl('https://github.com/a/b;rm -rf /'), /저장소 경로/);
});

test('compareWithPreviousReport: 이전 진단 대비 점수 변화와 해결·신규 이슈 수를 계산한다', () => {
  const prev = {
    checkedAt: '2026-12-13T00:00:00Z',
    baselineScore: 78,
    findings: [
      { category: '헤더', location: 'https://a.kr', title: 'HSTS 누락' },
      { category: '이메일', location: 'https://a.kr', title: 'SPF 누락' },
    ],
  };
  const curr = {
    checkedAt: '2026-12-14T00:00:00Z',
    baselineScore: 94,
    findings: [
      { category: '헤더', location: 'https://a.kr', title: 'HSTS 누락' },
    ],
  };
  const diff = compareWithPreviousReport(prev, curr);
  assert.equal(diff.scoreDelta, 16);
  assert.equal(diff.resolvedCount, 1);
  assert.equal(diff.newCount, 0);
});

test('stageUploadedZip: ZIP 시그니처가 아닌 파일이나 빈 파일은 거부한다', async () => {
  await assert.rejects(() => stageUploadedZip({ filename: 'fake.zip', buffer: new Uint8Array([1, 2, 3, 4]) }), /유효한 ZIP/);
  await assert.rejects(() => stageUploadedZip({ filename: 'empty.zip', buffer: new Uint8Array([]) }), /30MB/);
});

test('looksLikeSpaShell & sanitizeSessionCookie: SPA 껍데기 감지와 쿠키 CRLF 제거를 검증한다', () => {
  assert.equal(looksLikeSpaShell('<div id="root"></div><script type="module" src="/app.js"></script>', 0), true);
  assert.equal(looksLikeSpaShell('<div id="root"></div>', 5), false);
  assert.equal(sanitizeSessionCookie('sid=123\r\nX-Evil: 1'), 'sid=123X-Evil: 1');
  assert.equal(sanitizeSessionCookie('   '), '');
});

test('validateUnixZipListing: macOS/Linux unzip 목록에서 정상 ZIP은 통과하고 Zip-Slip과 Zip-Bomb을 차단한다', () => {
  const okList = [
    'Archive:  source.zip',
    '  Length      Date    Time    Name',
    '---------  ---------- -----   ----',
    '     1024  2026-12-15 10:00   src/index.js',
    '      512  2026-12-15 10:00   package.json',
  ].join('\n');
  const res = validateUnixZipListing(okList);
  assert.equal(res.entryCount, 2);
  assert.equal(res.totalBytes, 1536);

  const slipList = '     1024  2026-12-15 10:00   ../../etc/passwd\n';
  assert.throws(() => validateUnixZipListing(slipList), /Zip-Slip/);

  const bombList = '200000000  2026-12-15 10:00   huge.bin\n';
  assert.throws(() => validateUnixZipListing(bombList), /Zip-Bomb/);
});
