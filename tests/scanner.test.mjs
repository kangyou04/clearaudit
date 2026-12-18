import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseTargetUrl,
  normalizeDomain,
  isPrivateOrReservedIp,
  isManagedSubdomain,
  detectPlatform,
  analyzeHtmlPassive,
  analyzeRobotsTxt,
  evaluateFindings,
  generateVerificationToken,
} from '../src/scanner.mjs';

test('normalizeDomain: 다양한 URL 입력을 정규화하고 IP나 잘못된 형식을 차단한다', () => {
  assert.equal(normalizeDomain('Example.COM'), 'example.com');
  assert.equal(normalizeDomain('https://myshop.co.kr/products?id=1'), 'myshop.co.kr');
  assert.equal(normalizeDomain('  http://test.kr/  '), 'test.kr');

  assert.throws(() => normalizeDomain(''), /입력해 주세요/);
  assert.throws(() => normalizeDomain('127.0.0.1'), /도메인 이름/);
  assert.throws(() => normalizeDomain('localhost'), /유효한 도메인/);
});

test('isPrivateOrReservedIp: 사설망·로컬·클라우드 메타데이터 IP를 차단하고 공인 IP만 허용한다', () => {
  for (const blocked of [
    '127.0.0.1',
    '10.0.0.5',
    '172.16.10.1',
    '192.168.0.1',
    '169.254.169.254',
    '::1',
    'fc00::1',
    'fe80::1',
    '::ffff:127.0.0.1',
  ]) {
    assert.equal(isPrivateOrReservedIp(blocked), true, `${blocked}는 차단되어야 합니다.`);
  }

  for (const allowed of ['8.8.8.8', '1.1.1.1', '93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946']) {
    assert.equal(isPrivateOrReservedIp(allowed), false, `${allowed}는 허용되어야 합니다.`);
  }
});

test('evaluateFindings: 모든 보안 설정이 갖춰진 사이트는 100점 A등급(10항목 안전)을 받는다', () => {
  const result = evaluateFindings({
    hostname: 'safe-shop.co.kr',
    httpRedirect: { redirectsToHttps: true, finalUrl: 'https://safe-shop.co.kr/' },
    tlsInfo: {
      available: true,
      authorized: true,
      protocol: 'TLSv1.3',
      issuer: "Let's Encrypt",
      daysRemaining: 65,
    },
    headers: {
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'x-frame-options': 'DENY',
      'x-content-type-options': 'nosniff',
      'set-cookie': ['sid=abc; Secure; HttpOnly; SameSite=Lax'],
      server: 'cloudflare',
    },
    dnsEmail: {
      spfRecord: 'v=spf1 include:_spf.google.com -all',
      dmarcRecord: 'v=DMARC1; p=reject;',
      dmarcPolicy: 'reject',
    },
    html: '<html><head><title>Safe</title></head><body><h1>OK</h1></body></html>',
    robotsTxt: 'User-agent: *\nAllow: /\n',
  });

  assert.equal(result.score, 100);
  assert.equal(result.grade, 'A');
  assert.equal(result.checks.length, 10);
  assert.equal(result.statusCounts.pass, 10);
  assert.match(result.requestMessage, /100점\(A등급/);
});

test('evaluateFindings: HTML 시크릿 노출·혼합콘텐츠·구버전 jQuery·위험 CORS·robots.txt 노출을 모두 탐지한다', () => {
  const dirtyHtml = `
    <html>
      <head>
        <meta name="generator" content="WordPress 5.8.1">
        <script src="http://cdn.insecure.kr/app.js"></script>
        <script src="/js/jquery-1.12.4.min.js"></script>
      </head>
      <body>
        <form action="http://old-shop.co.kr/login"></form>
        <script>const k = "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789";</script>
      </body>
    </html>
  `;
  const dirtyRobots = 'User-agent: *\nDisallow: /admin/\nDisallow: /backup.zip\n';

  const result = evaluateFindings({
    hostname: 'old-shop.co.kr',
    httpRedirect: { redirectsToHttps: false, finalUrl: 'http://old-shop.co.kr/' },
    tlsInfo: {
      available: true,
      authorized: false,
      protocol: 'TLSv1.1',
      issuer: 'Self-Signed',
      daysRemaining: -5,
    },
    headers: {
      'access-control-allow-origin': '*',
      'access-control-allow-credentials': 'true',
      server: 'Apache/2.4.41 (Ubuntu)',
      'x-powered-by': 'PHP/7.4.3',
    },
    dnsEmail: { spfRecord: null, dmarcRecord: null, dmarcPolicy: null },
    html: dirtyHtml,
    robotsTxt: dirtyRobots,
  });

  assert.equal(result.grade, 'F');
  assert.ok(result.platforms.includes('워드프레스(WordPress)'));
  assert.equal(result.checks.find((c) => c.id === 'cookies-cors').status, 'danger');
  assert.equal(result.checks.find((c) => c.id === 'mixed-content').status, 'warn');
  assert.equal(result.checks.find((c) => c.id === 'client-secrets').status, 'danger');
  assert.equal(result.checks.find((c) => c.id === 'outdated-libs').status, 'warn');
  assert.equal(result.checks.find((c) => c.id === 'robots-txt').status, 'info');
  assert.match(result.requestMessage, /API 키/);
});

test('호스팅 기본 서브도메인(*.pages.dev) + Cloudflare Pages 맞춤 가이드를 제공한다', () => {
  assert.equal(isManagedSubdomain('upscale-8yz.pages.dev'), true);
  assert.equal(isManagedSubdomain('myshop.imweb.me'), true);
  assert.equal(isManagedSubdomain('myshop.co.kr'), false);

  const result = evaluateFindings({
    hostname: 'upscale-8yz.pages.dev',
    httpRedirect: { redirectsToHttps: true, finalUrl: 'https://upscale-8yz.pages.dev/' },
    tlsInfo: {
      available: true,
      authorized: true,
      protocol: 'TLSv1.3',
      issuer: "Let's Encrypt",
      daysRemaining: 79,
    },
    headers: {
      'content-security-policy': "default-src 'self'",
      'x-frame-options': 'SAMEORIGIN',
      'x-content-type-options': 'nosniff',
      server: 'cloudflare',
    },
    dnsEmail: { spfRecord: null, dmarcRecord: null, dmarcPolicy: null },
    html: '<html><body>Zero Work Studio</body></html>',
    robotsTxt: '',
  });

  assert.equal(result.score, 94);
  assert.equal(result.grade, 'A');
  assert.ok(result.platforms.includes('Cloudflare Pages'));
  const headerCheck = result.checks.find((c) => c.id === 'headers');
  assert.match(headerCheck.fixGuide, /_headers/);
  const emailCheck = result.checks.find((c) => c.id === 'email-auth');
  assert.equal(emailCheck.statusLabel, '참고');
  assert.ok(!result.requestMessage.includes('이메일 사칭 방지'));
});

test('parseTargetUrl: 하위 페이지 경로(/login 등)를 유지하고 경로 탈출(..)은 차단한다', () => {
  assert.deepEqual(parseTargetUrl('myshop.co.kr/login?tab=1#top'), {
    hostname: 'myshop.co.kr',
    targetPath: '/login?tab=1',
    displayTarget: 'myshop.co.kr/login?tab=1',
  });
  assert.deepEqual(parseTargetUrl('https://myshop.co.kr'), {
    hostname: 'myshop.co.kr',
    targetPath: '/',
    displayTarget: 'myshop.co.kr',
  });
  assert.throws(() => parseTargetUrl('myshop.co.kr/a/..%2fsecret/..'), /허용되지 않는 경로/);
});

test('detectPlatform / analyzeHtmlPassive / analyzeRobotsTxt / generateVerificationToken 동작 검증', () => {
  assert.ok(detectPlatform({ hostname: 'shop.kr', html: '<script src="https://cdn.imweb.me/x.js"></script>' }).includes('아임웹(Imweb)'));
  assert.deepEqual(analyzeRobotsTxt('Disallow: /phpmyadmin\nDisallow: /public\n').exposedPaths, ['/phpmyadmin']);
  assert.equal(analyzeHtmlPassive('<img src="http://example.com/a.png">').mixedMedia.length, 1);
  assert.match(generateVerificationToken('myshop.co.kr'), /^smb-sec-verify=[a-f0-9]{16}$/);
  assert.match(analyzeHtmlPassive('<script type="module" src="/@vite/client"></script>').exposedDevServer || '', /Vite/);
  assert.equal(analyzeHtmlPassive('<script type="module" src="/assets/index.js"></script>').exposedDevServer, null);
});
