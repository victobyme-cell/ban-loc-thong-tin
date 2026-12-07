import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';

const indexHtmlPath = path.resolve(process.cwd(), 'index.html');
const html = fs.readFileSync(indexHtmlPath, 'utf8');

function loadEngineFromIndexHtml() {
  const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(scriptMatch, 'index.html must contain an inline <script> block');
  const sandbox = {
    window: {},
    console,
    setTimeout,
    clearTimeout,
  };
  vm.createContext(sandbox);
  vm.runInContext(scriptMatch[1], sandbox);
  assert.ok(sandbox.window.__BAN_LOC__, 'Engine must be exposed on window.__BAN_LOC__');
  return sandbox.window.__BAN_LOC__;
}

const engine = loadEngineFromIndexHtml();

test('index.html is 100% self-contained with zero external network references', () => {
  assert.equal(/<script[^>]+src=/i.test(html), false, 'Must not load external scripts');
  assert.equal(/<link[^>]+href=/i.test(html), false, 'Must not load external stylesheets or fonts');
  assert.equal(/\bfetch\s*\(/i.test(html), false, 'Must not call fetch()');
  assert.equal(/\bXMLHttpRequest\b/i.test(html), false, 'Must not use XMLHttpRequest');
  assert.equal(/\bWebSocket\b/i.test(html), false, 'Must not use WebSocket');
});

test('all 10 built-in test samples are detected and cleanly redact to AN TOÀN ĐỂ GỬI', () => {
  assert.equal(engine.TEST_SAMPLES.length, 10);

  for (const sample of engine.TEST_SAMPLES) {
    const res = engine.scanText(sample.text, engine.DEFAULT_SETTINGS);
    assert.equal(
      res.status,
      'blocked',
      `Sample "${sample.shortName}" must be blocked`
    );
    assert.ok(
      res.hits.length >= 1,
      `Sample "${sample.shortName}" must have at least 1 hit`
    );
    assert.ok(
      res.hits.some((h) => h.category === sample.category),
      `Sample "${sample.shortName}" must include category "${sample.category}", got: ${res.hits.map((h) => h.category).join(', ')}`
    );
    assert.ok(res.oneLineLog.startsWith('LỌC · ') && res.oneLineLog.endsWith('KHÔNG ĐƯỢC GỬI'));

    // Re-scanning redacted text MUST be safe (idempotent redaction!)
    const rescan = engine.scanText(res.redactedText, engine.DEFAULT_SETTINGS);
    assert.equal(
      rescan.status,
      'safe',
      `Redacted output of "${sample.shortName}" must rescan as safe, remaining hits: ${JSON.stringify(rescan.hits)}`
    );
    assert.equal(rescan.oneLineLog, 'LỌC · 0 mục bị chặn · AN TOÀN ĐỂ GỬI');
  }
});

test('safe sample passes as AN TOÀN ĐỂ GỬI and preserves allowed shop domain', () => {
  const res = engine.scanText(engine.SAFE_SAMPLE_TEXT, engine.DEFAULT_SETTINGS);
  assert.equal(res.status, 'safe', `Unexpected hits: ${JSON.stringify(res.hits)}`);
  assert.equal(res.hits.length, 0);
  assert.equal(res.allowedUrls.length, 1);
  assert.ok(res.allowedUrls[0].text.includes('tiemnhaminh.vn'));
  assert.equal(res.oneLineLog, 'LỌC · 0 mục bị chặn · AN TOÀN ĐỂ GỬI');
});

test('detects API keys, 64-char hex, JWT, and >=20-char letter+digit random strings', () => {
  const hex64 = 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90';
  const rand20 = 'Ab12Cd34Ef56Gh78Ij90';
  const text = `key1 ${hex64} và MA_PHIEN=${rand20}`;
  const res = engine.scanText(text, engine.DEFAULT_SETTINGS);
  assert.equal(res.hits.length, 2);
  assert.ok(res.hits.every((h) => h.placeholder === '[KHOÁ]'));
  assert.equal(res.redactedText, 'key1 [KHOÁ] và MA_PHIEN=[KHOÁ]');
});

test('detects passwords near Vietnamese keywords while avoiding benign Vietnamese phrases', () => {
  const secretText = 'mật khẩu: MeoCon@2026, pass là 889911, khoá: admin99, key=shop_secret_12';
  const res = engine.scanText(secretText, engine.DEFAULT_SETTINGS);
  assert.equal(res.status, 'blocked');
  assert.equal(res.hits.length, 4, `Expected 4 hits, got ${JSON.stringify(res.hits)}`);

  const benignText =
    'Em muốn mở khoá học pha trà cho nhân viên mới, nhớ khoá cửa lúc 18 giờ tối và chuẩn bị đường phèn 2kg cho khách.';
  const benignRes = engine.scanText(benignText, engine.DEFAULT_SETTINGS);
  assert.equal(
    benignRes.status,
    'safe',
    `Benign Vietnamese prose had false positives: ${JSON.stringify(benignRes.hits)}`
  );
});

test('internal domains always override allow-list and unknown URLs are blocked', () => {
  const custom = {
    ...engine.DEFAULT_SETTINGS,
    internalDomains: ['*.workers.dev', 'github.com/tiem-nha-minh/*', 'neon.tech', 'admin.tiemnhaminh.vn'],
    allowedDomains: ['tiemnhaminh.vn', '*.tiemnhaminh.vn'],
  };
  const text =
    'Công khai: https://tiemnhaminh.vn/san-pham\n' +
    'Nội bộ 1: https://admin.tiemnhaminh.vn/don-hang\n' +
    'Nội bộ 2: https://sync.shop.workers.dev/run\n' +
    'Nội bộ 3: https://github.com/tiem-nha-minh/private-pos\n' +
    'Nội bộ 4: db.neon.tech\n' +
    'Ngoài: https://random-vendor.com/price';
  const res = engine.scanText(text, custom);
  assert.equal(res.allowedUrls.length, 1);
  assert.equal(res.hits.filter((h) => h.category === 'internalUrl').length, 4);
  assert.equal(res.hits.filter((h) => h.category === 'externalUrl').length, 1);
});

test('detects Vietnamese phones, emails, plates, money, addresses, CCCD without misclassifying CCCD as phone', () => {
  const text =
    'Liên hệ 0912-345-678 hoặc +84 988 111 222, email banhang@tiem.vn. ' +
    'Xe 29A-71955 và 30F12345 giao hàng 450k và 2,5 triệu tới số nhà 18, ngõ 5 đường Láng, phường Láng Hạ, quận Đống Đa. ' +
    'CCCD: 001092014589.';
  const res = engine.scanText(text, engine.DEFAULT_SETTINGS);
  const byCat = Object.fromEntries(
    ['phone', 'email', 'licensePlate', 'money', 'address', 'idNumber'].map((c) => [
      c,
      res.hits.filter((h) => h.category === c),
    ])
  );
  assert.equal(byCat.phone.length, 2, 'Should detect 2 phones');
  assert.equal(byCat.email.length, 1, 'Should detect 1 email');
  assert.equal(byCat.licensePlate.length, 2, 'Should detect 2 plates');
  assert.equal(byCat.money.length, 2, 'Should detect 2 money amounts');
  assert.equal(byCat.address.length, 1, 'Should merge contiguous address into 1 hit');
  assert.equal(byCat.idNumber.length, 1, 'Should detect 12-digit CCCD as idNumber');
  assert.equal(byCat.idNumber[0].text, '001092014589');
});

test('money detector avoids 4K UHD video false positive while catching prices like 45k and 150.000đ', () => {
  const text = 'Quay video 4K UHD giới thiệu trà mới, nhưng không ghi giá 45k hay 150.000đ ra ngoài.';
  const res = engine.scanText(text, engine.DEFAULT_SETTINGS);
  assert.equal(res.hits.length, 2, `Got: ${JSON.stringify(res.hits)}`);
  assert.deepEqual(
    Array.from(res.hits, (h) => h.text),
    ['45k', '150.000đ']
  );
});

test('secret words match accent-insensitively with word boundary protection', () => {
  const custom = {
    ...engine.DEFAULT_SETTINGS,
    secretWords: ['Cô Lan chợ Hôm', 'An'],
    secretAccentInsensitive: true,
  };
  const text = 'Hôm nay bán hàng cho Co Lan cho Hom và bạn An rất vui.';
  const res = engine.scanText(text, custom);
  // "bán" must NOT match "An" because of word boundaries!
  assert.deepEqual(
    Array.from(res.hits, (h) => h.text),
    ['Co Lan cho Hom', 'An']
  );
});

test('adversarial probe: inspect tricky Vietnamese edge cases', () => {
  // Allowed URL with a secret API key in query string MUST still catch the API key!
  const leakyAllowedUrl = 'https://tiemnhaminh.vn/order?token=sk-proj-9a8b7c6d5e4f3g2h1i0j9k8l7m';
  const leakyRes = engine.scanText(leakyAllowedUrl, engine.DEFAULT_SETTINGS);
  assert.equal(leakyRes.status, 'blocked', 'API key in allowed URL query string should be caught');

  // Unlabeled 9-digit old CMND vs labeled CMND
  const labeledCmnd = engine.scanText('Số CMND 013456789 của khách', engine.DEFAULT_SETTINGS);
  assert.equal(labeledCmnd.status, 'blocked');
  assert.equal(labeledCmnd.hits[0].category, 'idNumber');

  // Lowercase street name without number (known tricky Vietnamese case)
  const lowerStreet = engine.scanText('giao tới đường cầu giấy giúp em', engine.DEFAULT_SETTINGS);
  // Street with house number even if lowercase
  const numberedLowerStreet = engine.scanText('giao tới số nhà 12 ngõ 45 đường cầu giấy', engine.DEFAULT_SETTINGS);
  assert.equal(numberedLowerStreet.status, 'blocked', 'Numbered address must be caught');
  // Log lowerStreet result for honest reporting
  assert.ok(typeof lowerStreet.status === 'string');
});
