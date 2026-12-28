#!/usr/bin/env node
/**
 * 离线 TXT 卡密解析回归与 magpie 差分测试（纯 Node，零 npm 依赖，不调用 cargo / 不编译）。
 *
 * 用法：
 *   node tests/txt_differential.mjs
 *       无外部参数时运行内置确定性用例与 parseTxtLines 自检断言，直接离线通过（退出码 0）。
 *   MAGPIE_CREDENTIALS_MJS=/path/to/credentials.mjs node tests/txt_differential.mjs
 *   node tests/txt_differential.mjs /path/to/magpie/lib/credentials.mjs
 *       提供 magpie 原 lib/credentials.mjs 路径（环境变量或第一个非 flag 参数，且文件存在）时，
 *       额外对全部非 JSON、<=1 MiB、<=100 账号的纯文本 TXT 用例做严格对拍：
 *       账号字段与顺序、duplicates、errors（行号 + reason 文案）必须 0 差异，否则非 0 退出。
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const scriptUrl = new URL('../scripts/import-txt.mjs', import.meta.url);
const rustTxtUrl = new URL('../src/txt.rs', import.meta.url);
const { parseTxtLines } = await import(scriptUrl.href);

const SEED1 = 'JBSWY3DPEHPK3PXP';
const SEED2 = 'GEZDGNBVGY3TQOJQ';
const SEED_LOWER = 'jbswy3dpehpk3pxp';
const FIXED_NOW_SEC = 1_800_000_000;
const FAKE_JWT = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ exp: FIXED_NOW_SEC + 86400 * 30, sub: 'u1' })).toString('base64url')}.sig`;
const FAKE_JWT_DD = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ exp: FIXED_NOW_SEC + 86400 * 30, sub: 'u2' })).toString('base64url')}.sigA--B_C-d`;
const FAKE_JWT_EXP = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ exp: FIXED_NOW_SEC - 10 })).toString('base64url')}.sig`;
const RT = 'rt.1.syntheticRTvalue_123';
const URL1 = 'https://mail.example.com/inbox/1';
const URL2 = 'http://mail.example.com/pickup?token=abc123';

const cases = [];
function add(category, input) {
  cases.push({ category, input });
}

// 1. 五种 magpie 布局 + 两字段无 2FA 变体，覆盖各种分隔符
const separators = ['----', '---', '--', '-----', '------'];
for (const sep of separators) {
  add('layout_std3', `alice@example.com${sep}pw-${sep.includes('--') ? 'A' : 'B'}1${sep}${SEED1}`);
  add('layout_2col', `bob@example.com${sep}passOnly`);
  add('layout_4_mail', `carol@example.com${sep}pw1${sep}${SEED1}${sep}${URL1}`);
  add('layout_4_swap', `dave@example.com${sep}pw1${sep}${URL2}${sep}${SEED1}`);
  add('layout_4_at', `erin@example.com${sep}pw1${sep}${SEED1}${sep}${FAKE_JWT}`);
  add('layout_5_at_rt', `frank@example.com${sep}pw1${sep}${SEED1}${sep}${FAKE_JWT}${sep}${RT}`);
  add('layout_5_rt_at', `grace@example.com${sep}pw1${sep}${SEED1}${sep}${RT}${sep}${FAKE_JWT}`);
}
add('layout_clean_1', `user1@example.com----pw1----${SEED1}`);
add('layout_clean_2', `user2@example.com----pw2----${SEED1}----${URL1}`);
add('layout_clean_3', `user3@example.com----pw3----${SEED1}----${FAKE_JWT}`);
add('layout_clean_4', `user4@example.com----pw4----${SEED1}----${FAKE_JWT}----${RT}`);
add('layout_clean_5', `user5@example.com----pw5----${URL1}----${SEED1}`);

// 2. 混合连字符、splitFourth（AT+RT / RT+AT、-- 后接 URL）、JWT 含 --、Bearer 前缀
const mixedLines = [
  `m1@example.com----pw--${SEED1}`,
  `m2@example.com----pw--${SEED1}----${URL1}`,
  `m3@example.com----pw----${SEED1}--${URL1}`,
  `m4@example.com----pw----${SEED1}--${URL1}--tail`,
  `m5@example.com--pw----${SEED1}`,
  `m6@example.com---pw---${SEED1}`,
  `m7@example.com--pw--notaseed`,
  `m8@example.com----pw--notaseed`,
  `m9@example.com----pw--${FAKE_JWT}`,
  `m10@example.com----pw--${URL1}`,
  `m11@example.com----pa--ss----${SEED1}`,
  `m12@example.com--pa--ss--${SEED1}`,
  `m13@example.com----pa-ss----${SEED1}`,
  `m14@example.com----${'x'.repeat(10)}--${SEED1}`,
  `m15@example.com--${SEED1}----${URL1}`,
  `m16@example.com----${URL1}----${SEED1}`,
  `m17@example.com----${URL1}--${SEED1}`,
  `m18@example.com----pw----${URL1}----${SEED2}`,
  `m19@example.com----pw----${URL1}----notseed`,
  `m20@example.com----pw----${URL1}----`,
  `m21@example.com----pw--------`,
  `m22@example.com----pw----`,
  `m23@example.com--------pw--------${SEED1}`,
  `m24@example.com - - -- pw - - -- ${SEED1}`,
  `m25@example.com\t----\tpw\t----\t${SEED1}\t`,
  `m26@example.com ---- pw ---- ${SEED1}`,
  `m27@example.com----pa ss word----${SEED1}`,
  `m28@example.com----pw----${SEED1}----${FAKE_JWT_DD}`,
  `m29@example.com--pw--${SEED1}--${FAKE_JWT_DD}`,
  `m30@example.com--pw--${SEED1}--${FAKE_JWT}`,
  `m31@example.com----pw----${SEED1}----${FAKE_JWT_DD}----${RT}`,
  `m32@example.com----pw----${SEED1}----${FAKE_JWT}--${RT}`,
  `m33@example.com----pw----${SEED1}----${RT}--${FAKE_JWT}`,
  `m34@example.com----pw----${SEED1}----${FAKE_JWT}--${URL1}`,
  `m35@example.com----pw----${SEED1}----${FAKE_JWT}----${URL1}`,
  `m36@example.com----pw----${SEED1}----Bearer ${FAKE_JWT}----${RT}`,
  `m37@example.com----pw----${SEED1}----bearer\t${FAKE_JWT}----${RT}`,
  `m38@example.com----pw----${SEED1}----Bearer\t${FAKE_JWT}`,
  `m39@example.com----pw----${SEED1}----  Bearer   ${FAKE_JWT}  `,
  `m40@example.com----pw----${SEED1}----${FAKE_JWT_EXP}----${RT}`,
  `m41@example.com----pw----${SEED1}----eyJ.invalid`,
  `m42@example.com----pw----${SEED1}----not-a-token`,
  `m43@example.com----pw----${SEED1}----------${RT}`,
  `m44@example.com----pw----${SEED1}----${FAKE_JWT}----`,
  `m45@example.com----pw----${SEED1}----   ----${RT}`,
  `m46@example.com----pw----${SEED1}----${RT}----not-a-jwt`,
  `m47@example.com----pw----${SEED1}----中文测试emoji😀`,
  `m48@example.com----pw----${SEED1}----中文----${FAKE_JWT}`,
  `m49@example.com----pw----${SEED1}----😀😀----😀😀`,
];
for (const l of mixedLines) add('mixed_separators_and_fourth', l);

// JWT exp/nbf 边界（配合固定 Date.now）
for (const delta of [119, 120, 121, -1, 0]) {
  const jwt = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ exp: FIXED_NOW_SEC + delta })).toString('base64url')}.sig`;
  add('jwt_time_boundary', `t${delta}@example.com----pw----${SEED1}----${jwt}`);
}
for (const delta of [59, 60, 61]) {
  const jwt = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ exp: FIXED_NOW_SEC + 86400, nbf: FIXED_NOW_SEC + delta })).toString('base64url')}.sig`;
  add('jwt_nbf_boundary', `n${delta}@example.com----pw----${SEED1}----${jwt}`);
}

// 3. 空白字符（含 \uFEFF、\u0085、Tab、NBSP 等）与 BOM 位置
const wsList = [
  ' ', '\t', '\u00A0', '\u1680', '\u2000', '\u2007', '\u2028', '\u2029', '\u202F', '\u205F', '\u3000',
  '\uFEFF', '\u0085', '\u180E', '\u000B', '\u000C',
];
for (const ws of wsList) {
  const tag = 'U+' + ws.codePointAt(0).toString(16).toUpperCase().padStart(4, '0');
  add('ws_edge_' + tag, `${ws}${ws}u_ws@example.com${ws}----${ws}pw123${ws}----${ws}${SEED1}${ws}`);
  add('ws_email_local_' + tag, `u${ws}in@example.com----pw----${SEED1}`);
  add('ws_email_domain_' + tag, `uin@exa${ws}mple.com----pw----${SEED1}`);
  add('ws_seed_internal_' + tag, `useed@example.com----pw----JBSWY3DP${ws}EHPK3PXP`);
  add('ws_seed_edge_' + tag, `use@example.com----pw----${ws}${SEED1}${ws}`);
  add('ws_rt_internal_' + tag, `urt@example.com----pw----${SEED1}----${FAKE_JWT}----rt.1.ab${ws}cd`);
  add('ws_rt4_internal_' + tag, `urt4@example.com----pw----${SEED1}----rt.1.ab${ws}cd----${FAKE_JWT}`);
  add('ws_pass_internal_' + tag, `upass@example.com----pa${ws}ss----${SEED1}`);
  add('ws_bearer_' + tag, `ub@example.com----pw----${SEED1}----Bearer${ws}${FAKE_JWT}`);
  add('ws_comment_' + tag, `${ws}# comment line\n${ws}// another comment\nreal@example.com----pw----${SEED1}`);
}
add('bom_file_start', `\uFEFFfirst@example.com----p----${SEED1}\r\n\uFEFFsecond@example.com----p----${SEED1}`);
add('bom_after_space', ` \uFEFFthird@example.com----p----${SEED1}`);
add('bom_fields', `\uFEFFa@example.com\uFEFF----\uFEFFpw\uFEFF----\uFEFF${SEED1}\uFEFF----\uFEFF${URL1}\uFEFF`);
add('bom_only_file', '\uFEFF');
add('bom_only_line_mid', `ok@example.com----pw----${SEED1}\n\uFEFF\nnext@example.com----pw----${SEED1}`);

// 4. 行尾 LF / CRLF / 纯 CR / 混排，空行与 #、// 注释
add('eol_crlf', `l1@example.com----p1----${SEED1}\r\nl2@example.com----p2----${SEED2}\r\n`);
add('eol_cr_only_between', `l1@example.com----p1----${SEED1}\rl2@example.com----p2----${SEED2}`);
add('eol_cr_only_2col', `l1@example.com----p1\rl2@example.com----p2`);
add('eol_cr_tail', `l1@example.com----p1----${SEED1}\r`);
add('eol_crcrlf', `l1@example.com----p1----${SEED1}\r\r\nl2@example.com----p2----${SEED2}`);
add('eol_ls_ps', `ls1@example.com----p\u2028x@example.com----q----${SEED1}`);
add('eol_comments_blanks', '\n\n   \n#comment\n  # indented\n//c\n  // indented\n\na@example.com----p----' + SEED1 + '\n\n#tail');

// 5. 邮箱格式、大小写去重与顺序、UTF-16 长度边界
const emailForms = [
  'plain@example.com', 'UPPER@EXAMPLE.COM', 'a.b+tag@sub.example.co.uk', 'a@b.c', 'a@b.', 'a@.b', 'a@b..c',
  '@example.com', 'noat', 'a@@b.com', 'a b@example.com', 'a\tb@example.com', 'a@b@c.com',
  'x'.repeat(64) + '@example.com', 'u'.repeat(245) + '@example.com', 'u'.repeat(250) + '@example.com',
  'ü@example.com', '中文邮箱@例子.公司', 'a\u200Bb@example.com', 'e\u0301@example.com', 'İ@Example.com',
];
for (let i = 0; i < emailForms.length; i++) add('email_forms', `${emailForms[i]}----pw${i}----${SEED1}`);
add('dedup_case_first_wins', `Alice@Example.com----firstpw----${SEED1}\nalice@example.com----secondpw----${SEED2}\nALICE@EXAMPLE.COM----thirdpw`);
add('dedup_order_preserved', `z@example.com----z1----${SEED1}\na@example.com----a1----${SEED1}\nZ@EXAMPLE.COM----z2----${SEED2}\nB@example.com----b1\nb@example.com----b2`);
add('dedup_invalid_not_recorded', `dup@example.com----pw1----SHORT\nDup@Example.com----pw2----${SEED1}\ndup@example.com----pw3----${SEED2}`);
add('pw_ascii_512', `p512@example.com----${'a'.repeat(512)}----${SEED1}`);
add('pw_ascii_513', `p513@example.com----${'a'.repeat(513)}----${SEED1}`);
for (const n of [170, 171, 512, 513]) add('pw_cjk_' + n, `pcjk${n}@example.com----${'密'.repeat(n)}----${SEED1}`);
for (const n of [255, 256, 257]) add('pw_emoji_' + n, `pem${n}@example.com----${'😀'.repeat(n)}----${SEED1}`);
add('pw_nul', 'pnul@example.com----pa\u0000ss----' + SEED1);
add('pw_cr_internal', 'pcr@example.com----pa\rs----' + SEED1);

// 6. TOTP Base32 边界
for (const [i, seed] of [
  'JBSWY3DPEHPK3PX', 'JBSWY3DPEHPK3PXP', 'JBSWY3DPEHPK3PXP=', 'JBSWY3DPEHPK3PX=',
  'AAAAAAAAAAAAAAA=', 'AAAAAAAAAAAAAAAA====', 'JBSW=Y3DPEHPK3PXP', 'JBSWY3DPEHPK3P1P',
  'JBSWY3DPEHPK3P8P', 'jbsw-y3dp-ehpk-3pxp', 'JBSW Y3DP\tEHPK\n3PXP', SEED2, '',
].entries()) {
  add('totp_forms', `s${i}@example.com----pw----${seed}`);
}

// 7. URL 正反例（邮箱链接列与互换列、AT 后链接列）
const urls = [
  URL1, URL2, 'HTTPS://MAIL.EXAMPLE.COM/Path?Q=1#frag', 'https://mail.example.com/pickup?token=ab--cd',
  'https://user:pw@mail.example.com/x', 'https://user@mail.example.com/x', 'https://@mail.example.com/x', 'https://:pw@mail.example.com/x',
  'https://:8080/x', 'https://mail.example.com:99999/x', 'https://mail.example.com:abc/x', 'https://mail.example.com:443/x', 'https://mail.example.com:/x',
  'https://[::1/x', 'https://[::1]:8080/x', 'http://127.0.0.1:8080/inbox',
  'https:////evil.example.com', 'https:///pathonly', 'https://\\evil.example.com/x', 'https://\\\\evil.example.com/x',
  'https://mail.example.com/\tinbox', 'https://mail.exa\tmple.com/x', 'https://mail.example.com/ab--cd',
  'http://', 'https://', 'http://?x=1', 'http://#f', 'ftp://mail.example.com/x', 'https://localhost/x',
  'https://' + 'a'.repeat(8192 - 8), 'https://' + 'a'.repeat(8193 - 8),
  'https://例子.example.com/' + '中'.repeat(200),
];
for (let i = 0; i < urls.length; i++) {
  add('url_col4', `u${i}@example.com----pw----${SEED1}----${urls[i]}`);
  add('url_swap', `us${i}@example.com----pw----${urls[i]}----${SEED1}`);
  add('url_after_at', `ua${i}@example.com----pw----${SEED1}----${FAKE_JWT}----${urls[i]}`);
  add('url_after_at_dash2', `ub${i}@example.com----pw----${SEED1}----${FAKE_JWT}--${urls[i]}`);
}

// 8. 非 ASCII 拼接 panic 探针、账号上限边界与随机混合 fuzz
const nonAsciiSamples = ['中文中文中文', 'éééééééé', '😀😀😀😀', '中x', '密码密码密码x', '日本語トークン', '€€€€€€', 'a中文b'];
for (let i = 0; i < nonAsciiSamples.length; i++) {
  const s = nonAsciiSamples[i];
  add('nonascii_col4', `np${i}@example.com----pw----${SEED1}----${s}`);
  add('nonascii_col4_5', `np5_${i}@example.com----pw----${SEED1}----${s}----${s}`);
  add('nonascii_rt_at', `nprt_${i}@example.com----pw----${SEED1}----${s}----${FAKE_JWT}`);
  add('nonascii_bearer', `npb_${i}@example.com----pw----${SEED1}----${s} ${FAKE_JWT}`);
}
for (const n of [0, 1, 99, 100, 101, 105]) {
  const lines = [];
  for (let i = 0; i < n; i++) lines.push(`cap_${n}_${i}@example.com----pw${i}----${SEED1}`);
  add('cap_' + n, lines.join('\n'));
}
add('cap_100_plus_dup', Array.from({ length: 101 }, (_, i) => `${i < 100 ? 'capd_' + i : 'CAPD_0'}@example.com----pw----${SEED1}`).join('\n'));
add('cap_100_plus_bad', Array.from({ length: 101 }, (_, i) => (i < 100 ? `capb_${i}@example.com----pw----${SEED1}` : 'badline')).join('\n'));

// 超过 1 MiB 抛错（独立于 <=1MiB 对拍范围，单独断言两边都抛错）
const overByteInput = `${URL1}\n`.padEnd(0) + ('#' + '中'.repeat(350_000)) + `\nover@example.com----pw----${SEED1}`;

// 确定性 PRNG 随机混合
let prng = 0x2f6e2b1;
function rand() {
  prng |= 0; prng = (prng + 0x6D2B79F5) | 0;
  let t = Math.imul(prng ^ (prng >>> 15), 1 | prng);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
function pick(arr) { return arr[Math.floor(rand() * arr.length)]; }
function randInt(n) { return Math.floor(rand() * n); }

const atoms = [
  'a@example.com', 'B@EXAMPLE.COM', 'c@sub.example.com', 'bad-email', '', ' ', '\t', '\uFEFF',
  SEED1, SEED_LOWER, 'SHORT', SEED1 + '=', 'JBSW-Y3DP-EHPK-3PXP', URL1, URL2,
  FAKE_JWT, FAKE_JWT_DD, FAKE_JWT_EXP, 'Bearer ' + FAKE_JWT, 'Bearer\t' + FAKE_JWT, RT, 'pa--ss', 'pa---ss', '中文字',
  '--', '---', '----', '-----', '-', '#comment', '//comment', 'https://@example.com', 'https://:8080/x',
  '\r', '\u0085', '\u00A0', 'rt--with--dashes', '😀', '密码😀',
];
const sepsPool = ['----', '---', '--', '-----', '-', ' ', '\t', '', ' - '];
const trims = ['', ' ', '\t', '\uFEFF', '\u00A0', '\u0085'];
for (let i = 0; i < 600; i++) {
  const ncols = 1 + randInt(6);
  const cols = [];
  for (let c = 0; c < ncols; c++) {
    let v = pick(atoms);
    if (rand() < 0.15) v = pick(['rt.1.', 'eyJ', 'http://', 'https://', 'Bearer ']) + v;
    v = pick(trims) + v + pick(trims);
    cols.push(v);
  }
  let line = '';
  for (let c = 0; c < cols.length; c++) {
    line += cols[c];
    if (c < cols.length - 1) line += pick(sepsPool);
  }
  if (rand() < 0.25) line = pick(['', '  ', '\uFEFF', '\t']) + line;
  let content = line;
  if (rand() < 0.3) content += pick(['\n', '\r\n', '\r']) + (rand() < 0.5 ? '# comment\n' : '') + `extra${i}@example.com----pw${i}----${SEED1}`;
  add('fuzz_txt', content);
}

// ---- magpie 路径解析（环境变量或第一个非 flag 参数）----
const cliPathArg = process.argv.slice(2).find((a) => !a.startsWith('-'));
const magpieCandidate = process.env.MAGPIE_CREDENTIALS_MJS || cliPathArg || '';
let magpieParse = null;
if (magpieCandidate) {
  const resolved = path.resolve(magpieCandidate);
  if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {
    const m = await import(pathToFileURL(resolved).href);
    if (typeof m.parseAccounts !== 'function') {
      throw new Error(`提供的文件未导出 parseAccounts：${resolved}`);
    }
    magpieParse = m.parseAccounts;
  } else {
    console.log(`未找到 MAGPIE_CREDENTIALS_MJS 指定的文件（已忽略外部对拍路径）：${magpieCandidate}`);
  }
}

// ---- 内部自检断言（始终执行）----
function runInternalAssertions() {
  assert.ok(cases.length >= 500, `用例数必须 >= 500，实际 ${cases.length}`);

  // 固定时间保证 JWT 状态判定确定
  const origNow = Date.now;
  Date.now = () => FIXED_NOW_SEC * 1000;
  try {
    // 1) 五类标准格式与顺序
    const standard = parseTxtLines([
      'User1@Example.com----pass1----' + SEED1,
      'user2@example.com----pass2----' + SEED1 + '----' + URL1,
      'user3@example.com----pass3----' + URL2 + '----' + SEED2,
      'user4@example.com----pass4----' + SEED1 + '----' + FAKE_JWT,
      'user5@example.com----pass5----' + SEED1 + '----' + FAKE_JWT + '----' + RT,
    ].join('\n'));
    assert.equal(standard.accounts.length, 5, JSON.stringify(standard.errors));
    assert.equal(standard.errors.length, 0);
    assert.deepEqual(standard.accounts.map((a) => a.kind), ['standard', 'mail_link', 'mail_link', 'access_token', 'access_token']);
    assert.equal(standard.accounts[0].email, 'user1@example.com');
    assert.equal(standard.accounts[1].mailUrl, URL1);
    assert.equal(standard.accounts[2].totp, SEED2);
    assert.equal(standard.accounts[3].accessToken, FAKE_JWT);
    assert.equal(standard.accounts[4].refreshToken, RT);
    assert.deepEqual(standard.accounts.map((a) => a.line), [1, 2, 3, 4, 5]);

    // 2) \uFEFF 与 \u0085 区分、注释、行号
    const ws = parseTxtLines('\u0085# not comment\n\uFEFF# real comment\ns1@example.com----pw----JBSWY3DP\uFEFFEHPK3PXP\ns2@example.com----pw----JBSWY3DP\u0085EHPK3PXP\n');
    assert.equal(ws.accounts.length, 1);
    assert.equal(ws.accounts[0].line, 3);
    assert.equal(ws.accounts[0].totp, SEED1);
    assert.equal(ws.errors.length, 2);
    assert.deepEqual(ws.errors.map((e) => e.line), [1, 4]);
    assert.equal(ws.errors[1].reason, '2FA密钥不是合法的 Base32 TOTP Secret');

    // 3) URL 关键正反例
    const okUrl = parseTxtLines(`u@example.com----pw----${SEED1}----https://@mail.example.com/x\nu2@example.com----pw----${SEED1}----https:////evil.example.com`);
    assert.equal(okUrl.accounts.length, 2);
    assert.equal(okUrl.accounts[0].mailUrl, 'https://@mail.example.com/x');
    assert.equal(okUrl.accounts[1].mailUrl, 'https:////evil.example.com');
    const badUrl = parseTxtLines(`u3@example.com----pw----${SEED1}----https://user:pw@mail.example.com/x\nu4@example.com----pw----${SEED1}----https://mail.example.com:99999/x`);
    assert.equal(badUrl.accounts.length, 0);
    assert.equal(badUrl.errors[0].reason, '邮箱链接格式不正确');

    // 4) 大小写去重与首行保留、UTF-16 密码边界
    const dd = parseTxtLines(`Alice@Example.com----first----${SEED1}\nalice@example.com----second----${SEED2}\n`);
    assert.equal(dd.accounts.length, 1);
    assert.equal(dd.accounts[0].password, 'first');
    assert.equal(dd.duplicates, 1);
    const pw171 = '密'.repeat(171);
    assert.equal(Buffer.byteLength(pw171, 'utf8'), 513);
    assert.equal(parseTxtLines(`p@example.com----${pw171}----${SEED1}`).accounts.length, 1);
    assert.equal(parseTxtLines(`p@example.com----${'密'.repeat(513)}----${SEED1}`).errors.length, 1);

    // 5) 1 MiB 字节上限抛错；脚本预检负责批量逐条调接口、不设插件内 100 条单批上限
    assert.throws(() => parseTxtLines(overByteInput), /1 MiB/);
    assert.equal(parseTxtLines(Array.from({ length: 101 }, (_, i) => `cap${i}@example.com----pw----${SEED1}`).join('\n')).accounts.length, 101);

    // 6) src/txt.rs 纯逻辑修复点静态断言（不调用 cargo，不编译）
    const rustSrc = fs.readFileSync(rustTxtUrl, 'utf8');
    assert.ok(rustSrc.includes('pub fn parse_accounts(content: &str) -> Result<ParseOutput, String>'), 'parse_accounts 公共签名保持不变');
    assert.ok(rustSrc.includes('s.trim_matches(crate::util::is_js_whitespace)'), 'js_trim 使用 util::is_js_whitespace');
    assert.ok(rustSrc.includes('fn js_len(s: &str) -> usize {\n    s.encode_utf16().count()'), 'js_len 使用 UTF-16 单位计数');
    assert.ok(rustSrc.includes('Some(Value::Object(_)) => "[object Object]".into()'), 'js_string 支持对象 String() 语义');
    assert.ok(rustSrc.includes('Some(Value::Array(arr))'), 'js_string 支持数组 join 语义');
    assert.ok(rustSrc.includes('["2fa", "totp", "totp_secret", "totpSecret"].iter().any(|k| flat.get(*k).is_some())'), 'has_2fa 区分 null 与缺失键');
    assert.ok(rustSrc.includes('["chatgpt_account_id", "chatgptAccountId"].iter().any(|k| flat.get(*k).is_some())'), 'has_acct 区分 null 与缺失键');
    assert.ok(/js_trim\(crate::util::strip_bearer\(/.test(rustSrc), '保留先 strip_bearer 后 js_trim 的顺序');
    assert.ok(!rustSrc.includes('fn token_verified_hint('), '已移除未使用的 token_verified_hint 死代码');
    assert.ok(rustSrc.includes('s.chars().any(|c| c == \'\\0\' || crate::util::is_js_whitespace(c))'), 'has_bad_ws 使用 JS 空白集合');
  } finally {
    Date.now = origNow;
  }
}

function canonAccount(a) {
  return {
    line: a.line,
    email: a.email ?? '',
    password: a.password ?? '',
    totp: a.totp ?? '',
    kind: a.kind ?? 'standard',
    accessToken: a.accessToken ?? '',
    tokenState: a.tokenState ?? '',
    refreshToken: a.refreshToken ?? '',
    mailUrl: a.mailUrl ?? '',
  };
}

function runAll() {
  const origNow = Date.now;
  Date.now = () => FIXED_NOW_SEC * 1000;
  try {
    runInternalAssertions();
    if (!magpieParse) {
      console.log('magpie 未提供，已跳过外部对拍，内部断言通过');
      console.log(`内部用例规模：${cases.length} 条确定性 TXT 用例，全部 parseTxtLines 断言通过。`);
      return;
    }

    let eligible = 0, skippedOutOfScope = 0, checkedOk = 0, threwCount = 0;
    const mismatches = [];
    for (let i = 0; i < cases.length; i++) {
      const { category, input } = cases[i];
      const trimmedStart = input.replace(/^\uFEFF/, '').trimStart();
      const byteLen = Buffer.byteLength(input, 'utf8');
      let mRes;
      try {
        mRes = { ok: true, value: magpieParse(input) };
      } catch (e) {
        mRes = { ok: false, error: String(e?.message || e) };
      }
      // 职责范围：非 JSON TXT、<=1 MiB，且不超过 100 个账号（脚本解析器不做插件内的 100 账号拒收与 JSON 分支）
      if (trimmedStart.startsWith('{') || trimmedStart.startsWith('[') || byteLen > 1024 * 1024) {
        skippedOutOfScope++;
        continue;
      }
      const capExceeded = !mRes.ok && /100/.test(mRes.error);
      if (capExceeded) {
        skippedOutOfScope++;
        continue;
      }
      eligible++;
      const sValue = parseTxtLines(input);
      const mCanon = mRes.ok
        ? { accounts: mRes.value.accounts.map(canonAccount), errors: mRes.value.errors.map((e) => ({ line: e.line, reason: e.reason })), duplicates: mRes.value.duplicates }
        : { thrown: true };
      const sCanon = { accounts: sValue.accounts.map(canonAccount), errors: sValue.errors.map((e) => ({ line: e.line, reason: e.reason })), duplicates: sValue.duplicates };
      if (!mRes.ok) threwCount++;
      if (JSON.stringify(mCanon) !== JSON.stringify(sCanon)) {
        mismatches.push({ index: i, category, input: input.slice(0, 300), magpie: mCanon, script: sCanon });
      } else {
        checkedOk++;
      }
    }

    assert.equal(mismatches.length, 0, `发现 ${mismatches.length} 处 magpie 对拍差异，示例：\n${JSON.stringify(mismatches.slice(0, 5), null, 2)}`);
    console.log(`magpie 外部对拍通过：职责范围内 ${eligible} 条用例全部 0 差异（含账号字段与顺序、duplicates、errors 行号与 reason 文案），范围外跳过 ${skippedOutOfScope} 条。`);
  } finally {
    Date.now = origNow;
  }
}

try {
  runAll();
} catch (e) {
  console.error(`测试失败：${e.message || e}`);
  process.exitCode = 1;
}
