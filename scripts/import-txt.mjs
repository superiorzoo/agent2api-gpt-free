#!/usr/bin/env node
/**
 * agent2api-gpt-free：单个多行 TXT 一键批量导入 Agent2API 号池的辅助脚本。
 *
 * 不改动 Agent2API 本体：脚本只做两件事——
 *   1. 按 magpie 兼容规则在本地预检 TXT（支持 --dry-run）；
 *   2. 逐行调用 Agent2API 标准添加账号接口 `POST /api/accounts`（methodIndex=0 单账号字段），
 *      由已安装的 agent2api-gpt-free 插件在宿主内执行真实登录 / Token 验证 / RT 续期并落库。
 *
 * 零 npm 依赖，Node.js >= 18（推荐 >= 20）即可运行。
 */

import crypto from 'node:crypto';
import fs from 'node:fs/promises';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const BASE32_RE = /^[A-Z2-7]+=*$/;
const JWT_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;

function jsTrim(s) {
  return String(s).trim().replace(/^[\s﻿]+|[\s﻿]+$/g, '');
}

function startsHttp(s) {
  return /^https?:\/\//i.test(s);
}

function cleanSeed(s) {
  return s.replace(/[\s-]/g, '').toUpperCase();
}

function looksLikeSeed(v) {
  const seed = cleanSeed(String(v ?? ''));
  return BASE32_RE.test(seed) && seed.replace(/=+$/, '').length >= 16;
}

function splitBy(line, minDashes) {
  const fields = [];
  let start = 0;
  const re = new RegExp(`-{${minDashes},}`, 'g');
  let m;
  while (fields.length < 3 && (m = re.exec(line))) {
    fields.push(jsTrim(line.slice(start, m.index)));
    start = re.lastIndex;
  }
  fields.push(jsTrim(line.slice(start)));
  return fields;
}

function splitAccountLine(line) {
  const strict = splitBy(line, 3);
  if (strict.length === 1) {
    const loose = splitBy(line, 2);
    return loose.length > 1 ? loose : strict;
  }
  const loose = splitBy(line, 2);
  const third = loose[2] ?? '';
  if (loose.length > strict.length && (looksLikeSeed(third) || startsHttp(third) || third.startsWith('eyJ'))) {
    return loose;
  }
  return strict;
}

function splitFourth(value) {
  const strict = /-{3,}/.exec(value);
  if (strict) return [jsTrim(value.slice(0, strict.index)), jsTrim(value.slice(strict.index + strict[0].length))];
  const beforeUrl = /-{2,}(?=https?:\/\/)/i.exec(value);
  if (beforeUrl) return [jsTrim(value.slice(0, beforeUrl.index)), jsTrim(value.slice(beforeUrl.index + beforeUrl[0].length))];
  return null;
}

function stripBearer(s) {
  return s.replace(/^bearer\s+/i, '').trim();
}

function jwtPayload(token) {
  try {
    const raw = token.split('.')[1];
    if (!raw || raw.length > 65536) return null;
    const obj = JSON.parse(Buffer.from(raw, 'base64url').toString('utf8'));
    return obj && typeof obj === 'object' && !Array.isArray(obj) ? obj : null;
  } catch {
    return null;
  }
}

function accessTokenState(token) {
  if (token.length > 8192 || !JWT_RE.test(token)) return 'invalid';
  const p = jwtPayload(token);
  if (!p) return 'invalid';
  if (typeof p.exp !== 'number' || !Number.isFinite(p.exp)) return 'unknown';
  const now = Math.floor(Date.now() / 1000);
  if (p.exp <= now + 120) return 'expired';
  if (typeof p.nbf === 'number' && p.nbf > now + 60) return 'not_yet_valid';
  return 'unexpired_unverified';
}

function safeHttpUrl(raw, label) {
  try {
    const u = new URL(raw);
    if (!['http:', 'https:'].includes(u.protocol) || !u.hostname || u.username || u.password || raw.length > 8192) return { error: label };
    return { url: raw };
  } catch {
    return { error: label };
  }
}

function classifyFourth(value, loose) {
  if (!value) return { error: '第四字段为空' };
  if (startsHttp(value)) {
    const c = safeHttpUrl(value, '邮箱链接格式不正确');
    return c.error ? c : { kind: 'mail_link', mailUrl: c.url };
  }
  const split = splitFourth(value);
  if (split) {
    const [raw4, raw5] = split;
    if (!raw4) return { error: '第四字段为空' };
    if (!raw5) return { error: '第五字段为空' };
    const t4 = stripBearer(raw4);
    if (t4.startsWith('eyJ')) {
      const st = accessTokenState(t4);
      if (st === 'invalid') return { error: '第四字段 JWT Token 格式不正确' };
      if (startsHttp(raw5)) {
        const u = safeHttpUrl(raw5, '第五字段邮箱链接格式不正确');
        return u.error ? u : { kind: 'access_token', accessToken: t4, tokenState: st, mailUrl: u.url };
      }
      if (raw5.length > 8192 || /[\r\n\0\s]/.test(raw5)) return { error: '第五字段 Token 格式不正确' };
      return { kind: 'access_token', accessToken: t4, tokenState: st, refreshToken: raw5 };
    }
    const t5 = stripBearer(raw5);
    if (t5.startsWith('eyJ') && raw4.length <= 8192 && !/[\r\n\0\s]/.test(raw4)) {
      const st = accessTokenState(t5);
      if (st === 'invalid') return { error: '第五字段 JWT Token 格式不正确' };
      return { kind: 'access_token', accessToken: t5, tokenState: st, refreshToken: raw4 };
    }
  }
  const token = stripBearer(value);
  if (token.startsWith('eyJ')) {
    if (loose && token.includes('--')) return { error: 'Token 与后面的列请用 3 个以上连字符分隔' };
    const st = accessTokenState(token);
    if (st === 'invalid') return { error: '第四字段 JWT Token 格式不正确' };
    return { kind: 'access_token', accessToken: token, tokenState: st };
  }
  return { error: '第四字段只能是 http(s) 邮箱链接或 JWT access_token' };
}

export function parseTxtLines(content) {
  if (Buffer.byteLength(content, 'utf8') > 1024 * 1024) throw new Error('账号文件超过 1 MiB');
  const cleaned = content.replace(/^﻿/, '');
  const accounts = [], errors = [], seen = new Set();
  let duplicates = 0;
  const lines = cleaned.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = jsTrim(lines[i]), number = i + 1;
    if (!line || line.startsWith('#') || line.startsWith('//')) continue;
    const cols = splitAccountLine(line);
    if (cols.length < 2 || cols.length > 4) {
      errors.push({ line: number, reason: '应为 邮箱----密码----2FA密钥[----邮箱链接/Token][----RefreshToken]（连字符写 2 个或 3 个以上都可以）' });
      continue;
    }
    let [rawEmail, password, third = '', fourth] = cols;
    if (startsHttp(third) && fourth && looksLikeSeed(fourth)) {
      const link = third; third = fourth; fourth = link;
    }
    const email = rawEmail.toLowerCase();
    const totp = cleanSeed(third);
    if (!EMAIL_RE.test(email) || email.length > 254) { errors.push({ line: number, reason: '邮箱格式不正确' }); continue; }
    if (!password || password.length > 512 || /[\r\n\0]/.test(password)) { errors.push({ line: number, reason: '密码为空或太长' }); continue; }
    if (totp && (!BASE32_RE.test(totp) || totp.replace(/=+$/, '').length < 16)) { errors.push({ line: number, reason: '2FA密钥不是合法的 Base32 TOTP Secret' }); continue; }
    let extra = { kind: 'standard' };
    if (cols.length === 4) {
      extra = classifyFourth(fourth, !/-{3,}/.test(line));
      if (extra.error) { errors.push({ line: number, reason: extra.error }); continue; }
    }
    if (seen.has(email)) { duplicates++; continue; }
    seen.add(email);
    accounts.push({
      line: number, email, password, totp, kind: extra.kind,
      accessToken: extra.accessToken || '', tokenState: extra.tokenState || '',
      refreshToken: extra.refreshToken || '', mailUrl: extra.mailUrl || '',
    });
  }
  return { accounts, errors, duplicates };
}

function maskEmail(email) {
  const [name, domain] = email.split('@');
  return `${name.length <= 2 ? '*' : name.slice(0, 2)}***@${domain || ''}`;
}

async function solveAltcha(baseUrl, fetchImpl) {
  const res = await fetchImpl(`${baseUrl}/api/panel/captcha`);
  if (!res.ok) return null;
  const ch = await res.json();
  if (!ch || ch.algorithm !== 'SHA-256') return null;
  let found = -1;
  for (let i = 0; i <= ch.maxnumber; i++) {
    if (crypto.createHash('sha256').update(ch.salt + String(i)).digest('hex') === ch.challenge) { found = i; break; }
  }
  if (found < 0) throw new Error('面板验证码计算失败');
  const payload = { algorithm: ch.algorithm, challenge: ch.challenge, maxnumber: ch.maxnumber, number: found, salt: ch.salt, signature: ch.signature, took: 20 };
  return Buffer.from(JSON.stringify(payload)).toString('base64');
}

async function resolveAccessToken(opts) {
  if (opts.token) return opts.token;
  const username = opts.username || process.env.AGENT2API_ADMIN_USER || '';
  const password = opts.password || process.env.AGENT2API_ADMIN_PASSWORD || '';
  if (!username || !password) {
    throw new Error('请通过 --token <面板 accessToken>，或 --username <管理员> --password <密码>（也可设环境变量 AGENT2API_TOKEN）提供鉴权');
  }
  const captcha = await solveAltcha(opts.server, opts.fetchImpl);
  const body = { username, password, ...(captcha ? { captcha } : {}) };
  const res = await opts.fetchImpl(`${opts.server}/api/panel/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.success === false) throw new Error(`面板登录失败（HTTP ${res.status}）：${data.error || JSON.stringify(data).slice(0, 120)}`);
  const token = data.data?.accessToken || data.accessToken;
  if (!token) throw new Error('面板登录未返回 accessToken，请改用 --token 参数');
  return token;
}

function parseProxyObject(raw) {
  if (!raw) return null;
  const u = new URL(raw);
  if (!['http:', 'https:', 'socks5:', 'socks5h:'].includes(u.protocol)) throw new Error('--proxy 协议需为 http/https/socks5');
  const obj = { source: 'custom', host: u.hostname, port: Number(u.port || (u.protocol === 'https:' ? 443 : 80)) };
  if (u.username) obj.username = decodeURIComponent(u.username);
  if (u.password) obj.password = decodeURIComponent(u.password);
  return obj;
}

export function parseArgs(argv) {
  const opts = { file: '', server: process.env.AGENT2API_URL || 'http://127.0.0.1:3065', token: process.env.AGENT2API_TOKEN || '', proxy: '', provider: 'gpt-free', concurrency: 1, skipInvalid: false, dryRun: false, strictCap: false };
  const args = [...argv];
  while (args.length) {
    const a = args.shift();
    if (a === '--dry-run') opts.dryRun = true;
    else if (a === '--skip-invalid') opts.skipInvalid = true;
    else if (a === '--strict-cap') opts.strictCap = true;
    else if (a === '--file') opts.file = args.shift();
    else if (a === '--server') opts.server = args.shift().replace(/\/+$/, '');
    else if (a === '--token' || a === '--key') opts.token = args.shift();
    else if (a === '--username') opts.username = args.shift();
    else if (a === '--password') opts.password = args.shift();
    else if (a === '--proxy') opts.proxy = args.shift();
    else if (a === '--provider') opts.provider = args.shift();
    else if (a === '--concurrency') opts.concurrency = Math.max(1, Math.min(5, Number(args.shift()) || 1));
    else if (a === '-h' || a === '--help') { console.log(USAGE); process.exit(0); }
    else if (!opts.file && !a.startsWith('--')) opts.file = a;
    else throw new Error(`未知参数：${a}`);
  }
  if (!opts.file) { console.error(USAGE); throw new Error('缺少账号 TXT 文件路径'); }
  return opts;
}

const USAGE = `用法: node scripts/import-txt.mjs <账号.txt> [选项]
  --server <url>        Agent2API 地址（默认 http://127.0.0.1:3065 或 AGENT2API_URL）
  --token <token>       面板 accessToken（或 AGENT2API_TOKEN）
  --username/--password 管理员账号密码（无 --token 时自动登录取 token）
  --proxy <url>         为导入的账号绑定宿主账号代理，如 http://127.0.0.1:7890（强烈建议指定代理，勿直连）
  --provider <id>       插件 provider id（默认 gpt-free）
  --skip-invalid        遇到格式错误行时跳过继续导入（默认与 magpie 一致：有坏行先报错，加 --dry-run 预览）
  --concurrency <1-5>   并发登录数（默认 1，稳妥防风控；建议保持 1~2）
  --dry-run             只解析预览，不登录也不写库`;

export async function main(argv = process.argv.slice(2)) {
  const opts = parseArgs(argv);
  const content = await fs.readFile(opts.file, 'utf8');
  const { accounts, errors, duplicates } = parseTxtLines(content);
  console.log(`解析结果：有效账号 ${accounts.length} 个，格式错误 ${errors.length} 行，重复邮箱去重 ${duplicates} 行`);
  if (errors.length) {
    for (const e of errors.slice(0, 20)) console.log(`  错误行 ${e.line}: ${e.reason}`);
    if (errors.length > 20) console.log(`  ... 其余 ${errors.length - 20} 条错误省略`);
  }
  if (opts.dryRun) return 0;
  if (!accounts.length) throw new Error('没有可导入的有效账号');
  if (errors.length && !opts.skipInvalid) throw new Error('存在格式错误行：请修正 TXT 或加 --skip-invalid 跳过坏行（可先用 --dry-run 查看）');

  const fetchImpl = globalThis.fetch;
  const token = await resolveAccessToken({ ...opts, fetchImpl });
  const proxyObj = parseProxyObject(opts.proxy);
  const knownIds = new Set();
  try {
    const r0 = await fetchImpl(`${opts.server}/api/accounts`, { headers: { Authorization: `Bearer ${token}` } });
    const j0 = await r0.json().catch(() => ({}));
    for (const a of (j0.data?.accounts || j0.accounts || [])) {
      if (a && a.id) knownIds.add(a.id);
    }
  } catch { /* 预查失败不阻塞，后续按返回 id 在本批内去重 */ }
  let cursor = 0, added = 0, updated = 0, failed = 0;
  const failures = [];

  async function worker() {
    while (cursor < accounts.length) {
      const idx = cursor++;
      const a = accounts[idx];
      const label = `${String(idx + 1).padStart(String(accounts.length).length)}/${accounts.length} ${maskEmail(a.email)}`;
      const inputs = { email: a.email };
      if (a.password) inputs.password = a.password;
      if (a.totp) inputs.totp = a.totp;
      if (a.accessToken) inputs.accessToken = a.accessToken;
      if (a.refreshToken) inputs.refreshToken = a.refreshToken;
      const payload = { provider: opts.provider, methodIndex: 0, inputs, proxy: proxyObj };
      const t0 = Date.now();
      try {
        const res = await fetchImpl(`${opts.server}/api/accounts`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
          body: JSON.stringify(payload),
        });
        const j = await res.json().catch(() => ({}));
        if (!res.ok || j.success === false) {
          const msg = j.error || j.message || `HTTP ${res.status}`;
          failed++;
          failures.push({ line: a.line, email: maskEmail(a.email), reason: String(msg).slice(0, 200) });
          console.log(`[${label}] ❌ 失败 (${((Date.now() - t0) / 1000).toFixed(1)}s)：${String(msg).slice(0, 140)}`);
        } else {
          const aid = j.data?.account?.id || j.account?.id || '';
          const existed = aid ? knownIds.has(aid) : false;
          if (aid) knownIds.add(aid);
          const isNew = !existed;
          if (isNew) added++; else updated++;
          console.log(`[${label}] ${isNew ? '✅ 新增' : '♻️ 已存在·更新凭据'} (${((Date.now() - t0) / 1000).toFixed(1)}s)`);
        }
      } catch (e) {
        failed++;
        failures.push({ line: a.line, email: maskEmail(a.email), reason: String(e.message || e) });
        console.log(`[${label}] ❌ 网络异常：${e.message}`);
      }
    }
  }

  await Promise.all(Array.from({ length: opts.concurrency }, () => worker()));
  console.log(`\n导入完成：新增 ${added} 个，更新去重 ${updated} 个，失败 ${failed} 个。`);
  if (failures.length) {
    console.log('失败明细（可用于重跑或排查代理/邮箱风控）：');
    for (const f of failures) console.log(`  原行号 ${f.line} ${f.email}: ${f.reason}`);
  }
  return failed > 0 ? 1 : 0;
}

import { fileURLToPath } from 'node:url';
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().then((code) => { process.exitCode = code; }).catch((e) => { console.error(`错误：${e.message}`); process.exitCode = 2; });
}
