#!/usr/bin/env node
/**
 * agent2api-gpt-free：单个多行 TXT 一键批量导入 Agent2API 号池的辅助脚本。
 *
 * 不改动 Agent2API 本体：脚本只做两件事——
 *   1. 按 magpie 兼容规则在本地预检 TXT（支持 --dry-run 完全离线预览）；
 *   2. 逐行调用 Agent2API 标准添加账号接口 `POST /api/accounts`（methodIndex=0 单账号字段），
 *      由已安装的 agent2api-gpt-free 插件在宿主内执行真实登录 / Token 验证 / RT 续期并落库。
 *
 * 零 npm 依赖，Node.js >= 18（推荐 >= 20）即可运行。
 */

import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import { realpathSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const BASE32_RE = /^[A-Z2-7]+=*$/;
const JWT_RE = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const DEFAULT_TIMEOUT_SEC = 300;
const PANEL_TIMEOUT_MS = 60_000;

function jsTrim(s) {
  return String(s).trim();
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
  const cleaned = content.replace(/^\uFEFF/, '');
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
  const [name, domain] = String(email || '').split('@');
  const n = name || '';
  return `${n.length <= 2 ? '*' : n.slice(0, 2)}***@${domain || ''}`;
}

function errText(j, fallback) {
  const e = j?.error;
  let msg = '';
  if (typeof e === 'string' && e.trim()) msg = e;
  else if (e && typeof e === 'object' && typeof e.message === 'string' && e.message.trim()) msg = e.message;
  else if (typeof j?.message === 'string' && j.message.trim()) msg = j.message;
  else msg = String(fallback ?? '未知错误');
  return msg.slice(0, 200);
}

function unwrapData(j) {
  return j && typeof j === 'object' && j.data !== undefined && j.data !== null ? j.data : j;
}

function extractAccountList(j) {
  const d = unwrapData(j);
  if (d && Array.isArray(d.accounts)) return d.accounts;
  if (Array.isArray(d)) return d;
  if (j && Array.isArray(j.accounts)) return j.accounts;
  return [];
}

function proxyMatches(p, target) {
  if (!target) return true;
  if (typeof p === 'string' && p.trim()) {
    try { p = { host: new URL(p).hostname, port: Number(new URL(p).port || (p.startsWith('socks5') ? 1080 : 80)), protocol: new URL(p).protocol.replace(':', '') }; }
    catch { return false; }
  }
  if (!p || typeof p !== 'object' || Array.isArray(p)) return false;
  const ph = String(p.host ?? '').replace(/^\[|\]$/g, '').toLowerCase();
  return ph === target.host
    && Number(p.port) === target.port
    && String(p.protocol || 'http').toLowerCase() === target.protocol;
}

async function fetchWithTimeout(fetchImpl, url, init = {}, timeoutMs = PANEL_TIMEOUT_MS) {
  const controller = new AbortController();
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(new Error(`请求超时（>${Math.round(timeoutMs / 1000)}s）`));
    }, timeoutMs);
  });
  try {
    return await Promise.race([
      fetchImpl(url, { ...init, signal: controller.signal }),
      timeoutPromise,
    ]);
  } catch (e) {
    if (controller.signal.aborted || e?.name === 'AbortError') {
      throw new Error(`请求超时（>${Math.round(timeoutMs / 1000)}s）`);
    }
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

async function solveAltcha(baseUrl, fetchImpl) {
  const res = await fetchWithTimeout(fetchImpl, `${baseUrl}/api/panel/captcha`, {}, PANEL_TIMEOUT_MS);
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
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  const captcha = await solveAltcha(opts.server, fetchImpl);
  const body = { username, password, ...(captcha ? { captcha } : {}) };
  const res = await fetchWithTimeout(fetchImpl, `${opts.server}/api/panel/login`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  }, PANEL_TIMEOUT_MS);
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data?.success === false) throw new Error(`面板登录失败（HTTP ${res.status}）：${errText(data, `HTTP ${res.status}`)}`);
  const token = data.data?.accessToken || data.accessToken;
  if (!token) throw new Error('面板登录未返回 accessToken，请改用 --token 参数');
  return token;
}

export function parseProxyObject(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') return null;
  let u;
  try {
    u = new URL(String(raw).trim());
  } catch {
    throw new Error('--proxy 代理地址格式不正确，请输入合法的 http:// 或 socks5:// 地址');
  }
  let protocol = '';
  let defaultPort = 0;
  if (u.protocol === 'http:') {
    protocol = 'http';
    defaultPort = 80;
  } else if (u.protocol === 'socks5:' || u.protocol === 'socks5h:') {
    protocol = 'socks5';
    defaultPort = 1080;
  } else if (u.protocol === 'https:') {
    throw new Error('宿主自定义账号代理仅支持 http:// 或 socks5:// 协议，不支持 https:// 代理（可将代理地址写为 http:// 或 socks5://）');
  } else {
    throw new Error(`宿主自定义账号代理仅支持 http:// 或 socks5:// 协议，不支持 ${u.protocol} 代理`);
  }

  const host = u.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!host) throw new Error('代理地址缺少有效的主机名（host）');
  const port = u.port ? Number(u.port) : defaultPort;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('代理端口必须是 1~65535 之间的整数');
  }

  let username = '', password = '';
  try {
    username = u.username ? decodeURIComponent(u.username) : '';
    password = u.password ? decodeURIComponent(u.password) : '';
  } catch {
    throw new Error('代理地址中的用户名或密码 URL 编码无效');
  }
  if (username.length > 200 || password.length > 200) {
    throw new Error('代理用户名或密码过长（最多 200 个字符）');
  }
  if (protocol === 'socks5'
      && (Buffer.byteLength(username, 'utf8') > 255 || Buffer.byteLength(password, 'utf8') > 255)) {
    throw new Error('socks5 代理用户名或密码 UTF-8 编码后不能超过 255 字节');
  }

  return { source: 'custom', protocol, host, port, username, password };
}

export function parseArgs(argv) {
  const opts = {
    file: '',
    server: String(process.env.AGENT2API_URL || 'http://127.0.0.1:3065').trim().replace(/\/+$/, ''),
    token: process.env.AGENT2API_TOKEN || '',
    proxy: '',
    provider: 'gpt-free',
    concurrency: 1,
    timeoutSec: DEFAULT_TIMEOUT_SEC,
    skipInvalid: false,
    dryRun: false,
    help: false,
  };
  const args = [...argv];
  while (args.length) {
    const rawArg = args.shift();
    const a = String(rawArg);
    let flag = a, inlineVal;
    if (a.startsWith('--') && a.includes('=')) {
      const eq = a.indexOf('=');
      flag = a.slice(0, eq);
      inlineVal = a.slice(eq + 1);
    }
    const needVal = (name, allowDashValue = false) => {
      if (inlineVal !== undefined) return inlineVal;
      if (!args.length) throw new Error(`参数 ${name} 缺少参数值`);
      const next = args[0];
      if (!allowDashValue && next.startsWith('--')) {
        throw new Error(`参数 ${name} 缺少参数值（不应是另一个选项）`);
      }
      return args.shift();
    };
    const noInline = (name) => {
      if (inlineVal !== undefined) throw new Error(`参数 ${name} 不支持附加 =值`);
    };

    if (flag === '--dry-run') { noInline(flag); opts.dryRun = true; }
    else if (flag === '--skip-invalid') { noInline(flag); opts.skipInvalid = true; }
    else if (flag === '--file') opts.file = needVal('--file');
    else if (flag === '--server') {
      opts.server = String(needVal('--server')).trim().replace(/\/+$/, '');
      if (!opts.server || !/^https?:\/\//i.test(opts.server)) {
        throw new Error('参数 --server 必须是以 http:// 或 https:// 开头的有效地址');
      }
    }
    else if (flag === '--token' || flag === '--key') opts.token = needVal(flag);
    else if (flag === '--username') opts.username = needVal('--username');
    else if (flag === '--password') opts.password = needVal('--password', true);
    else if (flag === '--proxy') opts.proxy = needVal('--proxy');
    else if (flag === '--provider') opts.provider = needVal('--provider');
    else if (flag === '--concurrency') {
      const v = Number(needVal('--concurrency'));
      if (!Number.isInteger(v)) throw new Error('参数 --concurrency 必须是整数（1~5）');
      opts.concurrency = Math.max(1, Math.min(5, v));
    }
    else if (flag === '--timeout') {
      const v = Number(needVal('--timeout'));
      if (!Number.isInteger(v) || v < 10 || v > 600) throw new Error('参数 --timeout 必须是 10~600 之间的整数秒');
      opts.timeoutSec = v;
    }
    else if (flag === '-h' || flag === '--help') { noInline(flag); opts.help = true; }
    else if (!opts.file && !a.startsWith('-')) opts.file = a;
    else throw new Error(`未知参数：${a}`);
  }
  if (opts.help) return opts;
  if (!opts.file) { console.error(USAGE); throw new Error('缺少账号 TXT 文件路径'); }
  if (!opts.server || !/^https?:\/\//i.test(opts.server)) {
    throw new Error('参数 --server 必须是以 http:// 或 https:// 开头的有效地址');
  }
  return opts;
}

const USAGE = `用法: node scripts/import-txt.mjs <txt> [选项]
  位置参数 <txt> / --file <路径>  要导入的账号卡密 TXT 文件路径（两种写法等价）
  --server <url>        Agent2API 地址（默认 http://127.0.0.1:3065 或环境变量 AGENT2API_URL）
  --token <token>       面板 accessToken（别名 --key；或环境变量 AGENT2API_TOKEN）
  --username <用户>     管理员用户名（无 --token 时自动登录取 token；或环境变量 AGENT2API_ADMIN_USER）
  --password <密码>     管理员密码（或环境变量 AGENT2API_ADMIN_PASSWORD）
  --proxy <url>         为导入账号绑定宿主自定义代理：仅支持 http:// 与 socks5://（socks5h:// 归一为 socks5，不支持 https:// 代理），如 http://127.0.0.1:7890；指定后会自动核对并按需 PATCH 兜底绑定
  --provider <id>       插件 provider id（默认 gpt-free）
  --concurrency <1-5>   并发导入数（默认 1，稳妥防风控；建议保持 1~2）
  --timeout <秒>        单次账号导入请求超时秒数，整数 10~600（默认 300）
  --skip-invalid        遇到格式错误行时跳过继续导入（默认与 magpie 一致：有坏行先报错，可加 --dry-run 预览）
  --dry-run             完全离线解析预览：不请求服务器、不登录、不要求 token、不写库
  -h, --help            显示本帮助并以退出码 0 结束
环境变量: AGENT2API_URL、AGENT2API_TOKEN、AGENT2API_ADMIN_USER、AGENT2API_ADMIN_PASSWORD`;

export async function main(argv = process.argv.slice(2), deps = {}) {
  const opts = parseArgs(argv);
  if (opts.help) { console.log(USAGE); return 0; }

  let content;
  try {
    content = await fs.readFile(opts.file, 'utf8');
  } catch (e) {
    throw new Error(`无法读取账号 TXT 文件：${e.message || e}`);
  }
  const { accounts, errors, duplicates } = parseTxtLines(content);
  console.log(`解析结果：有效账号 ${accounts.length} 个，格式错误 ${errors.length} 行，重复邮箱去重 ${duplicates} 行`);
  if (errors.length) {
    for (const e of errors.slice(0, 20)) console.log(`  错误行 ${e.line}: ${e.reason}`);
    if (errors.length > 20) console.log(`  ... 其余 ${errors.length - 20} 条错误省略`);
  }

  const proxyObj = parseProxyObject(opts.proxy);
  if (opts.dryRun) {
    const limit = Math.min(accounts.length, 5);
    console.log(`[dry-run] 离线预览（前 ${limit}/${accounts.length} 条有效账号，已脱敏，不发送任何网络请求）：`);
    for (const a of accounts.slice(0, limit)) {
      const parts = [`行 ${a.line}`, maskEmail(a.email), `类型 ${a.kind}`];
      parts.push(a.totp ? '有2FA' : '无2FA');
      if (a.accessToken) parts.push('有AT');
      if (a.refreshToken) parts.push('有RT');
      if (a.mailUrl) parts.push('有邮箱链接');
      console.log('  - ' + parts.join('，'));
    }
    if (proxyObj) console.log(`[dry-run] 指定代理（离线校验通过）：${proxyObj.protocol}://${proxyObj.host}:${proxyObj.port}`);
    return 0;
  }

  if (!accounts.length) throw new Error('没有可导入的有效账号');
  if (errors.length && !opts.skipInvalid) throw new Error('存在格式错误行：请修正 TXT 或加 --skip-invalid 跳过坏行（可先用 --dry-run 查看）');

  const fetchImpl = deps.fetchImpl || globalThis.fetch;
  const authHeaders = (token) => ({ Authorization: `Bearer ${token}` });
  const token = await resolveAccessToken({ ...opts, fetchImpl });
  const knownIds = new Set();
  try {
    const r0 = await fetchWithTimeout(fetchImpl, `${opts.server}/api/accounts`, { headers: authHeaders(token) }, PANEL_TIMEOUT_MS);
    const j0 = await r0.json().catch(() => ({}));
    if (!r0.ok) {
      console.log(`警告：预查已有账号列表失败（HTTP ${r0.status}），新增/更新统计可能不准`);
    } else {
      for (const a of extractAccountList(j0)) {
        if (a && a.provider === opts.provider && (a.id !== undefined && a.id !== null)) {
          knownIds.add(String(a.id));
        }
      }
    }
  } catch (e) {
    console.log(`警告：预查已有账号列表异常（${String(e?.message || e).slice(0, 120)}），新增/更新统计可能不准`);
  }

  let cursor = 0, added = 0, updated = 0, failed = 0;
  let proxyInlineOk = 0, proxyPatchOk = 0, proxyBindFailed = 0;
  const failures = [];
  const proxyFailures = [];
  const toVerifyInline = []; // proxySaved === true 但同次响应未给出匹配的 account.proxy
  const toVerifyAfterPatch = []; // PATCH 已成功，待最终统一复核

  const patchProxy = async (aid, tokenVal) => {
    const res = await fetchWithTimeout(fetchImpl, `${opts.server}/api/accounts/${encodeURIComponent(aid)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json', ...authHeaders(tokenVal) },
      body: JSON.stringify({ proxy: proxyObj }),
    }, PANEL_TIMEOUT_MS);
    const j = await res.json().catch(() => ({}));
    if (!res.ok || j?.success === false) {
      throw new Error(errText(j, `HTTP ${res.status}`));
    }
  };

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
      if (typeof a.mailUrl === 'string' && a.mailUrl) inputs.mailUrl = a.mailUrl;
      const payload = { provider: opts.provider, methodIndex: 0, inputs };
      if (proxyObj) payload.proxy = proxyObj;

      const t0 = Date.now();
      try {
        const res = await fetchWithTimeout(fetchImpl, `${opts.server}/api/accounts`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...authHeaders(token) },
          body: JSON.stringify(payload),
        }, (opts.timeoutSec || DEFAULT_TIMEOUT_SEC) * 1000);
        const j = await res.json().catch(() => ({}));
        if (!res.ok || j?.success === false) {
          const msg = errText(j, `HTTP ${res.status}`);
          failed++;
          failures.push({ line: a.line, email: maskEmail(a.email), reason: msg.slice(0, 200) });
          console.log(`[${label}] ❌ 失败 (${((Date.now() - t0) / 1000).toFixed(1)}s)：${msg.slice(0, 140)}`);
          continue;
        }

        const d = j?.data ?? j;
        const aid = String(d?.account?.id || d?.account?.uid || d?.id || j?.account?.id || '');
        const existed = aid ? knownIds.has(aid) : false;
        const isNew = !existed;
        if (aid) knownIds.add(aid);
        if (isNew) added++; else updated++;
        console.log(`[${label}] ${isNew ? '✅ 新增' : '♻️ 已存在·更新凭据'} (${((Date.now() - t0) / 1000).toFixed(1)}s)`);

        if (proxyObj) {
          const proxySaved = d?.proxySaved === true;
          const inlineProxy = d?.account?.proxy;
          if (proxySaved && inlineProxy && proxyMatches(inlineProxy, proxyObj)) {
            proxyInlineOk++;
          } else if (proxySaved && !inlineProxy) {
            if (aid) toVerifyInline.push({ aid, email: maskEmail(a.email) });
            else {
              proxyBindFailed++;
              proxyFailures.push({ aid: '-', email: maskEmail(a.email), reason: '返回缺少账号 id，无法核对同次绑定的代理' });
            }
          } else {
            if (!aid) {
              proxyBindFailed++;
              proxyFailures.push({ aid: '-', email: maskEmail(a.email), reason: '账号未同次确认绑定代理，且返回中缺少账号 id 无法 PATCH 兜底' });
              continue;
            }
            try {
              await patchProxy(aid, token);
              toVerifyAfterPatch.push({ aid, email: maskEmail(a.email) });
            } catch (e) {
              proxyBindFailed++;
              proxyFailures.push({ aid, email: maskEmail(a.email), reason: `PATCH 绑定代理失败：${String(e?.message || e).slice(0, 160)}` });
            }
          }
        }
      } catch (e) {
        failed++;
        const msg = String(e?.message || e).slice(0, 200);
        failures.push({ line: a.line, email: maskEmail(a.email), reason: msg });
        console.log(`[${label}] ❌ 网络异常：${msg}`);
      }
    }
  }

  await Promise.all(Array.from({ length: opts.concurrency }, () => worker()));

  if (proxyObj && (toVerifyInline.length || toVerifyAfterPatch.length)) {
    let listOk = false;
    let byId = new Map();
    let getErr = '';
    try {
      const r = await fetchWithTimeout(fetchImpl, `${opts.server}/api/accounts`, { headers: authHeaders(token) }, PANEL_TIMEOUT_MS);
      const j = await r.json().catch(() => ({}));
      if (r.ok && j?.success !== false) {
        listOk = true;
        for (const item of extractAccountList(j)) {
          if (item && item.id !== undefined && item.id !== null) byId.set(String(item.id), item);
        }
      } else {
        getErr = errText(j, `HTTP ${r.status}`);
      }
    } catch (e) {
      getErr = String(e?.message || e).slice(0, 160);
    }

    if (!listOk) {
      console.log(`警告：最终代理绑定核对请求失败（${getErr}），仅已将返回明确 proxySaved=true 的账号谨慎计入同次绑定，其余计入绑定失败`);
      proxyInlineOk += toVerifyInline.length;
      for (const item of toVerifyAfterPatch) {
        proxyBindFailed++;
        proxyFailures.push({ aid: item.aid, email: item.email, reason: `PATCH 已提交但最终核对列表获取失败（${getErr}）` });
      }
    } else {
      for (const item of toVerifyInline) {
        const rec = byId.get(item.aid);
        if (rec && proxyMatches(rec.proxy, proxyObj)) {
          proxyInlineOk++;
        } else {
          // 兜底再 PATCH 一次并立刻复核一次（只在明确发现不符时触发）
          try {
            await patchProxy(item.aid, token);
            const r2 = await fetchWithTimeout(fetchImpl, `${opts.server}/api/accounts`, { headers: authHeaders(token) }, PANEL_TIMEOUT_MS);
            const j2 = await r2.json().catch(() => ({}));
            const list2 = r2.ok ? extractAccountList(j2) : [];
            const rec2 = list2.find((x) => x && String(x.id ?? x.uid ?? '') === item.aid);
            if (rec2 && proxyMatches(rec2.proxy, proxyObj)) proxyPatchOk++;
            else throw new Error('PATCH 后核对仍未匹配目标代理');
          } catch (e) {
            proxyBindFailed++;
            proxyFailures.push({ aid: item.aid, email: item.email, reason: String(e?.message || e).slice(0, 160) });
          }
        }
      }
      for (const item of toVerifyAfterPatch) {
        const rec = byId.get(item.aid);
        if (rec && proxyMatches(rec.proxy, proxyObj)) proxyPatchOk++;
        else {
          proxyBindFailed++;
          proxyFailures.push({ aid: item.aid, email: item.email, reason: 'PATCH 返回成功但最终账号列表中的代理与目标不一致' });
        }
      }
    }
  }

  if (proxyObj) {
    console.log(`\n导入完成：新增 ${added} 个，更新去重 ${updated} 个，失败 ${failed} 个；代理：同次绑定 ${proxyInlineOk} 个、PATCH 兜底成功 ${proxyPatchOk} 个、绑定失败 ${proxyBindFailed} 个。`);
  } else {
    console.log(`\n导入完成：新增 ${added} 个，更新去重 ${updated} 个，失败 ${failed} 个。`);
  }
  if (failures.length) {
    console.log('失败明细（可用于重跑或排查代理/邮箱风控）：');
    for (const f of failures) console.log(`  原行号 ${f.line} ${f.email}: ${f.reason}`);
  }
  if (proxyFailures.length) {
    console.log('代理绑定失败明细：');
    for (const f of proxyFailures) console.log(`  账号 ${f.aid} ${f.email}：${f.reason}`);
  }
  return (failed > 0 || proxyBindFailed > 0) ? 1 : 0;
}

function canonEntry(p) {
  let r;
  try { r = realpathSync.native(p); } catch { r = path.resolve(p); }
  r = path.resolve(r);
  if (r.startsWith('\\\\?\\')) r = r.slice(4);
  return process.platform === 'win32' ? r.toLowerCase() : r;
}

const isDirectRun = (() => {
  if (!process.argv[1]) return false;
  try { return canonEntry(fileURLToPath(import.meta.url)) === canonEntry(process.argv[1]); } catch { return false; }
})();

if (isDirectRun) {
  main().then((code) => { process.exitCode = code ?? 0; }).catch((e) => { console.error(`错误：${e.message || e}`); process.exitCode = 2; });
}
