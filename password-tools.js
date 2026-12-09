/**
 * パスワードの生成と使い回しの検出を行う純粋関数。DOMに触れないので単体テストできる。
 */

/** 見間違えやすい文字（0 O 1 l I）を除いた文字の種類。 */
const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '23456789';
const SYMBOLS = '!@#$%&*+-_';
/** 暗証番号はサイトの指定に合わせるため 0〜9 をすべて使う。 */
const PIN_DIGITS = '0123456789';

export const DEFAULT_GENERATOR_OPTIONS = Object.freeze({ length: 20, symbols: true, digitsOnly: false });
export const MIN_LENGTH = 4;
export const MAX_LENGTH = 64;
/** 変更前のパスワードを残す日数。 */
export const PREVIOUS_PASSWORD_DAYS = 30;
/** 使い回しの一覧で先に並べるカテゴリ（前ほど優先）。 */
export const REUSE_PRIORITY_CATEGORIES = ['金融', '保険', '通販', 'ショッピング', '行政', '公共料金', '通信'];

/**
 * 生成の条件を、使える範囲の値にそろえる。
 * @param {{length?:number,symbols?:boolean,digitsOnly?:boolean}|null|undefined} options
 * @returns {{length:number,symbols:boolean,digitsOnly:boolean}}
 */
export function normalizeGeneratorOptions(options) {
  const o = options || {};
  const raw = Number(o.length);
  const length = Number.isFinite(raw) ? Math.min(MAX_LENGTH, Math.max(MIN_LENGTH, Math.round(raw))) : DEFAULT_GENERATOR_OPTIONS.length;
  return { length, symbols: o.symbols !== false, digitsOnly: o.digitsOnly === true };
}

/**
 * 0以上 n 未満の偏りのない整数を返す関数を作る。剰余の偏りは棄却法で避ける。
 * @param {(array:Uint32Array)=>Uint32Array} fill crypto.getRandomValues 相当
 */
function makeRandomInt(fill) {
  const buf = new Uint32Array(1);
  return n => {
    const limit = Math.floor(0x100000000 / n) * n;
    let x;
    do { fill(buf); x = buf[0]; } while (x >= limit);
    return x % n;
  };
}

/**
 * ランダムなパスワードを作る。数字だけでなければ、英大文字・英小文字・数字（記号ありなら記号も）を最低1文字ずつ含める。
 * @param {{length?:number,symbols?:boolean,digitsOnly?:boolean}} [options]
 * @param {(array:Uint32Array)=>Uint32Array} [fill] テスト用に差し替えられる乱数源
 * @returns {string}
 */
export function generatePassword(options, fill = a => crypto.getRandomValues(a)) {
  const { length, symbols, digitsOnly } = normalizeGeneratorOptions(options);
  const randomInt = makeRandomInt(fill);
  const pick = set => set[randomInt(set.length)];
  if (digitsOnly) return Array.from({ length }, () => pick(PIN_DIGITS)).join('');
  const groups = symbols ? [UPPER, LOWER, DIGITS, SYMBOLS] : [UPPER, LOWER, DIGITS];
  const all = groups.join('');
  const chars = groups.map(pick);
  while (chars.length < length) chars.push(pick(all));
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

/** カテゴリの優先順位（小さいほど先）。 */
function categoryRank(category) {
  const i = REUSE_PRIORITY_CATEGORIES.indexOf(category);
  return i < 0 ? REUSE_PRIORITY_CATEGORIES.length : i;
}

/** 漏えいチェックで漏えいの記録が見つかった登録か。 */
export function isBreached(record) {
  return Number(record?.breach?.count) > 0;
}

/** 登録の優先順位（小さいほど先）。漏えいしたものを最優先、次にカテゴリ順。 */
export function recordRank(record) {
  if (isBreached(record)) return -1;
  // SMS・メールのコードの2段階認証は、同じカテゴリの中で後ろに回す
  return categoryRank(record.category) + (record.twoFactor === 'sms' ? 0.5 : 0);
}

/** 2段階認証の種類。''=なし・わからない、'sms'=SMS・メールのコード、'app'=認証アプリ・パスキー。 */
export const TWO_FACTOR_LABELS = { '': 'なし・わからない', sms: 'SMS・メールのコード', app: '認証アプリ・パスキー' };

/**
 * メールアカウント（Google・Microsoft・Apple・Yahoo などのメールを含むアカウント）か。
 * 多くのサイトはメールでパスワードをリセットできるので、2段階認証があってもパスワードを変える対象に残す。
 */
export function isMailAccount(record) {
  const haystack = `${record.serviceName || ''} ${hostFrom(record)}`.toLowerCase();
  return /gmail|google|outlook|hotmail|live\.com|microsoft|icloud|apple|yahoo|mail|メール/.test(haystack);
}

/**
 * 2段階認証（認証アプリ・パスキー）があるので、パスワードの変更を後回しにできる登録か。
 * SMS・メールのコードは破られることがあるので対象にしない。メールアカウントも対象にしない。
 */
export function isSecuredBy2FA(record) {
  return record.twoFactor === 'app' && !isMailAccount(record);
}

/** 優先順位で並べるための比較関数。 */
export function compareByPriority(a, b) {
  return recordRank(a) - recordRank(b) || String(a.serviceName || '').localeCompare(String(b.serviceName || ''), 'ja');
}

/**
 * 同じパスワードを使っている登録をまとめる。2件以上のまとまりだけを返す。
 * 並び順: 漏えいした登録を含むまとまりが最初、次に金融・通販などを含むまとまり、同じ優先度なら件数の多い順。まとまりの中も優先カテゴリ順。
 * @template {{password?:string,category?:string,serviceName?:string}} T
 * @param {T[]} records
 * @returns {T[][]}
 */
export function findReusedGroups(records) {
  const byPassword = new Map();
  for (const r of records) {
    if (!r.password) continue;
    if (!byPassword.has(r.password)) byPassword.set(r.password, []);
    byPassword.get(r.password).push(r);
  }
  const groups = [...byPassword.values()].filter(g => g.length > 1).map(g => [...g].sort(compareByPriority));
  const groupRank = g => Math.min(...g.map(recordRank));
  return groups.sort((a, b) => groupRank(a) - groupRank(b) || b.length - a.length);
}

/**
 * 変更前のパスワードが保存期限を過ぎているか。
 * @param {{previousPassword?:string|null,passwordChangedAt?:string|null}} record
 * @param {Date} [now]
 */
export function isPreviousPasswordExpired(record, now = new Date()) {
  if (!record.previousPassword) return false;
  const changed = Date.parse(record.passwordChangedAt || '');
  if (!Number.isFinite(changed)) return true;
  return now.getTime() - changed >= PREVIOUS_PASSWORD_DAYS * 24 * 60 * 60 * 1000;
}

/**
 * 使い回しの一覧に出すまとまり。「後で変える」印の登録と、2段階認証（認証アプリ・パスキー）で守られた登録は外し、
 * 残る登録の無いまとまりは出さない。
 * @template {{changeLater?:boolean}} T
 * @param {T[][]} groups findReusedGroups の結果
 * @returns {{records:T[], total:number, later:number}[]}
 */
export function visibleReusedGroups(groups) {
  return groups
    .map(g => ({
      records: g.filter(r => !r.changeLater && !isSecuredBy2FA(r)),
      total: g.length,
      later: g.filter(r => r.changeLater).length,
      secured: g.filter(r => !r.changeLater && isSecuredBy2FA(r)).length,
    }))
    .filter(g => g.records.length > 0);
}

/**
 * パスワード変更ページのURL（/.well-known/change-password）。http(s) のURLが無ければ空文字。
 * 対応していないサイトでは、サイト側でトップページなどに転送されるか、404になる。
 * @param {string} url
 */
export function changePasswordUrl(url) {
  if (!url) return '';
  try {
    const parsed = new URL(url.includes('://') ? url : `https://${url}`);
    if (!/^https?:$/.test(parsed.protocol)) return '';
    return `${parsed.origin}/.well-known/change-password`;
  } catch { return ''; }
}

/** 文字列の SHA-1 を大文字の16進で返す（Have I Been Pwned の形式）。 */
export async function sha1Hex(text) {
  const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

/**
 * Have I Been Pwned の range API の応答から、指定した後半35文字の出現回数を読む。無ければ0。
 * 応答は「後半35文字:回数」の行。Add-Padding で付く回数0の行も同じ形式なので、そのまま扱える。
 * @param {string} body
 * @param {string} suffix
 */
export function parsePwnedRange(body, suffix) {
  const target = suffix.toUpperCase();
  for (const line of body.split(/\r?\n/)) {
    const [s, count] = line.trim().split(':');
    if (s && s.toUpperCase() === target) return Number(count) || 0;
  }
  return 0;
}

/**
 * パスワードの一覧を k-匿名性の方式で調べる。外に送るのは SHA-1 の先頭5文字だけ。
 * 同じ先頭5文字は1回だけ問い合わせる。
 * @param {string[]} passwords
 * @param {(prefix:string)=>Promise<string>} fetchRange 先頭5文字を受け取り、range API の応答本文を返す
 * @param {{concurrency?:number,onProgress?:(done:number,total:number)=>void}} [options]
 * @returns {Promise<Map<string,number>>} パスワード → 漏えいの記録の回数
 */
export async function checkPwnedPasswords(passwords, fetchRange, { concurrency = 4, onProgress } = {}) {
  const unique = [...new Set(passwords.filter(Boolean))];
  const hashes = new Map();
  for (const pw of unique) hashes.set(pw, await sha1Hex(pw));
  const byPrefix = new Map();
  for (const [pw, hash] of hashes) {
    const prefix = hash.slice(0, 5);
    if (!byPrefix.has(prefix)) byPrefix.set(prefix, []);
    byPrefix.get(prefix).push(pw);
  }
  const prefixes = [...byPrefix.keys()];
  const result = new Map();
  let next = 0, done = 0;
  const worker = async () => {
    while (next < prefixes.length) {
      const prefix = prefixes[next++];
      const body = await fetchRange(prefix);
      for (const pw of byPrefix.get(prefix)) result.set(pw, parsePwnedRange(body, hashes.get(pw).slice(5)));
      done++;
      onProgress?.(done, prefixes.length);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, prefixes.length) }, worker));
  return result;
}

/** URL かサービス名からホスト名を取り出す（小文字、先頭の www. は除く）。 */
function hostFrom(record) {
  for (const value of [record.url, record.serviceName]) {
    if (!value) continue;
    try {
      const parsed = new URL(value.includes('://') ? value : `http://${value}`);
      if (parsed.hostname && !/\s/.test(value.trim())) return parsed.hostname.toLowerCase().replace(/^www\./, '');
    } catch { /* 次の候補へ */ }
  }
  return '';
}

/**
 * 家庭内・社内の機器（ルーターなど）の登録か。プライベートIPアドレス、localhost、.local のホスト。
 * インターネット側から直接は狙われないので、使い回し・漏えいの件数から外す。
 */
export function isLocalDevice(record) {
  const host = hostFrom(record);
  if (!host) return false;
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.localhost')) return true;
  const m = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const [a, b] = [Number(m[1]), Number(m[2])];
  return a === 10 || a === 127 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 169 && b === 254);
}

/** 重要とみなすカテゴリ。 */
export const IMPORTANT_CATEGORIES = ['金融', '保険', '通販', 'ショッピング', '行政'];

/**
 * 重要とみなすサービス名・ホスト名の手がかり。
 * メール（取られると他のサイトのパスワードを全部リセットされる）、中心になるアカウント、お金、行政。
 */
const IMPORTANT_PATTERNS = [
  // メール・中心になるアカウント
  /gmail|google|outlook|hotmail|live\.com|microsoft|apple|icloud|yahoo|docomo|au\.com|softbank|ymobile|nifty|biglobe|ocn\.ne|so-net|mail|メール|line\.me|dropbox|github/,
  // お金
  /bank|銀行|信金|信用金庫|証券|カード|card|paypal|paypay|pay\.|merpay|jcb|visa|mastercard|amex|saison|aeon|smbc|mufg|mizuho|resona|jp-bank|ゆうちょ|sbisec|monex|matsui|nomura|daiwa|rakuten-sec|kabu|ペイ/,
  // 通販
  /amazon|rakuten|楽天|mercari|メルカリ|shop|ショップ|通販|zozo|yodobashi|biccamera|ヨドバシ|ビックカメラ|yahoo-shopping/,
  // 行政
  /\.go\.jp|\.lg\.jp|マイナ|myna|e-tax|nenkin|年金/,
];

/** 重要な登録か（カテゴリ、またはサービス名・ホスト名で判定）。 */
export function isImportant(record) {
  if (IMPORTANT_CATEGORIES.includes(record.category)) return true;
  const haystack = `${record.serviceName || ''} ${hostFrom(record)} ${record.url || ''}`.toLowerCase();
  return IMPORTANT_PATTERNS.some(p => p.test(haystack));
}

/**
 * 「重要なものだけ残す」の振り分け。使い回し・漏えいのある登録（機器と「後で変える」済みは除く）を、
 * 重要なもの（keep）とそれ以外（later）に分ける。
 * @template {{id?:any,password?:string,category?:string,serviceName?:string,url?:string,changeLater?:boolean,breach?:{count:number}|null}} T
 * @param {T[]} records
 * @returns {{keep:T[], later:T[], local:number}}
 */
export function planTriage(records) {
  const online = records.filter(r => !isLocalDevice(r));
  const reused = new Set(findReusedGroups(online).flat());
  const problems = online.filter(r => !r.changeLater && !isSecuredBy2FA(r) && (reused.has(r) || isBreached(r)));
  return {
    keep: problems.filter(isImportant).sort(compareByPriority),
    later: problems.filter(r => !isImportant(r)),
    local: records.length - online.length,
  };
}
