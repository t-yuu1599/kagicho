/**
 * ブラウザのパスワードマネージャが書き出したCSVを読む純粋関数。DOMに触れないので単体テストできる。
 *
 * 対応する形式（1行目の列名で判断する。大文字小文字は区別しない）:
 * - Chrome / Edge: name,url,username,password,note
 * - Firefox:       url,username,password,httpRealm,formActionOrigin,guid,...
 * - Safari:        Title,URL,Username,Password,Notes,OTPAuth
 */

/** 列名ごとの読み替え。左が鍵帳の項目、右が各ブラウザの列名。 */
const COLUMN_ALIASES = {
  name: ['name', 'title'],
  url: ['url', 'login_uri', 'website'],
  userId: ['username', 'login_username', 'login'],
  password: ['password', 'login_password'],
  memo: ['note', 'notes', 'comment', 'extra'],
};

/**
 * RFC 4180 形式のCSVを行の配列にする。引用符内の改行・カンマ・"" に対応。先頭のBOMは除く。
 * @param {string} text
 * @returns {string[][]}
 */
export function parseCsv(text) {
  const src = text.replace(/^﻿/, '');
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (quoted) {
      if (c === '"') {
        if (src[i + 1] === '"') { field += '"'; i++; } else quoted = false;
      } else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && src[i + 1] === '\n') i++;
      row.push(field); rows.push(row); row = []; field = '';
    } else field += c;
  }
  if (field !== '' || row.length) { row.push(field); rows.push(row); }
  return rows.filter(r => r.some(v => v.trim() !== ''));
}

/**
 * CSVの文字列から、取り込み候補の配列を作る。パスワードの無い行は除く。
 * @param {string} text
 * @returns {{name:string,url:string,userId:string,password:string,memo:string}[]}
 * @throws {Error} 列名からブラウザの形式だと判断できないとき
 */
export function readBrowserCsv(text) {
  const [header, ...body] = parseCsv(text);
  if (!header) throw new Error('CSVが空です');
  const names = header.map(h => h.trim().toLowerCase());
  const index = {};
  for (const [key, aliases] of Object.entries(COLUMN_ALIASES)) index[key] = names.findIndex(n => aliases.includes(n));
  if (index.password < 0 || (index.url < 0 && index.name < 0)) throw new Error('パスワードの列が見つかりません');
  const get = (row, key) => (index[key] >= 0 ? (row[index[key]] ?? '') : '');
  return body
    .map(row => ({
      name: get(row, 'name').trim(),
      url: get(row, 'url').trim(),
      userId: get(row, 'userId').trim(),
      password: get(row, 'password'),
      memo: get(row, 'memo').trim(),
    }))
    .filter(x => x.password !== '');
}

/**
 * URLからホスト名を取り出す（先頭の www. は除く）。読めなければ空文字。
 * @param {string} url
 */
export function hostOf(url) {
  if (!url) return '';
  try {
    const parsed = new URL(url.includes('://') ? url : `https://${url}`);
    if (!/^https?:$/.test(parsed.protocol)) return '';
    return parsed.hostname.replace(/^www\./, '');
  } catch { return ''; }
}

/** CSVの1項目を必要なら引用符で囲む。 */
function csvField(value) {
  const s = String(value ?? '');
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/**
 * 登録をブラウザに読み込ませるCSV（Chrome形式: name,url,username,password,note）にする。
 * Chrome / Edge / Firefox / Safari はどれもこの形式を読み込める。
 * ブラウザはURLの無い行を読み込まないので、http(s) のURLがある登録だけを書き出す。
 * @param {{serviceName?:string,url?:string,userId?:string,password?:string,memo?:string}[]} records
 * @returns {{csv:string, exported:number, skipped:number}}
 */
export function toBrowserCsv(records) {
  const lines = ['name,url,username,password,note'];
  let exported = 0;
  for (const r of records) {
    if (!r.password || !hostOf(r.url || '')) continue;
    const url = r.url.includes('://') ? r.url : `https://${r.url}`;
    lines.push([r.serviceName, url, r.userId, r.password, r.memo].map(csvField).join(','));
    exported++;
  }
  return { csv: `${lines.join('\r\n')}\r\n`, exported, skipped: records.length - exported };
}

/**
 * 重複を除いて、追加するものを決める。
 * サービス名（大文字小文字は無視）・ID・パスワードがすべて同じものは、既存の登録・CSV内のどちらとも重複とみなす。
 * @template {{serviceName:string,userId:string,password:string}} T
 * @param {T[]} candidates サービス名を決めた取り込み候補
 * @param {{serviceName?:string,userId?:string,password?:string}[]} existing 今の登録
 * @returns {{toAdd:T[], skipped:number}}
 */
export function planImport(candidates, existing) {
  const keyOf = x => JSON.stringify([(x.serviceName || '').trim().toLowerCase(), x.userId || '', x.password || '']);
  const seen = new Set(existing.map(keyOf));
  const toAdd = [];
  for (const c of candidates) {
    const key = keyOf(c);
    if (seen.has(key)) continue;
    seen.add(key);
    toAdd.push(c);
  }
  return { toAdd, skipped: candidates.length - toAdd.length };
}
