/**
 * 鍵帳のUI、IndexedDB、Vault暗号化、OneDrive同期。
 * OAuthの開始とトークン更新はauth.jsへ委譲する。
 */
import { authenticateGoogle, googleConfigured, microsoftConfigured, getMicrosoftAccessToken, clearMicrosoftAccessToken } from './auth.js?v=13';
import { cloudVersionOf, planSync, nextUploadRevision } from './sync-plan.js?v=13';
import { readBrowserCsv, hostOf, planImport, toBrowserCsv } from './csv-import.js?v=16';
import { generatePassword as makePassword, normalizeGeneratorOptions, findReusedGroups, isPreviousPasswordExpired, PREVIOUS_PASSWORD_DAYS, isBreached, compareByPriority, visibleReusedGroups, changePasswordUrl, checkPwnedPasswords, isLocalDevice, planTriage, isSecuredBy2FA, TWO_FACTOR_LABELS } from './password-tools.js?v=23';

const DB_NAME = 'kagicho-vault';
const DB_VERSION = 1;
const STORE = 'secure';
const DEFAULT_CATEGORIES = ['通販','金融','保険','ソフトウェア','通信','公共料金','行政','仕事','SNS','動画・配信','ゲーム','ショッピング','その他'];
const encoder = new TextEncoder();
const decoder = new TextDecoder();

const SERVICE_RULES = [
  {match:/amazon/i,name:'Amazon',reading:'アマゾン',category:'通販',tags:['EC','買い物','配送','ショッピング']},
  {match:/github/i,name:'GitHub',reading:'ギットハブ',category:'ソフトウェア',tags:['開発','Git']},
  {match:/google/i,name:'Google',reading:'グーグル',category:'ソフトウェア',tags:['検索','クラウド']},
  {match:/microsoft/i,name:'Microsoft',reading:'マイクロソフト',category:'ソフトウェア',tags:['Windows','Office','PC']},
  {match:/apple/i,name:'Apple',reading:'アップル',category:'ソフトウェア',tags:['iPhone','Mac']},
  {match:/netflix/i,name:'Netflix',reading:'ネットフリックス',category:'動画・配信',tags:['動画','映画']},
  {match:/youtube/i,name:'YouTube',reading:'ユーチューブ',category:'動画・配信',tags:['動画','Google']},
  {match:/(x\.com|twitter)/i,name:'X',reading:'エックス',category:'SNS',tags:['SNS']},
  {match:/instagram/i,name:'Instagram',reading:'インスタグラム',category:'SNS',tags:['SNS','写真']},
  {match:/rakuten/i,name:'楽天',reading:'ラクテン',category:'通販',tags:['EC','買い物']},
  {match:/yahoo/i,name:'Yahoo!',reading:'ヤフー',category:'通信',tags:['検索','メール']}
];

const $ = id => document.getElementById(id);
const ui = Object.fromEntries(['searchInput','clearSearch','categoryChips','resultTitle','resultCount','credentialList','emptyState','emptyTitle','emptyMessage','addButton','editorDialog','editorForm','editorTitle','recordId','serviceName','userId','password','generatePassword','url','category','tags','reading','memo','advancedFields','deleteButton','settingsButton','settingsDialog','closeSettings','lockTimeout','exportButton','importButton','importFile','browserImportButton','browserImportFile','browserExportButton','genLength','genSymbols','genDigitsOnly','reuseWarning','changePasswordButton','previousPasswordPanel','previousPasswordInfo','copyPreviousPassword','copyNewPassword','revertPassword','clearPreviousPassword','openChangePageButton','changeLaterButton','breachWarning','breachCheckButton','breachStatusText','bulkLaterButton','triageButton','togglePassword','twoFactor','previousPasswordValue','togglePreviousPassword','lockButton','lockDialog','unlockButton','toast','syncButton','syncStatus','categoryOptions','googleAccountText','googleConnectButton','oneDriveAccountText','oneDriveConnectButton','accountError','authDialog','googleSignInButton','authError','recoveryStatusText','recoveryButton','recoveryDialog','closeRecovery','masterStatusText','masterPassword','masterPasswordConfirm','setMasterButton','recoveryKeyStatusText','generateRecoveryKeyButton','recoveryKeyDisplay','recoveryKeyText','recoveryKeySaved','recoveryError','restoreDialog','closeRestore','restoreMasterPassword','restoreRecoveryKey','restoreError','cancelRestoreButton','confirmRestoreButton','cloudRecoveryToggle','restoreTitle','restoreNote'].map(id => [id,$(id)]));

let db;
let vaultKey = null;
let state = freshState();
let selectedCategory = '';
/** 一覧の特別な表示。''=通常、'reused'=使い回し、'breached'=漏えい、'later'=後で変える。 */
let specialView = '';
/** 使い回しになっている登録のID（一覧の印に使う）。render のたびに作り直す。 */
let reusedIds = new Set();
/** いま一覧に表示している登録（まとめて「後で変える」の対象）。render のたびに作り直す。 */
let shownRecords = [];
let lockTimer;
let revealTimers = new Map();
let saveQueue = Promise.resolve();
let currentGoogleUser = null;
let syncInProgress = false;
let syncProblem = '';
// ロックのたびに増やす。同期の途中でロックされたら、その同期の結果を捨てるために使う。
let lockGeneration = 0;
// 最後にユーザーが操作した時刻。自動ロックはタイマーではなくこの経過時間で判定する。
let lastActivityAt = Date.now();

function freshState(){return {formatVersion:1,revision:0,updatedAt:new Date(0).toISOString(),deviceId:crypto.randomUUID(),syncedVersion:null,records:[],categories:[...DEFAULT_CATEGORIES],settings:{lockMinutes:15,google:null,microsoft:null,deviceLabel:'',keyExchange:null},dirty:false};}
function bytesToBase64(bytes){let s=''; for(let i=0;i<bytes.length;i+=0x8000)s+=String.fromCharCode(...bytes.subarray(i,i+0x8000)); return btoa(s);}
function base64ToBytes(value){const s=atob(value), out=new Uint8Array(s.length); for(let i=0;i<s.length;i++)out[i]=s.charCodeAt(i); return out;}
function request(req){return new Promise((resolve,reject)=>{req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(req.error);});}

async function openDatabase(){
  db=await new Promise((resolve,reject)=>{const req=indexedDB.open(DB_NAME,DB_VERSION);req.onupgradeneeded=()=>req.result.createObjectStore(STORE);req.onsuccess=()=>resolve(req.result);req.onerror=()=>reject(req.error);});
}
async function dbGet(key){return request(db.transaction(STORE).objectStore(STORE).get(key));}
async function dbPut(key,value){return request(db.transaction(STORE,'readwrite').objectStore(STORE).put(value,key));}

async function initializeKeys(){
  let deviceKey=await dbGet('deviceKey');
  let wrapped=await dbGet('wrappedVaultKey');
  if(!deviceKey || !wrapped){
    deviceKey=await crypto.subtle.generateKey({name:'AES-KW',length:256},false,['wrapKey','unwrapKey']);
    vaultKey=await crypto.subtle.generateKey({name:'AES-GCM',length:256},true,['encrypt','decrypt']);
    wrapped=await crypto.subtle.wrapKey('raw',vaultKey,deviceKey,'AES-KW');
    await dbPut('deviceKey',deviceKey); await dbPut('wrappedVaultKey',wrapped);
  }else{
    vaultKey=await crypto.subtle.unwrapKey('raw',wrapped,deviceKey,'AES-KW',{name:'AES-GCM',length:256},true,['encrypt','decrypt']);
  }
}

async function encryptState(value){
  if(!vaultKey)throw new Error('Vault is locked');
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv},vaultKey,encoder.encode(JSON.stringify(value)));
  return {version:1,algorithm:'AES-GCM',iv:bytesToBase64(iv),ciphertext:bytesToBase64(new Uint8Array(ciphertext))};
}
async function decryptStateWith(key,blob){
  const clear=await crypto.subtle.decrypt({name:'AES-GCM',iv:base64ToBytes(blob.iv)},key,base64ToBytes(blob.ciphertext));
  return JSON.parse(decoder.decode(clear));
}
async function decryptState(blob){return decryptStateWith(vaultKey,blob);}
async function loadState(){
  const encrypted=await dbGet('vault');
  if(!encrypted){state=freshState();ensureSettingsDefaults();await persistState(false);return;}
  const defaults=freshState(),loaded=await decryptState(encrypted);
  state={...defaults,...loaded,settings:{...defaults.settings,...loaded.settings}};
  ensureSettingsDefaults();
  state.categories=[...new Set([...DEFAULT_CATEGORIES,...(state.categories||[])])];
}
/**
 * 暗号化保存を直列に実行する。キュー自体は失敗しても次の保存を止めないよう常に成功扱いに戻し、
 * 失敗はこの保存の呼び出し元にだけ返す。
 */
function enqueueSave(snapshot){
  const task=saveQueue.then(async()=>dbPut('vault',await encryptState(snapshot)));
  saveQueue=task.catch(()=>{});
  return task;
}
/** @returns {Promise<boolean>} 保存できたらtrue */
async function persistState(markDirty=true){
  state.revision+=1;state.updatedAt=new Date().toISOString();state.dirty=markDirty;
  const snapshot=JSON.parse(JSON.stringify(state));
  try{await enqueueSave(snapshot);return true;}
  catch(error){console.error('Vault save failed',error);showToast('保存に失敗しました');return false;}
  finally{updateSyncStatus();}
}
async function storeStateWithoutRevision(){
  await enqueueSave(JSON.parse(JSON.stringify(state)));
}
/** 使用回数はこの端末だけの記録。同期対象の変更(dirty)にしない。 */
async function recordUsage(record){
  record.useCount=(record.useCount||0)+1;
  try{await storeStateWithoutRevision();}catch(error){console.error('Usage save failed',error);}
}
function encodePathSegment(value){return encodeURIComponent(value).replace(/%2F/gi,'_');}
function detectDeviceLabel(){
  const ua=navigator.userAgent||'';
  const browser=/Edg\//.test(ua)?'Edge':/Chrome\//.test(ua)?'Chrome':/Safari\//.test(ua)&&!/Chrome\//.test(ua)?'Safari':/Firefox\//.test(ua)?'Firefox':'Browser';
  const device=/iPhone|Android.+Mobile/.test(ua)?'スマホ':/iPad|Android/.test(ua)?'タブレット':'PC';
  return `${browser} (${device})`;
}
async function updateLocalStateMetadata(mutator){
  mutator();
  await storeStateWithoutRevision();
}
function ensureSettingsDefaults(){
  state.settings=state.settings||{};
  if(typeof state.settings.lockMinutes!=='number')state.settings.lockMinutes=15;
  if(!state.settings.deviceLabel)state.settings.deviceLabel=detectDeviceLabel();
  if(!('google'in state.settings))state.settings.google=null;
  if(!('microsoft'in state.settings))state.settings.microsoft=null;
  if(!('keyExchange'in state.settings))state.settings.keyExchange=null;
}

function normalize(value=''){
  return value.normalize('NFKC').toLowerCase().replace(/[\s\-_.・／/\\:：,，。!！?？'"「」『』【】()[\]{}]/g,'').replace(/[ぁ-ゖ]/g,ch=>String.fromCharCode(ch.charCodeAt(0)+0x60));
}
function levenshtein(a,b){
  if(a===b)return 0;if(!a.length)return b.length;if(!b.length)return a.length;
  let prev=Array.from({length:b.length+1},(_,i)=>i);
  for(let i=1;i<=a.length;i++){const curr=[i];for(let j=1;j<=b.length;j++)curr[j]=Math.min(curr[j-1]+1,prev[j]+1,prev[j-1]+(a[i-1]===b[j-1]?0:1));prev=curr;}return prev[b.length];
}
function fieldScore(field,query,weight=1){
  const value=normalize(field);if(!value)return 0;if(value===query)return 100*weight;if(value.startsWith(query))return 75*weight;if(value.includes(query))return 55*weight;
  const distance=levenshtein(value,query);const limit=Math.max(1,Math.floor(Math.max(value.length,query.length)*.34));return distance<=limit?(35-distance*5)*weight:0;
}
function scoreRecord(record,rawQuery){
  const query=normalize(rawQuery);if(!query)return 1+(record.favorite?1000:0)+(record.useCount||0);
  const scores=[fieldScore(record.serviceName,query,1.2),fieldScore(record.reading,query,1.05),fieldScore(record.userId,query,.9),fieldScore(record.url,query,.75),fieldScore(record.category,query,.8),...(record.tags||[]).map(x=>fieldScore(x,query,.85)),fieldScore(record.memo,query,.55)];
  const best=Math.max(...scores);return best?best+(record.favorite?3:0)+Math.min(record.useCount||0,20)/10:0;
}
function filteredRecords(){
  const query=ui.searchInput.value;return state.records.map(record=>({record,score:scoreRecord(record,query)})).filter(x=>x.score>0&&(!selectedCategory||x.record.category===selectedCategory)).sort((a,b)=>b.score-a.score||new Date(b.record.updatedAt)-new Date(a.record.updatedAt)).map(x=>x.record);
}

function escapeHtml(value=''){const el=document.createElement('span');el.textContent=value;return el.innerHTML;}
function render(){
  const groups=findReusedGroups(state.records.filter(r=>!isLocalDevice(r)));reusedIds=new Set(groups.flat().map(x=>x.id));const visible=visibleReusedGroups(groups);
  renderCategories(visible);ui.credentialList.replaceChildren();
  const query=ui.searchInput.value.trim();
  if(specialView==='reused')renderReusedGroups(visible,query);
  else if(specialView)renderFlagged(specialView,query);
  else{
    const records=filteredRecords();shownRecords=records;records.forEach(record=>ui.credentialList.append(cardFor(record)));
    ui.resultTitle.textContent=selectedCategory|| (query?`「${query}」の結果`:'すべて');ui.resultCount.textContent=`${records.length}件`;
    ui.emptyState.hidden=records.length!==0;ui.emptyTitle.textContent=state.records.length?(query||selectedCategory?'見つかりませんでした':'表示できる項目がありません'):'まだ登録がありません';
    ui.emptyMessage.textContent=state.records.length?'検索語やカテゴリを変えてみてください。':'右下の＋から、最初のログイン情報を登録できます。';
  }
  ui.clearSearch.hidden=!query;updateBulkLaterButton(query);updateCategoryOptions();updateAccountUI();updateSyncStatus();
}
/** 検索・カテゴリ・使い回し・漏えいで絞り込んでいるときだけ、表示中の登録をまとめて「後で変える」にするボタンを出す。 */
/** 漏えいとして数える登録か。機器（192.168 など）は外す。 */
function isOnlineBreached(record){return isBreached(record)&&!isLocalDevice(record)&&!isSecuredBy2FA(record);}
/**
 * 絞り込んでいるときだけ、表示中の登録をまとめて「後で変える」にするボタンを出す。
 * 「後で変える」の一覧では逆に、まとめて外すボタンにする（振り分けの間違いを戻すため）。
 */
function updateBulkLaterButton(query){
  if(specialView==='later'){
    const targets=shownRecords.filter(r=>r.changeLater);
    ui.bulkLaterButton.hidden=!targets.length;ui.bulkLaterButton.textContent=`表示中の${targets.length}件の「後で変える」を外す`;
  }else{
    const narrowed=!!(query||selectedCategory||specialView);
    const targets=narrowed?shownRecords.filter(r=>!r.changeLater):[];
    ui.bulkLaterButton.hidden=!targets.length;ui.bulkLaterButton.textContent=`表示中の${targets.length}件を「後で変える」に`;
  }
  const plan=specialView==='reused'||specialView==='breached'?planTriage(state.records):null;
  ui.triageButton.hidden=!(plan&&plan.later.length);
  if(plan)ui.triageButton.textContent=`重要なものだけ残す（${plan.later.length}件を後回し）`;
}
function listNames(records,limit=8){
  const names=records.slice(0,limit).map(r=>`・${r.serviceName}${r.userId?`（${r.userId}）`:''}`).join('\n');
  return records.length>limit?`${names}\n…ほか${records.length-limit}件`:names;
}
async function bulkChangeLater(){
  const unmark=specialView==='later';
  const targets=shownRecords.filter(r=>unmark?r.changeLater:!r.changeLater);if(!targets.length)return;
  if(!confirm(unmark?`次の${targets.length}件の「後で変える」を外します。\n\n${listNames(targets)}\n\nよろしいですか？`:`次の${targets.length}件を「後で変える」にします。\n\n${listNames(targets)}\n\nよろしいですか？`))return;
  targets.forEach(r=>{r.changeLater=!unmark;});
  if(!await persistState()){targets.forEach(r=>{r.changeLater=unmark;});return;}
  render();showToast(unmark?`${targets.length}件の「後で変える」を外しました`:`${targets.length}件を「後で変える」にしました`);
}
/** 重要なもの（メール・中心アカウント・金融・通販・行政）だけを使い回し・漏えいの一覧に残し、それ以外をまとめて「後で変える」にする。 */
async function triageImportant(){
  const plan=planTriage(state.records);if(!plan.later.length){showToast('後回しにできる登録はありません');return;}
  const message=`重要と判定した${plan.keep.length}件を残し、それ以外の${plan.later.length}件を「後で変える」にします。\n\n残すもの:\n${plan.keep.length?listNames(plan.keep,10):'（なし）'}\n\n重要なのに残っていないものは、あとで「後で変える」の一覧から検索して外せます。${plan.local?`\n機器の登録（192.168 など）${plan.local}件は、もともと件数に入れていません。`:''}\n\nよろしいですか？`;
  if(!confirm(message))return;
  plan.later.forEach(r=>{r.changeLater=true;});
  if(!await persistState()){plan.later.forEach(r=>{r.changeLater=false;});return;}
  specialView='reused';selectedCategory='';ui.searchInput.value='';render();
  showToast(`${plan.later.length}件を後回しにしました。残りは${plan.keep.length}件です`,5000);
}
/** 同じパスワードの登録をまとまりごとに表示する（「後で変える」印のものは除く）。検索語があれば、どれか1件が当たるまとまりだけを出す。 */
function renderReusedGroups(groups,query){
  const shown=query?groups.filter(g=>g.records.some(r=>scoreRecord(r,query)>0)):groups;
  for(const group of shown){
    const heading=document.createElement('h3');heading.className='reuse-heading';const notes=[group.later?`${group.later}件は後で変える`:'',group.secured?`${group.secured}件は2段階認証あり`:''].filter(Boolean).join('・');heading.textContent=`同じパスワード・${group.total}件${notes?`（うち${notes}）`:''}`;
    ui.credentialList.append(heading);group.records.forEach(record=>ui.credentialList.append(cardFor(record)));
  }
  shownRecords=shown.flatMap(g=>g.records);const total=shownRecords.length;
  ui.resultTitle.textContent='使い回し';ui.resultCount.textContent=shown.length?`${shown.length}組・${total}件（漏えい・金融・通販から順に表示）`:'0件';
  ui.emptyState.hidden=shown.length!==0;
  ui.emptyTitle.textContent=groups.length?'見つかりませんでした':'使い回しはありません';
  ui.emptyMessage.textContent=groups.length?'検索語を変えてみてください。':'同じパスワードを使っている登録はありません（後で変える印のものは除く）。';
}
/** 漏えい・後で変える の一覧。優先順（漏えい→金融・通販→…）に並べる。 */
function renderFlagged(view,query){
  const match=view==='breached'?isOnlineBreached:view==='secured'?r=>!!r.twoFactor:r=>!!r.changeLater;
  const text={
    breached:{title:'漏えい',count:'最優先で変えてください',empty:'漏えいの記録はありません',hint:'設定の「漏えいチェック」で調べた結果です。'},
    secured:{title:'2段階認証あり',count:'認証アプリ・パスキーのものは使い回し・漏えいの一覧から外しています',empty:'2段階認証ありの登録はありません',hint:'編集画面の「2段階認証」で設定できます。'},
    later:{title:'後で変える',count:'次にログインしたときに変える',empty:'後で変える登録はありません',hint:'編集画面の「次にログインしたら変える」で印を付けられます。'},
  }[view];
  const all=state.records.filter(match);
  const records=all.filter(r=>!query||scoreRecord(r,query)>0).sort(compareByPriority);
  shownRecords=records;records.forEach(record=>ui.credentialList.append(cardFor(record)));
  ui.resultTitle.textContent=text.title;
  ui.resultCount.textContent=`${records.length}件（${text.count}）`;
  ui.emptyState.hidden=records.length!==0;
  ui.emptyTitle.textContent=all.length?'見つかりませんでした':text.empty;
  ui.emptyMessage.textContent=all.length?'検索語を変えてみてください。':text.hint;
}
function updateAccountUI(){
  if(!googleConfigured()){ui.googleAccountText.textContent='Google Client IDが未設定';ui.googleConnectButton.disabled=true;}
  else if(currentGoogleUser||state.settings.google){ui.googleAccountText.textContent=(currentGoogleUser||state.settings.google).email||'接続済み';ui.googleConnectButton.textContent='再確認';ui.googleConnectButton.disabled=false;}
  else{ui.googleAccountText.textContent='未接続';ui.googleConnectButton.textContent='接続';ui.googleConnectButton.disabled=false;}
  if(!microsoftConfigured()){ui.oneDriveAccountText.textContent='Microsoft Client IDが未設定';ui.oneDriveConnectButton.disabled=true;}
  else if(state.settings.microsoft){ui.oneDriveAccountText.textContent=state.settings.microsoft.account||'接続済み';ui.oneDriveConnectButton.textContent='再接続';ui.oneDriveConnectButton.disabled=false;}
  else{ui.oneDriveAccountText.textContent='未接続';ui.oneDriveConnectButton.textContent='接続';ui.oneDriveConnectButton.disabled=false;}
}
function renderCategories(visibleGroups){
  const used=[...new Set(state.records.map(x=>x.category).filter(Boolean))];ui.categoryChips.replaceChildren();
  const all=document.createElement('button');all.className=`chip ${selectedCategory||specialView?'':'active'}`;all.textContent='すべて';all.onclick=()=>{selectedCategory='';specialView='';render();};ui.categoryChips.append(all);
  const special=[
    ['breached','漏えい',state.records.filter(isOnlineBreached).length,'chip-danger'],
    ['reused','使い回し',visibleGroups.reduce((n,g)=>n+g.records.length,0),'chip-warn'],
    ['later','後で変える',state.records.filter(r=>r.changeLater).length,'chip-later'],
    ['secured','2段階認証あり',state.records.filter(r=>r.twoFactor).length,'chip-secured'],
  ];
  for(const [view,label,count,cls] of special){
    if(!count&&specialView!==view)continue;
    const button=document.createElement('button');button.className=`chip ${cls} ${specialView===view?'active':''}`;button.textContent=`${label} ${count}`;
    button.onclick=()=>{specialView=specialView===view?'':view;selectedCategory='';render();};ui.categoryChips.append(button);
  }
  used.forEach(category=>{const button=document.createElement('button');button.className=`chip ${!specialView&&selectedCategory===category?'active':''}`;button.textContent=category;button.onclick=()=>{selectedCategory=selectedCategory===category&&!specialView?'':category;specialView='';render();};ui.categoryChips.append(button);});
}
/** カードに付ける印（漏えい・使い回し・後で変える）。 */
function badgesFor(record){
  let html='';
  if(isOnlineBreached(record))html+='<span class="reuse-badge breach-badge">漏えい</span>';
  if(record.changeLater)html+='<span class="reuse-badge later-badge">後で変える</span>';
  else if(reusedIds.has(record.id)&&!isSecuredBy2FA(record))html+='<span class="reuse-badge">使い回し</span>';
  if(record.twoFactor)html+=`<span class="reuse-badge tfa-badge">${record.twoFactor==='app'?'2段階':'2段階(SMS)'}</span>`;
  return html;
}
/** パスワードをコピーしたときに添える注意。 */
function copyNoteFor(record){
  if(isOnlineBreached(record))return '漏えいの記録があるパスワードです。ログインしたら変えてください';
  if(record.changeLater)return 'このサイトはまだ変えていません。ログインしたら変えてください';
  return '';
}
function cardFor(record){
  const article=document.createElement('article');article.className='credential-card';article.dataset.id=record.id;
  article.innerHTML=`<div class="card-top"><div class="service-avatar">${escapeHtml((record.serviceName||'?').slice(0,1).toUpperCase())}</div><div class="card-main"><h3 class="service-name"><span class="name-text">${escapeHtml(record.serviceName)}</span>${badgesFor(record)}</h3><p class="user-id">${escapeHtml(record.userId)}</p></div><button class="favorite ${record.favorite?'active':''}" aria-label="お気に入り">★</button></div><div class="card-actions"><button data-copy="id">ID コピー</button><button data-copy="password"><span class="pw-label">PW コピー</span></button><button class="edit" aria-label="編集">•••</button></div>`;
  article.querySelector('.favorite').onclick=async()=>{record.favorite=!record.favorite;await persistState();render();};
  article.querySelector('[data-copy="id"]').onclick=()=>copyValue(record,record.userId,'ID');
  const pwButton=article.querySelector('[data-copy="password"]');pwButton.onclick=()=>copyValue(record,record.password,'パスワード',{secret:true,note:copyNoteFor(record)});
  let pressTimer;const reveal=()=>{pressTimer=setTimeout(()=>temporarilyReveal(record,pwButton),450);};const stop=()=>clearTimeout(pressTimer);pwButton.addEventListener('pointerdown',reveal);pwButton.addEventListener('pointerup',stop);pwButton.addEventListener('pointerleave',stop);
  article.querySelector('.edit').onclick=()=>{recordUsage(record);openEditor(record);};return article;
}
async function copyValue(record,value,label,{secret=false,note=''}={}){
  try{await navigator.clipboard.writeText(value);}catch{const input=document.createElement('textarea');input.value=value;input.style.position='fixed';input.style.opacity='0';document.body.append(input);input.select();document.execCommand('copy');input.remove();}
  if(secret)scheduleClipboardClear();else cancelClipboardClear();
  await recordUsage(record);const message=secret?`${label}をコピーしました（${CLIPBOARD_CLEAR_SECONDS}秒後に消去）`:`${label}をコピーしました`;showToast(note?`${message}。${note}`:message,note?5000:undefined);
}

/*
 * コピーしたパスワードの自動消去。ブラウザはページにフォーカスが無いとクリップボードへ書けないため、
 * 期限にフォーカスが無ければ「消去待ち」にして、戻ってきたときに消す。
 * ただし他のアプリで別の物をコピーしている可能性が高くなるので、コピーから一定時間を過ぎたら諦める。
 * クリップボードの中身は読まない（読むには権限の確認が出るため）。
 */
const CLIPBOARD_CLEAR_SECONDS=30;
const CLIPBOARD_PENDING_LIMIT_MS=5*60*1000;
let clipboardClearTimer=null;
let clipboardCopiedAt=0;
let clipboardClearPending=false;
function scheduleClipboardClear(){
  clipboardCopiedAt=Date.now();clipboardClearPending=false;
  clearTimeout(clipboardClearTimer);
  clipboardClearTimer=setTimeout(clearClipboardNow,CLIPBOARD_CLEAR_SECONDS*1000);
}
function cancelClipboardClear(){clearTimeout(clipboardClearTimer);clipboardClearTimer=null;clipboardClearPending=false;}
async function clearClipboardNow(){
  clipboardClearTimer=null;
  if(Date.now()-clipboardCopiedAt>CLIPBOARD_PENDING_LIMIT_MS){clipboardClearPending=false;return;}
  if(!document.hasFocus()){clipboardClearPending=true;return;}
  try{await navigator.clipboard.writeText('');clipboardClearPending=false;}
  catch(error){console.warn('Clipboard clear failed',error);clipboardClearPending=true;}
}
function retryPendingClipboardClear(){if(clipboardClearPending)clearClipboardNow();}
function temporarilyReveal(record,button){
  const label=button.querySelector('.pw-label');label.textContent=record.password;label.className='pw-label password-preview';clearTimeout(revealTimers.get(record.id));revealTimers.set(record.id,setTimeout(()=>{label.textContent='PW コピー';label.className='pw-label';},3000));
}

function infer(inputName,inputUrl=''){
  let host='';try{host=new URL(inputUrl.includes('://')?inputUrl:`https://${inputUrl}`).hostname.replace(/^www\./,'');}catch{}
  const haystack=`${inputName} ${host}`;const rule=SERVICE_RULES.find(x=>x.match.test(haystack));
  if(rule)return {...rule};
  const stem=host.split('.')[0];return {name:inputName||(stem?stem.charAt(0).toUpperCase()+stem.slice(1):''),reading:'',category:'その他',tags:[]};
}
function openEditor(record=null){
  ui.editorForm.reset();ui.advancedFields.open=false;ui.recordId.value=record?.id||'';ui.editorTitle.textContent=record?'編集':'新規登録';ui.deleteButton.hidden=!record;
  for(const key of ['serviceName','userId','password','url','category','reading','memo'])ui[key].value=record?.[key]||'';
  ui.tags.value=(record?.tags||[]).join(', ');
  setPasswordVisible(false);setPreviousVisible(false);
  setGeneratorOptions(record?.generatorOptions);ui.changePasswordButton.hidden=!record;updatePreviousPanel(record);updateReuseWarning();updateChangeLaterButton(record);updateChangePageButton();ui.twoFactor.value=record?.twoFactor||'';
  ui.editorDialog.showModal();setTimeout(()=>ui.serviceName.focus(),50);
}
function currentEditorRecord(){const id=ui.recordId.value;return id?state.records.find(x=>x.id===id)||null:null;}
function setGeneratorOptions(options){const o=normalizeGeneratorOptions(options);ui.genLength.value=String(o.length);ui.genSymbols.checked=o.symbols;ui.genDigitsOnly.checked=o.digitsOnly;ui.genSymbols.disabled=o.digitsOnly;}
function readGeneratorOptions(){return normalizeGeneratorOptions({length:ui.genLength.value,symbols:ui.genSymbols.checked,digitsOnly:ui.genDigitsOnly.checked});}
/** 入力中のパスワードが、ほかの登録と同じなら知らせる。 */
function updateReuseWarning(){
  const value=ui.password.value,id=ui.recordId.value;
  const count=value?state.records.filter(x=>x.id!==id&&x.password===value).length:0;
  ui.reuseWarning.hidden=!count;ui.reuseWarning.textContent=count?`このパスワードはほかの${count}件でも使っています`:'';
  const record=currentEditorRecord();const breached=record&&isBreached(record)&&value===record.password;
  ui.breachWarning.hidden=!breached;ui.breachWarning.textContent=breached?`このパスワードは過去の漏えいデータに${Number(record.breach.count).toLocaleString('ja-JP')}回含まれています。最優先で変えてください`:'';
}
function updateChangeLaterButton(record){
  ui.changeLaterButton.hidden=!record;if(!record)return;
  ui.changeLaterButton.textContent=record.changeLater?'「後で変える」を外す':'次にログインしたら変える';
}
function updateChangePageButton(){ui.openChangePageButton.hidden=!changePasswordUrl(ui.url.value.trim());}
function openChangePage(){
  const url=changePasswordUrl(ui.url.value.trim());if(!url)return;
  window.open(url,'_blank','noopener,noreferrer');
  showToast('変更ページを開きました。開けないサイトでは、サイト内の設定から変更してください',4500);
}
/** 2段階認証の種類を、登録済みならすぐ保存する（新規は保存ボタンで保存）。 */
async function saveTwoFactor(){
  const record=currentEditorRecord();if(!record)return;
  const before=record.twoFactor||'';record.twoFactor=ui.twoFactor.value;
  if(!await persistState()){record.twoFactor=before;ui.twoFactor.value=before;return;}
  render();
  const note=isSecuredBy2FA(record)?'使い回し・漏えいの一覧から外しました':record.twoFactor==='app'?'メールアカウントなので、パスワードの変更対象に残します':record.twoFactor==='sms'?'SMS・メールのコードは破られることがあるので、変更対象に残します':'';
  showToast(`2段階認証を「${TWO_FACTOR_LABELS[record.twoFactor]}」にしました${note?`。${note}`:''}`,4500);
}
/** 「後で変える」印をすぐ付け外しする。 */
async function toggleChangeLater(){
  const record=currentEditorRecord();if(!record)return;
  const before=record.changeLater;record.changeLater=!before;
  if(!await persistState()){record.changeLater=before;return;}
  updateChangeLaterButton(record);render();showToast(record.changeLater?'「後で変える」にしました。パスワードをコピーしたときに知らせます':'「後で変える」を外しました');
}
/** 変更前のパスワードの欄。変更前が残っている登録だけに出す。 */
function updatePreviousPanel(record){
  const has=!!record?.previousPassword;ui.previousPasswordPanel.hidden=!has;if(!has)return;
  const changed=new Date(record.passwordChangedAt||Date.now());
  const daysLeft=Math.max(0,Math.ceil(PREVIOUS_PASSWORD_DAYS-(Date.now()-changed.getTime())/86400000));
  ui.previousPasswordInfo.textContent=`${changed.getMonth()+1}月${changed.getDate()}日に変更・あと${daysLeft}日で自動で消えます。サイトで変更が済んだら消してください`;
  setPreviousVisible(previousVisible);
}
/** 編集画面のパスワード欄の表示・非表示。開くたび・閉じるたびに非表示に戻す。 */
function setPasswordVisible(visible){
  ui.password.type=visible?'text':'password';ui.togglePassword.textContent=visible?'隠す':'表示';ui.togglePassword.setAttribute('aria-pressed',String(visible));
}
let previousVisible=false;
/** 変更前のパスワードの表示・非表示。 */
function setPreviousVisible(visible){
  previousVisible=visible;const record=currentEditorRecord();
  ui.previousPasswordValue.textContent=visible&&record?.previousPassword?record.previousPassword:'••••••••';
  ui.togglePreviousPassword.textContent=visible?'隠す':'表示';ui.togglePreviousPassword.setAttribute('aria-pressed',String(visible));
}
/** 新しいパスワードを作ってすぐ保存し、今のパスワードは変更前として残す。サイトでの変更中に画面を閉じても失わないように、すぐ保存する。 */
async function changePassword(){
  const record=currentEditorRecord();if(!record)return;
  if(record.previousPassword&&!confirm('前回の変更前のパスワードが残っています。上書きして、新しく変更しますか？\n\n前回のサイトでの変更が済んでいない場合は、先に済ませてください。'))return;
  const options=readGeneratorOptions(),now=new Date().toISOString(),before={...record};
  Object.assign(record,{previousPassword:record.password,previousBreach:record.breach||null,passwordChangedAt:now,password:makePassword(options),generatorOptions:options,breach:null,changeLater:false,updatedAt:now});
  if(!await persistState()){Object.assign(record,before);return;}
  ui.password.value=record.password;updatePreviousPanel(record);updateReuseWarning();updateChangeLaterButton(record);render();
  showToast('新しいパスワードを保存しました。サイトで変更してください');
}
async function revertPassword(){
  const record=currentEditorRecord();if(!record?.previousPassword)return;
  if(!confirm('変更前のパスワードに戻しますか？'))return;
  const before={...record};Object.assign(record,{password:record.previousPassword,breach:record.previousBreach||null,previousPassword:null,previousBreach:null,passwordChangedAt:null,updatedAt:new Date().toISOString()});
  if(!await persistState()){Object.assign(record,before);return;}
  ui.password.value=record.password;updatePreviousPanel(record);updateReuseWarning();render();showToast('変更前のパスワードに戻しました');
}
async function clearPreviousPassword(){
  const record=currentEditorRecord();if(!record?.previousPassword)return;
  if(!confirm('変更前のパスワードを消しますか？\n\nサイトで新しいパスワードでログインできることを確かめてから消してください。'))return;
  const before={...record};Object.assign(record,{previousPassword:null,previousBreach:null,passwordChangedAt:null});
  if(!await persistState()){Object.assign(record,before);return;}
  updatePreviousPanel(record);showToast('変更前のパスワードを消しました');
}
/** 保存期限を過ぎた変更前のパスワードを消す。開いたときに呼ぶ。 */
async function purgeExpiredPreviousPasswords(){
  const now=new Date();let count=0;
  for(const record of state.records)if(isPreviousPasswordExpired(record,now)){record.previousPassword=null;record.previousBreach=null;record.passwordChangedAt=null;count++;}
  if(count)await persistState();
}
async function saveEditor(){
  const now=new Date().toISOString(), id=ui.recordId.value;let record=id?state.records.find(x=>x.id===id):null;const inferred=infer(ui.serviceName.value,ui.url.value);
  const values={serviceName:ui.serviceName.value.trim()||inferred.name,userId:ui.userId.value.trim(),password:ui.password.value,url:ui.url.value.trim(),category:ui.category.value.trim()||inferred.category,tags:ui.tags.value.trim()?ui.tags.value.split(/[、,，]/).map(x=>x.trim()).filter(Boolean):inferred.tags,reading:ui.reading.value.trim()||inferred.reading,memo:ui.memo.value.trim(),generatorOptions:readGeneratorOptions(),twoFactor:ui.twoFactor.value,updatedAt:now};
  // 手で書き換えたときも、元のパスワードを変更前として残す
  // 漏えいの結果と「後で変える」は古いパスワードのものなので外す
  if(record?.password&&record.password!==values.password){Object.assign(values,{previousPassword:record.password,previousBreach:record.breach||null,passwordChangedAt:now,breach:null,changeLater:false});}
  // 新規は先にIDをフォームへ戻す。保存に失敗して再度押されても、同じレコードの更新になる
  if(record)Object.assign(record,values);else{const newId=crypto.randomUUID();state.records.push({id:newId,...values,favorite:false,useCount:0,createdAt:now});ui.recordId.value=newId;}
  if(values.category&&!state.categories.includes(values.category))state.categories.push(values.category);if(!await persistState())return;ui.editorDialog.close();render();showToast('ローカルに保存しました');
}
async function deleteCurrent(){
  const id=ui.recordId.value;if(!id||!confirm('このログイン情報を削除しますか？'))return;state.records=state.records.filter(x=>x.id!==id);if(!await persistState())return;ui.editorDialog.close();render();showToast('削除しました');
}
function generatePassword(){
  ui.password.value=makePassword(readGeneratorOptions());setPasswordVisible(true);updateReuseWarning();showToast('パスワードを生成しました（保存で確定）');
}
function updateCategoryOptions(){ui.categoryOptions.innerHTML=state.categories.map(x=>`<option value="${escapeHtml(x)}">`).join('');}
function updateSyncStatus(){
  if(syncInProgress){ui.syncStatus.className='status status-local';ui.syncStatus.textContent='↻ 同期中';return;}
  if(syncProblem){ui.syncStatus.className='status status-offline';ui.syncStatus.textContent='! '+syncProblem;return;}
  if(state.settings.microsoft){ui.syncStatus.className=`status ${state.dirty?'status-offline':'status-local'}`;ui.syncStatus.textContent=state.dirty?'● 未同期':'✓ 同期済み';return;}
  ui.syncStatus.className=`status ${state.dirty?'status-offline':'status-local'}`;ui.syncStatus.textContent=state.dirty?'● ローカル変更あり':'✓ ローカル保存済み';
}
function showToast(message,duration=2800){
  ui.toast.textContent=message;
  const openDialog=document.querySelector('dialog[open]');
  (openDialog||document.body).append(ui.toast);
  ui.toast.classList.add('show');
  clearTimeout(showToast.timer);
  showToast.timer=setTimeout(()=>ui.toast.classList.remove('show'),duration);
}
function showAccountError(message=''){if(ui.accountError)ui.accountError.textContent=message||'';}
function oneDriveErrorMessage(error){
  const message=error?.message||'OneDrive同期に失敗しました';
  if(/popup was blocked/i.test(message))return 'ポップアップがブロックされました。アドレスバー右端のアイコンから許可してください。';
  if(/timed out/i.test(message))return 'Microsoft認証が時間切れになりました。もう一度再接続してください。';
  if(/session expired/i.test(message))return 'OneDriveの接続期限が切れました。再接続してください。';
  if(/App Folder|accessDenied|個人Microsoft|職場|学校/i.test(message))return message;
  if(/Graph error 5/i.test(message))return 'OneDriveサーバーに一時的な問題があります。しばらく待ってからやり直してください。';
  return message;
}
function isMicrosoftAuthError(error){
  const msg=String(error?.message||'');
  if(/App Folder|accessDenied|個人Microsoft|職場|学校|403/i.test(msg))return false;
  return /expired|sign-in|popup|OAuth|token|AADSTS|未接続|Client ID|blocked|timed out|invalid_grant|認証が無効/i.test(msg);
}

/**
 * 自動ロックの期限は「最後の操作時刻 + 設定分」。バックグラウンドではタイマーが止まったり
 * 遅れたりするため、タイマーは目安にとどめ、画面復帰や操作のたびに経過時間で判定し直す。
 */
function lockDeadline(){
  const minutes=Number(state.settings.lockMinutes);
  return minutes>0?lastActivityAt+minutes*60*1000:Infinity;
}
function scheduleLock(){
  clearTimeout(lockTimer);if(!vaultKey)return;
  const remaining=lockDeadline()-Date.now();
  if(remaining<=0){lockVault();return;}
  if(Number.isFinite(remaining))lockTimer=setTimeout(scheduleLock,Math.min(remaining,2**31-1));
}
function resetLockTimer(){lastActivityAt=Date.now();scheduleLock();}
function onUserActivity(){
  if(vaultKey&&Date.now()>=lockDeadline()){lockVault();return;}
  resetLockTimer();
}
function lockVault(){if(clipboardClearTimer||clipboardClearPending){clearTimeout(clipboardClearTimer);clearClipboardNow();}lockGeneration+=1;vaultKey=null;clearMicrosoftAccessToken();state=freshState();clearTimeout(lockTimer);ui.settingsDialog.close();ui.editorDialog.close();render();if(!ui.lockDialog.open)ui.lockDialog.showModal();}
async function unlockVault(){
  ui.unlockButton.disabled=true;try{await initializeKeys();await loadState();await purgeExpiredPreviousPasswords();ui.lockDialog.close();render();resetLockTimer();showToast('ロックを解除しました');}catch(error){console.error('Unlock failed',error);showToast('ロック解除に失敗しました');}finally{ui.unlockButton.disabled=false;}
}
const MASTER_KDF_ITERATIONS=600000;
async function getRecoveryRecord(){return (await dbGet('recovery'))||{master:null,recoveryKey:null};}
async function deriveMasterKek(password,salt,iterations){
  const base=await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations,hash:'SHA-256'},base,{name:'AES-KW',length:256},false,['wrapKey','unwrapKey']);
}
async function setMasterPassword(password){
  if(!vaultKey)throw new Error('Vault is locked');
  const salt=crypto.getRandomValues(new Uint8Array(16));
  const kek=await deriveMasterKek(password,salt,MASTER_KDF_ITERATIONS);
  const wrapped=await crypto.subtle.wrapKey('raw',vaultKey,kek,'AES-KW');
  const record=await getRecoveryRecord();
  record.master={kdf:'PBKDF2-SHA256',iterations:MASTER_KDF_ITERATIONS,salt:bytesToBase64(salt),wrappedKey:bytesToBase64(new Uint8Array(wrapped)),updatedAt:new Date().toISOString()};
  await dbPut('recovery',record);
}
function formatRecoveryKey(bytes){
  const hex=[...bytes].map(b=>b.toString(16).padStart(2,'0')).join('').toUpperCase();
  return hex.match(/.{8}/g).join('-');
}
function parseRecoveryKey(text){
  const hex=String(text||'').replace(/[^0-9a-fA-F]/g,'');
  if(hex.length!==64)return null;
  const bytes=new Uint8Array(32);
  for(let i=0;i<32;i++)bytes[i]=parseInt(hex.slice(i*2,i*2+2),16);
  return bytes;
}
async function generateRecoveryKey(){
  if(!vaultKey)throw new Error('Vault is locked');
  const raw=crypto.getRandomValues(new Uint8Array(32));
  const kek=await crypto.subtle.importKey('raw',raw,{name:'AES-KW',length:256},false,['wrapKey','unwrapKey']);
  const wrapped=await crypto.subtle.wrapKey('raw',vaultKey,kek,'AES-KW');
  const record=await getRecoveryRecord();
  record.recoveryKey={wrappedKey:bytesToBase64(new Uint8Array(wrapped)),updatedAt:new Date().toISOString()};
  await dbPut('recovery',record);
  return formatRecoveryKey(raw);
}
async function unwrapVaultKeyWithMaster(recovery,password){
  const kek=await deriveMasterKek(password,base64ToBytes(recovery.master.salt),recovery.master.iterations);
  return crypto.subtle.unwrapKey('raw',base64ToBytes(recovery.master.wrappedKey),kek,'AES-KW',{name:'AES-GCM',length:256},true,['encrypt','decrypt']);
}
async function unwrapVaultKeyWithRecoveryKey(recovery,keyText){
  const raw=parseRecoveryKey(keyText);
  if(!raw)throw new Error('リカバリーキーの形式が違います');
  const kek=await crypto.subtle.importKey('raw',raw,{name:'AES-KW',length:256},false,['wrapKey','unwrapKey']);
  return crypto.subtle.unwrapKey('raw',base64ToBytes(recovery.recoveryKey.wrappedKey),kek,'AES-KW',{name:'AES-GCM',length:256},true,['encrypt','decrypt']);
}
async function openRecoveryDialog(){
  ui.recoveryError.textContent='';ui.masterPassword.value='';ui.masterPasswordConfirm.value='';ui.recoveryKeyDisplay.hidden=true;ui.recoveryKeySaved.checked=false;
  await updateRecoveryUI();
  if(ui.settingsDialog.open)ui.settingsDialog.close();
  if(!ui.recoveryDialog.open)ui.recoveryDialog.showModal();
}
/**
 * Vault鍵が別の鍵に入れ替わったときに呼ぶ。復旧設定は古い鍵をラップしているので、
 * 残すと「使えない復旧手段」をバックアップに書き出してしまう。古いバックアップは
 * ファイル内に自分の復旧設定を持っているため、ここで消しても復元には影響しない。
 * @returns {Promise<boolean>} 解除した設定があればtrue
 */
async function clearStaleRecovery(){
  const record=await getRecoveryRecord();
  if(!record.master&&!record.recoveryKey)return false;
  await dbPut('recovery',{master:null,recoveryKey:null});
  return true;
}
async function updateRecoveryUI(){
  const record=await getRecoveryRecord();
  const parts=[];
  if(record.master)parts.push('マスターパスワード設定済み');
  if(record.recoveryKey)parts.push('リカバリーキー発行済み');
  ui.recoveryStatusText.textContent=parts.length?parts.join(' / '):'未設定（端末を失うと復元できません）';
  ui.masterStatusText.textContent=record.master?`設定済み（${record.master.updatedAt.slice(0,10)}）`:'未設定';
  ui.recoveryKeyStatusText.textContent=record.recoveryKey?`発行済み（${record.recoveryKey.updatedAt.slice(0,10)}）`:'未発行';
  ui.cloudRecoveryToggle.checked=state.settings.cloudRecovery===true;
}
/*
 * 復旧用ラップ（マスターパスワード／リカバリーキーで包んだVault鍵）をOneDriveにも置く。
 * 新しい端末は、元の端末の承認を待たずに、マスターパスワードかリカバリーキーで鍵を受け取れる。
 * 設定は state.settings.cloudRecovery（同期される）。true で置き、false で消す。未設定なら何もしない。
 * 端末ごとに最後に置いた内容の目印を IndexedDB の cloudRecoveryUploaded に持ち、同じ内容は置き直さない。
 */
const CLOUD_RECOVERY_PATH='/me/drive/special/approot:/recovery.json';
function recoverySignature(record){return `${record?.master?.updatedAt||''}|${record?.recoveryKey?.updatedAt||''}`;}
/** 同期が成功した後（この端末の鍵でクラウドVaultを扱えると分かった後）に呼ぶ */
async function syncCloudRecovery(token){
  const setting=state.settings.cloudRecovery;
  const marker=await dbGet('cloudRecoveryUploaded');
  if(setting===false){
    if(marker==='deleted')return;
    await graphRequest(CLOUD_RECOVERY_PATH,token,{method:'DELETE'});
    await dbPut('cloudRecoveryUploaded','deleted');
    return;
  }
  if(setting!==true)return;
  const record=await getRecoveryRecord();
  if(!record.master&&!record.recoveryKey)return;
  const signature=recoverySignature(record);
  if(marker===signature)return;
  await graphPutJson(`${CLOUD_RECOVERY_PATH}:/content`,token,{format:'kagicho-cloud-recovery',version:1,master:record.master,recoveryKey:record.recoveryKey,uploadedAt:new Date().toISOString()});
  await dbPut('cloudRecoveryUploaded',signature);
}
async function readCloudRecovery(token){
  const data=await graphGetJson(`${CLOUD_RECOVERY_PATH}:/content`,token);
  if(data?.format!=='kagicho-cloud-recovery'||(!data.master&&!data.recoveryKey))return null;
  return {master:data.master||null,recoveryKey:data.recoveryKey||null};
}
function openRestoreDialog(payload){
  pendingRestore=payload;
  const cloud=payload.source==='cloud';
  ui.restoreTitle.textContent=cloud?'OneDriveの鍵帳を使う':'バックアップの復元';
  ui.restoreNote.textContent=cloud
    ?'OneDriveの鍵帳は別の端末の鍵で暗号化されています。マスターパスワードかリカバリーキーを入れると、この端末でも使えるようになります（元の端末での承認は不要です）。'
    :'このバックアップは別の端末で作成されたものです。マスターパスワードかリカバリーキーを入力してください。';
  ui.confirmRestoreButton.textContent=cloud?'この端末で使う':'復元する';
  ui.restoreMasterPassword.value='';ui.restoreRecoveryKey.value='';ui.restoreError.textContent='';
  if(ui.settingsDialog.open)ui.settingsDialog.close();
  if(!ui.restoreDialog.open)ui.restoreDialog.showModal();
}
async function exportBackup(){
  await saveQueue;const encrypted=await dbGet('vault');const wrapped=await dbGet('wrappedVaultKey');const recovery=await getRecoveryRecord();
  if(!recovery.master&&!recovery.recoveryKey){
    if(!confirm('復旧設定が未設定です。このバックアップはこの端末でしか復元できません。\n\n先に設定画面の「復旧設定」を行うことをおすすめします。このまま書き出しますか？'))return;
  }
  const payload={format:'kagicho-backup',version:2,createdAt:new Date().toISOString(),vault:encrypted,wrappedVaultKey:bytesToBase64(new Uint8Array(wrapped)),recovery};
  const blob=new Blob([JSON.stringify(payload)],{type:'application/octet-stream'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=`password-vault-backup-${new Date().toISOString().slice(0,10)}.enc`;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);showToast('暗号化バックアップを書き出しました');
}
/** ブラウザのパスワードマネージャが書き出したCSVを、重複を除いて登録に追加する。 */
async function importBrowserCsv(file){
  let candidates;
  try{candidates=readBrowserCsv(await file.text());}
  catch(error){console.error('CSV import failed',error);showToast('ブラウザのパスワードCSVとして読めませんでした');return;}
  const prepared=candidates.map(c=>{
    const host=hostOf(c.url);const rule=SERVICE_RULES.find(x=>x.match.test(`${c.name} ${host}`));
    return {serviceName:rule?.name||c.name||host||c.url||'名称未設定',userId:c.userId,password:c.password,url:c.url,category:rule?.category||'その他',tags:rule?[...rule.tags]:[],reading:rule?.reading||'',memo:c.memo};
  });
  const {toAdd,skipped}=planImport(prepared,state.records);
  if(!toAdd.length){showToast(candidates.length?`すべて登録済みでした（${skipped}件）`:'取り込めるログイン情報がありませんでした');return;}
  if(!confirm(`${toAdd.length}件を追加します${skipped?`（登録済みの${skipped}件は除きます）`:''}。

取り込みが終わったら、CSVファイルは削除してください（パスワードが暗号化されずに入っています）。`))return;
  const now=new Date().toISOString();
  for(const values of toAdd){
    state.records.push({id:crypto.randomUUID(),...values,favorite:false,useCount:0,createdAt:now,updatedAt:now});
    if(!state.categories.includes(values.category))state.categories.push(values.category);
  }
  if(!await persistState())return;
  updateCategoryOptions();render();showToast(`${toAdd.length}件を取り込みました。CSVファイルは削除してください`);
}
/** 登録をブラウザに読み込ませるCSVとして書き出す。平文になるので確認を取る。 */
function exportBrowserCsv(){
  const {csv,exported,skipped}=toBrowserCsv(state.records);
  if(!exported){showToast('URLが入ったログイン情報がありません');return;}
  if(!confirm(`${exported}件をブラウザ用のCSVに書き出します${skipped?`（URLの無い${skipped}件はブラウザが読み込めないため除きます）`:''}。

このファイルにはパスワードが暗号化されずに入ります。ブラウザに読み込んだら、すぐに削除してください。書き出しますか？`))return;
  const blob=new Blob(['﻿'+csv],{type:'text/csv'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=`kagicho-passwords-${new Date().toISOString().slice(0,10)}.csv`;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  showToast('CSVを書き出しました。読み込んだら削除してください');
}
/*
 * 漏えいチェック。Have I Been Pwned の Pwned Passwords（k-匿名性の range API）を使う。
 * 外に送るのはパスワードの SHA-1 の先頭5文字だけで、パスワード・サイト名・IDは送らない。
 * 結果は登録の breach に保存し、パスワードが変わったら外す。
 */
let breachCheckRunning=false;
async function fetchPwnedRange(prefix){
  const res=await fetch(`https://api.pwnedpasswords.com/range/${prefix}`,{headers:{'Add-Padding':'true'},cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer'});
  if(!res.ok)throw new Error(`Pwned Passwords ${res.status}`);
  return res.text();
}
function updateBreachStatus(){
  const at=state.settings.breachCheckedAt;
  ui.breachStatusText.textContent=at?`最後に調べた日: ${new Date(at).toLocaleDateString('ja-JP')}`:'未実施（パスワードの変換値の先頭5文字だけを送ります）';
}
async function runBreachCheck(){
  if(breachCheckRunning)return;
  const targets=state.records.filter(r=>r.password);
  if(!targets.length){showToast('調べる登録がありません');return;}
  if(!confirm(`${targets.length}件のパスワードが、過去の漏えいデータに含まれていないかを調べます。\n\n問い合わせ先は Have I Been Pwned（api.pwnedpasswords.com）です。送るのは、パスワードを変換した値（SHA-1）の先頭5文字だけです。パスワードそのもの、サイト名、IDは送りません。\n\n調べますか？`))return;
  breachCheckRunning=true;ui.breachCheckButton.disabled=true;const generation=lockGeneration;
  try{
    const result=await checkPwnedPasswords(targets.map(r=>r.password),fetchPwnedRange,{onProgress:(done,total)=>{ui.breachStatusText.textContent=`調べています… ${done}/${total}`;}});
    if(generation!==lockGeneration)return;
    const now=new Date().toISOString();let found=0;
    for(const record of state.records){
      if(!result.has(record.password))continue;
      const count=result.get(record.password);record.breach=count>0?{count,checkedAt:now}:null;if(count>0)found++;
    }
    state.settings.breachCheckedAt=now;
    if(!await persistState())return;
    if(found){specialView='breached';selectedCategory='';ui.settingsDialog.close();render();showToast(`${found}件のパスワードに漏えいの記録がありました。最優先で変えてください`,5000);}
    else{render();showToast('漏えいの記録があるパスワードはありませんでした');}
  }catch(error){console.error('Breach check failed',error);showToast('漏えいチェックに失敗しました。ネットワークを確かめてください');}
  finally{breachCheckRunning=false;ui.breachCheckButton.disabled=false;updateBreachStatus();}
}
let pendingRestore=null;
async function importBackup(file){
  try{
    const payload=JSON.parse(await file.text());
    if(!payload.vault||!['kagicho-device-backup','kagicho-backup'].includes(payload.format))throw new Error('Unsupported backup');
    const currentWrapped=new Uint8Array(await dbGet('wrappedVaultKey'));
    const sameDevice=payload.wrappedVaultKey&&bytesToBase64(currentWrapped)===payload.wrappedVaultKey;
    if(sameDevice){
      const restored=await decryptState(payload.vault);
      if(!confirm(`${restored.records?.length||0}件のバックアップで現在の内容を置き換えますか？`))return;
      await dbPut('vault',payload.vault);
      if(payload.recovery)await dbPut('recovery',payload.recovery);
      await loadState();render();updateRecoveryUI();showToast('バックアップを復元しました');
      return;
    }
    if(payload.recovery&&(payload.recovery.master||payload.recovery.recoveryKey)){
      openRestoreDialog({...payload,source:'backup'});
      return;
    }
    throw new Error('No recovery path in backup');
  }catch(error){console.error('Import failed',error);showToast('このバックアップは復元できません（復旧設定のない別端末のバックアップです）');}
}
async function confirmRestore(){
  if(!pendingRestore)return;
  ui.confirmRestoreButton.disabled=true;ui.restoreError.textContent='';
  try{
    const recovery=pendingRestore.recovery;
    let candidateKey=null;
    if(ui.restoreMasterPassword.value&&recovery.master){
      candidateKey=await unwrapVaultKeyWithMaster(recovery,ui.restoreMasterPassword.value);
    }else if(ui.restoreRecoveryKey.value&&recovery.recoveryKey){
      candidateKey=await unwrapVaultKeyWithRecoveryKey(recovery,ui.restoreRecoveryKey.value);
    }else{
      throw new Error('マスターパスワードかリカバリーキーを入力してください');
    }
    const restored=await decryptStateWith(candidateKey,pendingRestore.vault);
    if(pendingRestore.source==='cloud'){
      if(!confirm(`OneDriveの鍵帳（${restored.records?.length||0}件）をこの端末で使います。この端末にある内容はOneDriveの内容に置き換わります。続けますか？`))return;
      const {remote,refreshToken}=pendingRestore;
      lockGeneration+=1; // 鍵と中身を入れ替えるので、進行中の同期の結果は捨てる
      vaultKey=candidateKey;
      await writeWrappedVaultKeyForCurrentDevice(candidateKey);
      await dbPut('recovery',recovery);
      await dbPut('cloudRecoveryUploaded',recoverySignature(recovery));
      state.settings.microsoft={account:'OneDrive App Folder',refreshToken:refreshToken||'',connectedAt:new Date().toISOString()};
      state.settings.keyExchange=null;
      await applyCloudVault(remote);
      pendingRestore=null;
      ui.restoreDialog.close();
      syncProblem='';showAccountError('');
      render();updateRecoveryUI();updateAccountUI();updateSyncStatus();resetLockTimer();
      showToast('OneDriveの鍵帳をこの端末で使えるようにしました');
      return;
    }
    if(!confirm(`${restored.records?.length||0}件のバックアップで現在の内容を置き換えますか？`))return;
    lockGeneration+=1; // 鍵と中身を入れ替えるので、進行中の同期の結果は捨てる
    vaultKey=candidateKey;
    await writeWrappedVaultKeyForCurrentDevice(candidateKey);
    await dbPut('vault',pendingRestore.vault);
    await dbPut('recovery',recovery);
    pendingRestore=null;
    ui.restoreDialog.close();
    await loadState();render();updateRecoveryUI();resetLockTimer();
    showToast('バックアップを復元しました');
  }catch(error){
    console.error('Restore failed',error);
    ui.restoreError.textContent='復元できませんでした。マスターパスワードかリカバリーキーが違う可能性があります。';
  }finally{ui.confirmRestoreButton.disabled=false;}
}

async function graphRequest(path,token,options={}){
  const response=await fetch(`https://graph.microsoft.com/v1.0${path}`,{...options,headers:{Authorization:`Bearer ${token}`,...options.headers}});
  if(response.ok)return response;
  let body=null;
  try{body=await response.json();}catch{}
  const code=body?.error?.code||'';
  const detail=body?.error?.message||'';
  const requestId=body?.error?.innerError?.['request-id']||'';
  console.error(`Graph API ${response.status}`,{path,code,detail,requestId});
  if(response.status===404)return null;
  if(response.status===403){
    if(code==='accessDenied')throw new Error('OneDrive App Folderにアクセスできません。個人Microsoftアカウント(Outlook.com等)でログインしているか確認してください。職場・学校アカウントではApp Folderは利用できません。');
    throw new Error(detail||'OneDriveへのアクセスが拒否されました (403)');
  }
  if(response.status===401)throw new Error('OneDriveの認証が無効です。再接続してください。');
  if(response.status===409||response.status===412)throw new Error('別の端末が同時に同期しました。もう一度同期してください。');
  throw new Error(detail||`Microsoft Graph error ${response.status}`);
}
async function getOneDriveSession(interactive=false){
  if(!microsoftConfigured())throw new Error('Microsoft Client IDが未設定です');
  const refreshToken=state.settings.microsoft?.refreshToken||'';
  if(!interactive&&!refreshToken)throw new Error('OneDriveは未接続です');
  return getMicrosoftAccessToken(refreshToken,{interactive,forceLogin:interactive&&Boolean(state.settings.microsoft)});
}
async function ensureAppFolder(token){
  const response=await graphRequest('/me/drive/special/approot',token);
  if(!response)throw new Error('OneDrive App Folderを作成できませんでした。個人Microsoftアカウントか確認してください。');
  return response;
}
async function graphGetJson(path,token){
  const response=await graphRequest(path,token);
  if(!response)return null;
  return response.json();
}
async function graphPutJson(path,token,value){
  await graphRequest(path,token,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(value)});
}
async function listDriveFolderChildren(folderName,token){
  const list=await graphGetJson(`/me/drive/special/approot:/${encodePathSegment(folderName)}:/children?$select=name`,token);
  return Array.isArray(list?.value)?list.value:[];
}
async function writeWrappedVaultKeyForCurrentDevice(nextVaultKey){
  const deviceKey=await dbGet('deviceKey');
  if(!deviceKey)throw new Error('端末鍵の初期化に失敗しました');
  const wrapped=await crypto.subtle.wrapKey('raw',nextVaultKey,deviceKey,'AES-KW');
  await dbPut('wrappedVaultKey',wrapped);
}
/**
 * 公開鍵(SPKI, base64)から人が見比べられる確認コードを作る。
 * 要求側と承認側がそれぞれ自分で計算するので、ファイルに書かれた値は信用しない。
 */
async function publicKeyFingerprint(spkiBase64){
  const digest=new Uint8Array(await crypto.subtle.digest('SHA-256',base64ToBytes(spkiBase64)));
  return Array.from(digest.slice(0,6),b=>b.toString(16).padStart(2,'0')).join('').toUpperCase().match(/.{4}/g).join('-');
}
async function createKeyExchangeRequest(token){
  const existing=state.settings.keyExchange;
  // 確認コードの無い古い要求は承認側で照合できないため、作り直す
  if(existing?.requestId&&existing.fingerprint)return existing;
  const requestId=`req-${crypto.randomUUID()}`;
  const pair=await crypto.subtle.generateKey({name:'RSA-OAEP',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['encrypt','decrypt']);
  const publicKeySpki=bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('spki',pair.publicKey)));
  const privateKeyPkcs8=bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('pkcs8',pair.privateKey)));
  const requestPayload={requestId,requesterDeviceId:state.deviceId,requesterLabel:state.settings.deviceLabel||detectDeviceLabel(),requesterPublicKey:publicKeySpki,requestedAt:new Date().toISOString(),status:'pending'};
  await graphPutJson(`/me/drive/special/approot:/key-requests/${encodePathSegment(`${requestId}.json`)}:/content`,token,requestPayload);
  const fingerprint=await publicKeyFingerprint(publicKeySpki);
  await updateLocalStateMetadata(()=>{state.settings.keyExchange={requestId,privateKeyPkcs8,fingerprint,requestedAt:requestPayload.requestedAt};});
  return state.settings.keyExchange;
}
async function tryConsumeKeyExchangeGrant(token,remote){
  const exchange=state.settings.keyExchange;
  if(!exchange?.requestId||!exchange.privateKeyPkcs8)return false;
  const grant=await graphGetJson(`/me/drive/special/approot:/key-grants/${encodePathSegment(`${exchange.requestId}.json`)}:/content`,token);
  if(!grant?.encryptedVaultKey)return false;
  const privateKey=await crypto.subtle.importKey('pkcs8',base64ToBytes(exchange.privateKeyPkcs8),{name:'RSA-OAEP',hash:'SHA-256'},false,['decrypt']);
  const rawKey=await crypto.subtle.decrypt({name:'RSA-OAEP'},privateKey,base64ToBytes(grant.encryptedVaultKey));
  const nextVaultKey=await crypto.subtle.importKey('raw',rawKey,{name:'AES-GCM',length:256},true,['encrypt','decrypt']);
  vaultKey=nextVaultKey;
  await writeWrappedVaultKeyForCurrentDevice(nextVaultKey);
  const recoveryCleared=await clearStaleRecovery();
  await updateLocalStateMetadata(()=>{state.settings.keyExchange=null;});
  if(remote)await applyCloudVault(remote);
  return {recoveryCleared};
}
async function approveKeyExchangeRequest(requestFileName,token){
  const requestData=await graphGetJson(`/me/drive/special/approot:/key-requests/${encodePathSegment(requestFileName)}:/content`,token);
  if(!requestData?.requestId||!requestData?.requesterPublicKey||requestData.requesterDeviceId===state.deviceId)return false;
  const grantExists=await graphGetJson(`/me/drive/special/approot:/key-grants/${encodePathSegment(`${requestData.requestId}.json`)}:/content`,token);
  if(grantExists)return false;
  const requesterLabel=requestData.requesterLabel||'不明な端末';
  let fingerprint;
  try{fingerprint=await publicKeyFingerprint(requestData.requesterPublicKey);}catch{return false;}
  const approve=confirm(`鍵の共有リクエスト\n\n確認コード: ${fingerprint}\n端末(自己申告): ${requesterLabel}\n要求時刻: ${requestData.requestedAt||'不明'}\n\n新しい端末に表示された確認コード（控えたもの）と完全に一致する場合だけOKを押してください。\n一致しない、または心当たりがない場合はキャンセルしてください。`);
  if(!approve)return false;
  const requesterPublicKey=await crypto.subtle.importKey('spki',base64ToBytes(requestData.requesterPublicKey),{name:'RSA-OAEP',hash:'SHA-256'},false,['encrypt']);
  const rawVaultKey=await crypto.subtle.exportKey('raw',vaultKey);
  const encryptedVaultKey=await crypto.subtle.encrypt({name:'RSA-OAEP'},requesterPublicKey,rawVaultKey);
  const grantPayload={requestId:requestData.requestId,encryptedVaultKey:bytesToBase64(new Uint8Array(encryptedVaultKey)),grantedByDeviceId:state.deviceId,grantedByLabel:state.settings.deviceLabel||detectDeviceLabel(),grantedAt:new Date().toISOString()};
  await graphPutJson(`/me/drive/special/approot:/key-grants/${encodePathSegment(`${requestData.requestId}.json`)}:/content`,token,grantPayload);
  return true;
}
async function processPendingKeyExchangeRequests(token,interactive){
  if(!interactive)return 0;
  const files=await listDriveFolderChildren('key-requests',token);
  let approvedCount=0;
  for(const item of files){
    if(!item?.name?.endsWith('.json'))continue;
    if(await approveKeyExchangeRequest(item.name,token))approvedCount+=1;
  }
  return approvedCount;
}
async function readCloudVault(token){
  // eTagは内容より先に取る。間に別端末が書き込んでも、古いeTagでのPUTは412で弾かれる
  const meta=await graphGetJson('/me/drive/special/approot:/vault.enc',token);
  if(!meta)return null;
  const response=await graphRequest('/me/drive/special/approot:/vault.enc:/content',token);
  if(!response)return null;
  const remote=await response.json();
  if(remote.formatVersion!==1||!remote.encryptedPayload)throw new Error('クラウドVaultの形式が不明です');
  return {...remote,eTag:meta.eTag||''};
}
/** 同期の途中でロックされたら、それ以降の処理を止める */
function assertSameSession(generation){
  if(generation!==lockGeneration){const error=new Error('Vault was locked during sync');error.lockedDuringSync=true;throw error;}
}
async function applyCloudVault(remote){
  const localMicrosoft=state.settings.microsoft;
  let restored;
  try{
    restored=await decryptState(remote.encryptedPayload);
  }catch(error){
    console.error('Cloud vault decryption failed',error);
    throw new Error('クラウドのVaultをこの端末の鍵で復号できません。既存端末でこの端末への鍵共有を承認してください。');
  }
  const defaults=freshState();
  state={...defaults,...restored,revision:Number(remote.revision)||restored.revision||0,updatedAt:remote.updatedAt||restored.updatedAt,dirty:false,syncedVersion:cloudVersionOf(remote),settings:{...defaults.settings,...restored.settings,microsoft:localMicrosoft||restored.settings?.microsoft||null}};
  state.categories=[...new Set([...DEFAULT_CATEGORIES,...(state.categories||[])])];
  await storeStateWithoutRevision();render();
}
/**
 * remoteがあればそのeTagをIf-Matchに付け、別端末が先に書き込んでいたら412で止める。
 * remoteが無ければ、同時に作られていた場合に上書きしないようconflictBehavior=failで作る。
 */
async function uploadCloudVault(token,remote,generation){
  if(remote)state.revision=nextUploadRevision(state.revision,remote.revision);
  const uploadId=crypto.randomUUID();
  const syncSnapshot=JSON.parse(JSON.stringify({...state,dirty:false,syncedVersion:uploadId}));
  const payload={formatVersion:1,revision:syncSnapshot.revision,updatedAt:syncSnapshot.updatedAt,deviceId:syncSnapshot.deviceId,uploadId,encryptedPayload:await encryptState(syncSnapshot)};
  const headers={'Content-Type':'application/json'};
  let path='/me/drive/special/approot:/vault.enc:/content';
  if(remote?.eTag)headers['If-Match']=remote.eTag;
  else if(!remote)path+='?@microsoft.graph.conflictBehavior=fail';
  await graphRequest(path,token,{method:'PUT',headers,body:JSON.stringify(payload)});
  assertSameSession(generation);
  state.syncedVersion=uploadId;
  // アップロード中に編集されていたら、その変更はまだ未同期
  state.dirty=state.revision!==syncSnapshot.revision;
  await storeStateWithoutRevision();
  const wrapped=await dbGet('wrappedVaultKey');
  await graphRequest('/me/drive/special/approot:/wrapped-key.bin:/content',token,{method:'PUT',headers:{'Content-Type':'application/octet-stream'},body:wrapped});
}
async function syncOneDrive({interactive=false}={}){
  if(syncInProgress){
    if(interactive){const message='同期の処理中です。完了するまで待ってください。';showAccountError(message);showToast(message);}
    return;
  }
  if(!navigator.onLine){syncProblem='オフライン';updateSyncStatus();const message='オフラインでは同期できません';if(interactive){showAccountError(message);showToast(message);}return;}
  syncInProgress=true;syncProblem='';showAccountError('');updateSyncStatus();
  const generation=lockGeneration;
  const previousMicrosoft=state.settings.microsoft;
  try{
    const session=await getOneDriveSession(interactive);
    assertSameSession(generation);
    await ensureAppFolder(session.accessToken);
    const remote=await readCloudVault(session.accessToken);
    assertSameSession(generation);
    state.settings.microsoft={account:'OneDrive App Folder',refreshToken:session.refreshToken||'',connectedAt:new Date().toISOString()};
    const exchangeResolved=await tryConsumeKeyExchangeGrant(session.accessToken,remote);
    if(exchangeResolved){
      syncProblem='';showAccountError('');await updateRecoveryUI();
      if(exchangeResolved.recoveryCleared){
        const message='既存端末の承認で鍵を受け取りました。この端末の復旧設定（マスターパスワード／リカバリーキー）は前の鍵用で使えなくなったため解除しました。復旧設定をやり直してください。';
        showAccountError(message);
        if(confirm(`${message}\n\n今すぐ復旧設定を開きますか？`))await openRecoveryDialog();else showToast('設定の「復旧設定」からやり直してください');
      }else showToast('既存端末の承認で鍵を受け取りました。同期を再開しました。');
      return;
    }
    assertSameSession(generation);
    const plan=planSync({remoteVersion:cloudVersionOf(remote),syncedVersion:state.syncedVersion,localDirty:state.dirty});
    if(plan==='conflict'){
      const useCloud=confirm('この端末と別の端末の両方に、まだ同期していない変更があります。\n\nOK: クラウド版を使用（この端末の変更は消えます）\nキャンセル: この端末版を使用（別の端末の変更は消えます）');
      assertSameSession(generation);
      if(useCloud)await applyCloudVault(remote);else await uploadCloudVault(session.accessToken,remote,generation);
    }else if(plan==='download')await applyCloudVault(remote);
    else if(plan==='upload')await uploadCloudVault(session.accessToken,remote,generation);
    else await storeStateWithoutRevision();
    assertSameSession(generation);
    try{await syncCloudRecovery(session.accessToken);}
    catch(error){console.error('Cloud recovery sync failed',error);if(interactive)showToast('OneDriveへの復旧情報の保存に失敗しました。もう一度同期してください');}
    assertSameSession(generation);
    const approvedCount=await processPendingKeyExchangeRequests(session.accessToken,interactive);
    syncProblem='';showAccountError('');
    showToast(approvedCount>0?`OneDriveと同期しました（鍵要求 ${approvedCount}件を承認）`:'OneDriveと同期しました');
  }catch(error){
    if(error?.lockedDuringSync||generation!==lockGeneration){console.info('Sync aborted because the vault was locked');syncProblem='';return;}
    state.settings.microsoft=previousMicrosoft;
    console.error('OneDrive sync failed',error);
    let message=oneDriveErrorMessage(error);
    if(interactive&&/復号できません/.test(String(error?.message||''))){
      try{
        const session=await getOneDriveSession(true);
        await ensureAppFolder(session.accessToken);
        const cloudRecovery=await readCloudRecovery(session.accessToken);
        const remote=cloudRecovery?await readCloudVault(session.accessToken):null;
        if(cloudRecovery&&remote){
          openRestoreDialog({source:'cloud',recovery:cloudRecovery,vault:remote.encryptedPayload,remote,refreshToken:session.refreshToken});
          message='マスターパスワード（またはリカバリーキー）を入れると、この端末でもOneDriveの鍵帳を使えます。';
        }else{
          const exchange=await createKeyExchangeRequest(session.accessToken);
          message=`この端末ではクラウドVaultを復号できません。確認コード「${exchange.fingerprint}」を控えて（スマホで撮影するなど）、あとで既存端末で同期したときに出るコードと見比べて承認してください。2台を同時に操作する必要はありません。承認後、この端末でもう一度同期すると使えるようになります。（承認せずに済ませたい場合: 既存端末の「復旧設定」でマスターパスワードを設定し「OneDrive に置く」をオンにして同期すると、次からこの端末ではマスターパスワードを入れるだけで使えます）`;
        }
      }catch(requestError){
        console.error('Key exchange request failed',requestError);
      }
    }
    if(/復号できません/.test(String(error?.message||'')))syncProblem='承認待ち';
    else if(isMicrosoftAuthError(error))syncProblem=previousMicrosoft?'再接続が必要':'未接続';
    else syncProblem=previousMicrosoft?'同期失敗':'未接続';
    showAccountError(message);
    if(interactive)showToast(message);
  }finally{syncInProgress=false;updateAccountUI();updateSyncStatus();}
}
async function connectGoogleAccount(){
  if(!googleConfigured()){showToast('Google Client IDが未設定です');return;}
  const reopenSettings=ui.settingsDialog.open;if(reopenSettings)ui.settingsDialog.close();
  ui.authDialog.showModal();ui.authError.textContent='';
  try{currentGoogleUser=await authenticateGoogle(ui.googleSignInButton);ui.authDialog.close();state.settings.google={sub:currentGoogleUser.sub,email:currentGoogleUser.email,name:currentGoogleUser.name};await persistState(true);updateAccountUI();showToast('Googleアカウントを確認しました');if(reopenSettings)ui.settingsDialog.showModal();}
  catch(error){console.error('Google authentication failed',error);ui.authError.textContent='Google認証を完了できませんでした。';showToast('Google認証に失敗しました');}
}
/**
 * 起動時のGoogle本人確認。オフラインではGoogleに届かず先へ進めなくなるため、確認を省略して開く。
 * この確認は暗号の壁ではなく画面の入口の確認なので、省略してもVaultの暗号化には影響しない。
 * @returns {Promise<boolean>} オフラインのため省略したらtrue
 */
async function requireGoogleIdentity(){
  if(!googleConfigured())return false;
  if(!navigator.onLine)return true;
  ui.authDialog.showModal();ui.authError.textContent='';
  let onOffline;
  const wentOffline=new Promise(resolve=>{onOffline=()=>resolve(true);window.addEventListener('offline',onOffline);});
  try{
    const result=await Promise.race([authenticateGoogle(ui.googleSignInButton),wentOffline]);
    ui.authDialog.close();
    if(result===true)return true;
    currentGoogleUser=result;return false;
  }
  catch(error){console.error('Google authentication failed',error);ui.authError.textContent='Google認証を完了できませんでした。';throw error;}
  finally{window.removeEventListener('offline',onOffline);}
}

function bindEvents(){
  ui.searchInput.addEventListener('input',render);ui.clearSearch.onclick=()=>{ui.searchInput.value='';ui.searchInput.focus();render();};ui.addButton.onclick=()=>openEditor();
  ui.editorForm.addEventListener('submit',event=>{event.preventDefault();if(event.submitter?.value==='cancel'){ui.editorDialog.close();return;}if(!ui.editorForm.reportValidity())return;saveEditor();});
  ui.deleteButton.onclick=deleteCurrent;ui.generatePassword.onclick=generatePassword;
  ui.password.addEventListener('input',updateReuseWarning);ui.genDigitsOnly.onchange=()=>{ui.genSymbols.disabled=ui.genDigitsOnly.checked;};
  ui.changePasswordButton.onclick=changePassword;ui.openChangePageButton.onclick=openChangePage;ui.changeLaterButton.onclick=toggleChangeLater;ui.twoFactor.onchange=saveTwoFactor;ui.url.addEventListener('input',updateChangePageButton);ui.breachCheckButton.onclick=runBreachCheck;ui.bulkLaterButton.onclick=bulkChangeLater;ui.togglePassword.onclick=()=>setPasswordVisible(ui.password.type==='password');ui.togglePreviousPassword.onclick=()=>setPreviousVisible(!previousVisible);ui.editorDialog.addEventListener('close',()=>{setPasswordVisible(false);setPreviousVisible(false);});ui.triageButton.onclick=triageImportant;ui.revertPassword.onclick=revertPassword;ui.clearPreviousPassword.onclick=clearPreviousPassword;
  ui.copyPreviousPassword.onclick=()=>{const r=currentEditorRecord();if(r?.previousPassword)copyValue(r,r.previousPassword,'変更前のパスワード',{secret:true});};
  ui.copyNewPassword.onclick=()=>{const r=currentEditorRecord();if(r?.password)copyValue(r,r.password,'新しいパスワード',{secret:true});};
  ui.url.addEventListener('blur',()=>{const guess=infer(ui.serviceName.value,ui.url.value);if(!ui.serviceName.value)ui.serviceName.value=guess.name;if(!ui.category.value)ui.category.value=guess.category;if(!ui.reading.value)ui.reading.value=guess.reading;if(!ui.tags.value)ui.tags.value=guess.tags.join(', ');});
  ui.serviceName.addEventListener('blur',()=>{const guess=infer(ui.serviceName.value,ui.url.value);if(!ui.category.value)ui.category.value=guess.category;if(!ui.reading.value)ui.reading.value=guess.reading;if(!ui.tags.value)ui.tags.value=guess.tags.join(', ');});
  ui.settingsButton.onclick=()=>{updateBreachStatus();ui.settingsDialog.showModal();};ui.closeSettings.onclick=()=>ui.settingsDialog.close();ui.lockTimeout.onchange=async()=>{state.settings.lockMinutes=Number(ui.lockTimeout.value);await persistState();resetLockTimer();};
  ui.lockButton.onclick=lockVault;ui.unlockButton.onclick=unlockVault;ui.exportButton.onclick=exportBackup;ui.importButton.onclick=()=>ui.importFile.click();ui.importFile.onchange=()=>{if(ui.importFile.files[0])importBackup(ui.importFile.files[0]);ui.importFile.value='';};
  ui.browserImportButton.onclick=()=>ui.browserImportFile.click();ui.browserImportFile.onchange=()=>{if(ui.browserImportFile.files[0])importBrowserCsv(ui.browserImportFile.files[0]);ui.browserImportFile.value='';};ui.browserExportButton.onclick=exportBrowserCsv;
  ui.recoveryButton.onclick=openRecoveryDialog;
  ui.closeRecovery.onclick=()=>ui.recoveryDialog.close();
  ui.setMasterButton.onclick=async()=>{
    const password=ui.masterPassword.value;
    if(password.length<8){ui.recoveryError.textContent='マスターパスワードは8文字以上にしてください（12文字以上を推奨）。';return;}
    if(password!==ui.masterPasswordConfirm.value){ui.recoveryError.textContent='確認用パスワードが一致しません。';return;}
    ui.setMasterButton.disabled=true;
    try{await setMasterPassword(password);ui.masterPassword.value='';ui.masterPasswordConfirm.value='';ui.recoveryError.textContent='';await updateRecoveryUI();showToast('マスターパスワードを設定しました');}
    catch(error){console.error('Set master password failed',error);ui.recoveryError.textContent='設定に失敗しました。';}
    finally{ui.setMasterButton.disabled=false;}
  };
  ui.generateRecoveryKeyButton.onclick=async()=>{
    const record=await getRecoveryRecord();
    if(record.recoveryKey&&!confirm('リカバリーキーを再発行すると、古いキーは使えなくなります。続けますか？'))return;
    ui.generateRecoveryKeyButton.disabled=true;
    try{
      const keyText=await generateRecoveryKey();
      ui.recoveryKeyText.textContent=keyText;
      ui.recoveryKeySaved.checked=false;
      ui.recoveryKeyDisplay.hidden=false;
      ui.recoveryError.textContent='';
      await updateRecoveryUI();
    }catch(error){console.error('Generate recovery key failed',error);ui.recoveryError.textContent='発行に失敗しました。';}
    finally{ui.generateRecoveryKeyButton.disabled=false;}
  };
  ui.recoveryDialog.addEventListener('cancel',event=>{if(!ui.recoveryKeyDisplay.hidden&&!ui.recoveryKeySaved.checked)event.preventDefault();});
  ui.cloudRecoveryToggle.onchange=async()=>{
    const enabled=ui.cloudRecoveryToggle.checked;
    const record=await getRecoveryRecord();
    if(enabled&&!record.master&&!record.recoveryKey){ui.cloudRecoveryToggle.checked=false;ui.recoveryError.textContent='先にマスターパスワードを設定してください。';return;}
    if(enabled&&!confirm('マスターパスワードで包んだ鍵をOneDriveに置きます。\n\nMicrosoftアカウントが乗っ取られると、マスターパスワードの総当たりを試される余地ができます。推測されにくい長いマスターパスワードにしていることを確かめてください。\n\n置きますか？')){ui.cloudRecoveryToggle.checked=false;return;}
    state.settings.cloudRecovery=enabled;
    if(enabled)await dbPut('cloudRecoveryUploaded','');
    if(!await persistState())return;
    ui.recoveryError.textContent='';
    if(state.settings.microsoft){showToast(enabled?'OneDriveに置いています…':'OneDriveから消しています…');await syncOneDrive({interactive:true});}
    else showToast(enabled?'OneDriveに接続して同期すると置かれます':'オフにしました');
  };
  ui.closeRestore.onclick=()=>{pendingRestore=null;ui.restoreDialog.close();};
  ui.cancelRestoreButton.onclick=()=>{pendingRestore=null;ui.restoreDialog.close();};
  ui.confirmRestoreButton.onclick=confirmRestore;
  ui.googleConnectButton.onclick=connectGoogleAccount;ui.oneDriveConnectButton.onclick=()=>syncOneDrive({interactive:true});ui.syncButton.onclick=()=>syncOneDrive({interactive:true});
  for(const event of ['pointerdown','keydown','touchstart'])document.addEventListener(event,onUserActivity,{passive:true,capture:true});
  document.addEventListener('visibilitychange',()=>{if(!document.hidden){scheduleLock();retryPendingClipboardClear();}});
  window.addEventListener('focus',retryPendingClipboardClear);
  window.addEventListener('pageshow',scheduleLock);
  window.addEventListener('online',()=>{syncProblem='';if(state.dirty&&state.settings.microsoft)syncOneDrive();});
  window.addEventListener('offline',()=>{syncProblem='オフライン';updateSyncStatus();});
}

async function start(){
  bindEvents();try{
    await openDatabase();const identitySkipped=await requireGoogleIdentity();await initializeKeys();await loadState();await purgeExpiredPreviousPasswords();
    if(!state.settings.deviceLabel)await updateLocalStateMetadata(()=>{state.settings.deviceLabel=detectDeviceLabel();});
    if(currentGoogleUser&&state.settings.google&&state.settings.google.sub!==currentGoogleUser.sub)throw new Error('登録済みとは異なるGoogleアカウントです');
    if(currentGoogleUser&&!state.settings.google){state.settings.google={sub:currentGoogleUser.sub,email:currentGoogleUser.email,name:currentGoogleUser.name};await persistState(true);}
    ui.lockTimeout.value=String(state.settings.lockMinutes??15);render();resetLockTimer();updateRecoveryUI();
    if(identitySkipped)showToast('オフラインのため、Googleの確認を省略して開きました');
    if('serviceWorker'in navigator)navigator.serviceWorker.register('./sw.js').catch(()=>{});
    if(state.settings.microsoft&&navigator.onLine)setTimeout(()=>syncOneDrive(),500);
  }catch(error){console.error('Startup failed',error);ui.emptyState.hidden=false;ui.emptyTitle.textContent='起動できませんでした';ui.emptyMessage.textContent=error.message||'このブラウザでIndexedDBとWeb Cryptoを利用できるか確認してください。';}
}
start();
