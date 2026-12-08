/**
 * 鍵帳のUI、IndexedDB、Vault暗号化、OneDrive同期。
 * OAuthの開始とトークン更新はauth.jsへ委譲する。
 */
import { authenticateGoogle, googleConfigured, microsoftConfigured, getMicrosoftAccessToken, clearMicrosoftAccessToken } from './auth.js?v=12';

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
const ui = Object.fromEntries(['searchInput','clearSearch','categoryChips','resultTitle','resultCount','credentialList','emptyState','emptyTitle','emptyMessage','addButton','editorDialog','editorForm','editorTitle','recordId','serviceName','userId','password','generatePassword','url','category','tags','reading','memo','advancedFields','deleteButton','settingsButton','settingsDialog','closeSettings','lockTimeout','exportButton','importButton','importFile','lockButton','lockDialog','unlockButton','toast','syncButton','syncStatus','categoryOptions','googleAccountText','googleConnectButton','oneDriveAccountText','oneDriveConnectButton','accountError','authDialog','googleSignInButton','authError','recoveryStatusText','recoveryButton','recoveryDialog','closeRecovery','masterStatusText','masterPassword','masterPasswordConfirm','setMasterButton','recoveryKeyStatusText','generateRecoveryKeyButton','recoveryKeyDisplay','recoveryKeyText','recoveryKeySaved','recoveryError','restoreDialog','closeRestore','restoreMasterPassword','restoreRecoveryKey','restoreError','cancelRestoreButton','confirmRestoreButton'].map(id => [id,$(id)]));

let db;
let vaultKey = null;
let state = freshState();
let selectedCategory = '';
let lockTimer;
let revealTimers = new Map();
let saveQueue = Promise.resolve();
let currentGoogleUser = null;
let syncInProgress = false;
let syncProblem = '';

function freshState(){return {formatVersion:1,revision:0,updatedAt:new Date(0).toISOString(),deviceId:crypto.randomUUID(),records:[],categories:[...DEFAULT_CATEGORIES],settings:{lockMinutes:15,google:null,microsoft:null,deviceLabel:'',keyExchange:null},dirty:false};}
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
async function persistState(markDirty=true){
  state.revision+=1;state.updatedAt=new Date().toISOString();state.dirty=markDirty;
  const snapshot=JSON.parse(JSON.stringify(state));
  saveQueue=saveQueue.then(async()=>dbPut('vault',await encryptState(snapshot))).catch(error=>{console.error('Vault save failed',error);showToast('保存に失敗しました');});
  await saveQueue;updateSyncStatus();
}
async function storeStateWithoutRevision(){
  const snapshot=JSON.parse(JSON.stringify(state));
  saveQueue=saveQueue.then(async()=>dbPut('vault',await encryptState(snapshot)));
  await saveQueue;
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
  renderCategories();const records=filteredRecords();ui.credentialList.replaceChildren();
  records.forEach(record=>ui.credentialList.append(cardFor(record)));
  const query=ui.searchInput.value.trim();ui.resultTitle.textContent=selectedCategory|| (query?`「${query}」の結果`:'すべて');ui.resultCount.textContent=`${records.length}件`;
  ui.emptyState.hidden=records.length!==0;ui.emptyTitle.textContent=state.records.length?(query||selectedCategory?'見つかりませんでした':'表示できる項目がありません'):'まだ登録がありません';
  ui.emptyMessage.textContent=state.records.length?'検索語やカテゴリを変えてみてください。':'右下の＋から、最初のログイン情報を登録できます。';
  ui.clearSearch.hidden=!query;updateCategoryOptions();updateAccountUI();updateSyncStatus();
}
function updateAccountUI(){
  if(!googleConfigured()){ui.googleAccountText.textContent='Google Client IDが未設定';ui.googleConnectButton.disabled=true;}
  else if(currentGoogleUser||state.settings.google){ui.googleAccountText.textContent=(currentGoogleUser||state.settings.google).email||'接続済み';ui.googleConnectButton.textContent='再確認';ui.googleConnectButton.disabled=false;}
  else{ui.googleAccountText.textContent='未接続';ui.googleConnectButton.textContent='接続';ui.googleConnectButton.disabled=false;}
  if(!microsoftConfigured()){ui.oneDriveAccountText.textContent='Microsoft Client IDが未設定';ui.oneDriveConnectButton.disabled=true;}
  else if(state.settings.microsoft){ui.oneDriveAccountText.textContent=state.settings.microsoft.account||'接続済み';ui.oneDriveConnectButton.textContent='再接続';ui.oneDriveConnectButton.disabled=false;}
  else{ui.oneDriveAccountText.textContent='未接続';ui.oneDriveConnectButton.textContent='接続';ui.oneDriveConnectButton.disabled=false;}
}
function renderCategories(){
  const used=[...new Set(state.records.map(x=>x.category).filter(Boolean))];ui.categoryChips.replaceChildren();
  const all=document.createElement('button');all.className=`chip ${selectedCategory?'':'active'}`;all.textContent='すべて';all.onclick=()=>{selectedCategory='';render();};ui.categoryChips.append(all);
  used.forEach(category=>{const button=document.createElement('button');button.className=`chip ${selectedCategory===category?'active':''}`;button.textContent=category;button.onclick=()=>{selectedCategory=selectedCategory===category?'':category;render();};ui.categoryChips.append(button);});
}
function cardFor(record){
  const article=document.createElement('article');article.className='credential-card';article.dataset.id=record.id;
  article.innerHTML=`<div class="card-top"><div class="service-avatar">${escapeHtml((record.serviceName||'?').slice(0,1).toUpperCase())}</div><div class="card-main"><h3 class="service-name">${escapeHtml(record.serviceName)}</h3><p class="user-id">${escapeHtml(record.userId)}</p></div><button class="favorite ${record.favorite?'active':''}" aria-label="お気に入り">★</button></div><div class="card-actions"><button data-copy="id">ID コピー</button><button data-copy="password"><span class="pw-label">PW コピー</span></button><button class="edit" aria-label="編集">•••</button></div>`;
  article.querySelector('.favorite').onclick=async()=>{record.favorite=!record.favorite;await persistState();render();};
  article.querySelector('[data-copy="id"]').onclick=()=>copyValue(record,record.userId,'ID');
  const pwButton=article.querySelector('[data-copy="password"]');pwButton.onclick=()=>copyValue(record,record.password,'パスワード');
  let pressTimer;const reveal=()=>{pressTimer=setTimeout(()=>temporarilyReveal(record,pwButton),450);};const stop=()=>clearTimeout(pressTimer);pwButton.addEventListener('pointerdown',reveal);pwButton.addEventListener('pointerup',stop);pwButton.addEventListener('pointerleave',stop);
  article.querySelector('.edit').onclick=()=>{record.useCount=(record.useCount||0)+1;persistState();openEditor(record);};return article;
}
async function copyValue(record,value,label){
  try{await navigator.clipboard.writeText(value);}catch{const input=document.createElement('textarea');input.value=value;input.style.position='fixed';input.style.opacity='0';document.body.append(input);input.select();document.execCommand('copy');input.remove();}
  record.useCount=(record.useCount||0)+1;await persistState();showToast(`${label}をコピーしました`);
}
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
  ui.tags.value=(record?.tags||[]).join(', ');ui.editorDialog.showModal();setTimeout(()=>ui.serviceName.focus(),50);
}
async function saveEditor(){
  const now=new Date().toISOString(), id=ui.recordId.value;let record=id?state.records.find(x=>x.id===id):null;const inferred=infer(ui.serviceName.value,ui.url.value);
  const values={serviceName:ui.serviceName.value.trim()||inferred.name,userId:ui.userId.value.trim(),password:ui.password.value,url:ui.url.value.trim(),category:ui.category.value.trim()||inferred.category,tags:ui.tags.value.trim()?ui.tags.value.split(/[、,，]/).map(x=>x.trim()).filter(Boolean):inferred.tags,reading:ui.reading.value.trim()||inferred.reading,memo:ui.memo.value.trim(),updatedAt:now};
  if(record)Object.assign(record,values);else state.records.push({id:crypto.randomUUID(),...values,favorite:false,useCount:0,createdAt:now});
  if(values.category&&!state.categories.includes(values.category))state.categories.push(values.category);await persistState();ui.editorDialog.close();render();showToast('ローカルに保存しました');
}
async function deleteCurrent(){
  const id=ui.recordId.value;if(!id||!confirm('このログイン情報を削除しますか？'))return;state.records=state.records.filter(x=>x.id!==id);await persistState();ui.editorDialog.close();render();showToast('削除しました');
}
function generatePassword(){
  const alphabet='ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*+-_';const values=crypto.getRandomValues(new Uint32Array(20));ui.password.value=Array.from(values,x=>alphabet[x%alphabet.length]).join('');ui.password.type='text';setTimeout(()=>ui.password.type='password',2500);showToast('パスワードを生成しました');
}
function updateCategoryOptions(){ui.categoryOptions.innerHTML=state.categories.map(x=>`<option value="${escapeHtml(x)}">`).join('');}
function updateSyncStatus(){
  if(syncInProgress){ui.syncStatus.className='status status-local';ui.syncStatus.textContent='↻ 同期中';return;}
  if(syncProblem){ui.syncStatus.className='status status-offline';ui.syncStatus.textContent='! '+syncProblem;return;}
  if(state.settings.microsoft){ui.syncStatus.className=`status ${state.dirty?'status-offline':'status-local'}`;ui.syncStatus.textContent=state.dirty?'● 未同期':'✓ 同期済み';return;}
  ui.syncStatus.className=`status ${state.dirty?'status-offline':'status-local'}`;ui.syncStatus.textContent=state.dirty?'● ローカル変更あり':'✓ ローカル保存済み';
}
function showToast(message){
  ui.toast.textContent=message;
  const openDialog=document.querySelector('dialog[open]');
  (openDialog||document.body).append(ui.toast);
  ui.toast.classList.add('show');
  clearTimeout(showToast.timer);
  showToast.timer=setTimeout(()=>ui.toast.classList.remove('show'),2800);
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

function resetLockTimer(){
  clearTimeout(lockTimer);if(!vaultKey)return;const minutes=Number(state.settings.lockMinutes);if(minutes>0)lockTimer=setTimeout(lockVault,minutes*60*1000);
}
function lockVault(){vaultKey=null;clearMicrosoftAccessToken();state=freshState();clearTimeout(lockTimer);ui.settingsDialog.close();render();if(!ui.lockDialog.open)ui.lockDialog.showModal();}
async function unlockVault(){
  ui.unlockButton.disabled=true;try{await initializeKeys();await loadState();ui.lockDialog.close();render();resetLockTimer();showToast('ロックを解除しました');}catch(error){console.error('Unlock failed',error);showToast('ロック解除に失敗しました');}finally{ui.unlockButton.disabled=false;}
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
async function updateRecoveryUI(){
  const record=await getRecoveryRecord();
  const parts=[];
  if(record.master)parts.push('マスターパスワード設定済み');
  if(record.recoveryKey)parts.push('リカバリーキー発行済み');
  ui.recoveryStatusText.textContent=parts.length?parts.join(' / '):'未設定（端末を失うと復元できません）';
  ui.masterStatusText.textContent=record.master?`設定済み（${record.master.updatedAt.slice(0,10)}）`:'未設定';
  ui.recoveryKeyStatusText.textContent=record.recoveryKey?`発行済み（${record.recoveryKey.updatedAt.slice(0,10)}）`:'未発行';
}
async function exportBackup(){
  await saveQueue;const encrypted=await dbGet('vault');const wrapped=await dbGet('wrappedVaultKey');const recovery=await getRecoveryRecord();
  if(!recovery.master&&!recovery.recoveryKey){
    if(!confirm('復旧設定が未設定です。このバックアップはこの端末でしか復元できません。\n\n先に設定画面の「復旧設定」を行うことをおすすめします。このまま書き出しますか？'))return;
  }
  const payload={format:'kagicho-backup',version:2,createdAt:new Date().toISOString(),vault:encrypted,wrappedVaultKey:bytesToBase64(new Uint8Array(wrapped)),recovery};
  const blob=new Blob([JSON.stringify(payload)],{type:'application/octet-stream'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=`password-vault-backup-${new Date().toISOString().slice(0,10)}.enc`;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);showToast('暗号化バックアップを書き出しました');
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
      pendingRestore=payload;
      ui.restoreMasterPassword.value='';ui.restoreRecoveryKey.value='';ui.restoreError.textContent='';
      ui.restoreDialog.showModal();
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
    if(!confirm(`${restored.records?.length||0}件のバックアップで現在の内容を置き換えますか？`))return;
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
async function createKeyExchangeRequest(token){
  const existing=state.settings.keyExchange;
  if(existing?.requestId)return existing;
  const requestId=`req-${crypto.randomUUID()}`;
  const pair=await crypto.subtle.generateKey({name:'RSA-OAEP',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['encrypt','decrypt']);
  const publicKeySpki=bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('spki',pair.publicKey)));
  const privateKeyPkcs8=bytesToBase64(new Uint8Array(await crypto.subtle.exportKey('pkcs8',pair.privateKey)));
  const requestPayload={requestId,requesterDeviceId:state.deviceId,requesterLabel:state.settings.deviceLabel||detectDeviceLabel(),requesterPublicKey:publicKeySpki,requestedAt:new Date().toISOString(),status:'pending'};
  await graphPutJson(`/me/drive/special/approot:/key-requests/${encodePathSegment(`${requestId}.json`)}:/content`,token,requestPayload);
  await updateLocalStateMetadata(()=>{state.settings.keyExchange={requestId,privateKeyPkcs8,requestedAt:requestPayload.requestedAt};});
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
  await updateLocalStateMetadata(()=>{state.settings.keyExchange=null;});
  if(remote)await applyCloudVault(remote);
  return true;
}
async function approveKeyExchangeRequest(requestFileName,token){
  const requestData=await graphGetJson(`/me/drive/special/approot:/key-requests/${encodePathSegment(requestFileName)}:/content`,token);
  if(!requestData?.requestId||!requestData?.requesterPublicKey||requestData.requesterDeviceId===state.deviceId)return false;
  const grantExists=await graphGetJson(`/me/drive/special/approot:/key-grants/${encodePathSegment(`${requestData.requestId}.json`)}:/content`,token);
  if(grantExists)return false;
  const requesterLabel=requestData.requesterLabel||'不明な端末';
  const approve=confirm(`鍵の共有リクエスト\n\n端末: ${requesterLabel}\n要求時刻: ${requestData.requestedAt||'不明'}\n\nこの端末のVault鍵を共有しますか？`);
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
  const response=await graphRequest('/me/drive/special/approot:/vault.enc:/content',token);
  if(!response)return null;
  const remote=await response.json();
  if(remote.formatVersion!==1||!remote.encryptedPayload)throw new Error('クラウドVaultの形式が不明です');
  return remote;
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
  state={...defaults,...restored,revision:Number(remote.revision)||restored.revision||0,updatedAt:remote.updatedAt||restored.updatedAt,dirty:false,settings:{...defaults.settings,...restored.settings,microsoft:localMicrosoft||restored.settings?.microsoft||null}};
  state.categories=[...new Set([...DEFAULT_CATEGORIES,...(state.categories||[])])];
  await storeStateWithoutRevision();render();
}
async function uploadCloudVault(token){
  const syncSnapshot=JSON.parse(JSON.stringify({...state,dirty:false}));
  const payload={formatVersion:1,revision:syncSnapshot.revision,updatedAt:syncSnapshot.updatedAt,deviceId:syncSnapshot.deviceId,encryptedPayload:await encryptState(syncSnapshot)};
  await graphRequest('/me/drive/special/approot:/vault.enc:/content',token,{method:'PUT',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
  const wrapped=await dbGet('wrappedVaultKey');
  await graphRequest('/me/drive/special/approot:/wrapped-key.bin:/content',token,{method:'PUT',headers:{'Content-Type':'application/octet-stream'},body:wrapped});
  state.dirty=false;await storeStateWithoutRevision();
}
async function syncOneDrive({interactive=false}={}){
  if(syncInProgress){
    if(interactive){const message='同期の処理中です。完了するまで待ってください。';showAccountError(message);showToast(message);}
    return;
  }
  if(!navigator.onLine){syncProblem='オフライン';updateSyncStatus();const message='オフラインでは同期できません';if(interactive){showAccountError(message);showToast(message);}return;}
  syncInProgress=true;syncProblem='';showAccountError('');updateSyncStatus();
  const previousMicrosoft=state.settings.microsoft;
  try{
    const session=await getOneDriveSession(interactive);
    await ensureAppFolder(session.accessToken);
    const remote=await readCloudVault(session.accessToken);
    state.settings.microsoft={account:'OneDrive App Folder',refreshToken:session.refreshToken||'',connectedAt:new Date().toISOString()};
    const exchangeResolved=await tryConsumeKeyExchangeGrant(session.accessToken,remote);
    if(exchangeResolved){
      syncProblem='';showAccountError('');showToast('既存端末の承認で鍵を受け取りました。同期を再開しました。');
      return;
    }
    if(remote&&Number(remote.revision)>Number(state.revision)){
      if(state.dirty){
        const useCloud=confirm('別の端末に新しい変更があります。\n\nOK: クラウド版を使用\nキャンセル: この端末版を使用');
        if(useCloud)await applyCloudVault(remote);else{state.revision=Number(remote.revision)+1;await uploadCloudVault(session.accessToken);}
      }else await applyCloudVault(remote);
    }else if(!remote||state.dirty||Number(remote.revision)<Number(state.revision))await uploadCloudVault(session.accessToken);
    else{state.dirty=false;await storeStateWithoutRevision();}
    const approvedCount=await processPendingKeyExchangeRequests(session.accessToken,interactive);
    syncProblem='';showAccountError('');
    showToast(approvedCount>0?`OneDriveと同期しました（鍵要求 ${approvedCount}件を承認）`:'OneDriveと同期しました');
  }catch(error){
    state.settings.microsoft=previousMicrosoft;
    console.error('OneDrive sync failed',error);
    let message=oneDriveErrorMessage(error);
    if(interactive&&/復号できません/.test(String(error?.message||''))){
      try{
        const session=await getOneDriveSession(true);
        await ensureAppFolder(session.accessToken);
        const exchange=await createKeyExchangeRequest(session.accessToken);
        message=`この端末ではクラウドVaultを復号できません。既存端末で同期を開き、鍵共有リクエスト（${exchange.requestId}）を承認してください。`;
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
async function requireGoogleIdentity(){
  if(!googleConfigured())return;
  ui.authDialog.showModal();ui.authError.textContent='';
  try{currentGoogleUser=await authenticateGoogle(ui.googleSignInButton);ui.authDialog.close();}
  catch(error){console.error('Google authentication failed',error);ui.authError.textContent='Google認証を完了できませんでした。';throw error;}
}

function bindEvents(){
  ui.searchInput.addEventListener('input',render);ui.clearSearch.onclick=()=>{ui.searchInput.value='';ui.searchInput.focus();render();};ui.addButton.onclick=()=>openEditor();
  ui.editorForm.addEventListener('submit',event=>{event.preventDefault();if(event.submitter?.value==='cancel'){ui.editorDialog.close();return;}if(!ui.editorForm.reportValidity())return;saveEditor();});
  ui.deleteButton.onclick=deleteCurrent;ui.generatePassword.onclick=generatePassword;
  ui.url.addEventListener('blur',()=>{const guess=infer(ui.serviceName.value,ui.url.value);if(!ui.serviceName.value)ui.serviceName.value=guess.name;if(!ui.category.value)ui.category.value=guess.category;if(!ui.reading.value)ui.reading.value=guess.reading;if(!ui.tags.value)ui.tags.value=guess.tags.join(', ');});
  ui.serviceName.addEventListener('blur',()=>{const guess=infer(ui.serviceName.value,ui.url.value);if(!ui.category.value)ui.category.value=guess.category;if(!ui.reading.value)ui.reading.value=guess.reading;if(!ui.tags.value)ui.tags.value=guess.tags.join(', ');});
  ui.settingsButton.onclick=()=>ui.settingsDialog.showModal();ui.closeSettings.onclick=()=>ui.settingsDialog.close();ui.lockTimeout.onchange=async()=>{state.settings.lockMinutes=Number(ui.lockTimeout.value);await persistState();resetLockTimer();};
  ui.lockButton.onclick=lockVault;ui.unlockButton.onclick=unlockVault;ui.exportButton.onclick=exportBackup;ui.importButton.onclick=()=>ui.importFile.click();ui.importFile.onchange=()=>{if(ui.importFile.files[0])importBackup(ui.importFile.files[0]);ui.importFile.value='';};
  ui.recoveryButton.onclick=async()=>{ui.recoveryError.textContent='';ui.masterPassword.value='';ui.masterPasswordConfirm.value='';ui.recoveryKeyDisplay.hidden=true;ui.recoveryKeySaved.checked=false;await updateRecoveryUI();ui.recoveryDialog.showModal();};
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
  ui.closeRestore.onclick=()=>{pendingRestore=null;ui.restoreDialog.close();};
  ui.cancelRestoreButton.onclick=()=>{pendingRestore=null;ui.restoreDialog.close();};
  ui.confirmRestoreButton.onclick=confirmRestore;
  ui.googleConnectButton.onclick=connectGoogleAccount;ui.oneDriveConnectButton.onclick=()=>syncOneDrive({interactive:true});ui.syncButton.onclick=()=>syncOneDrive({interactive:true});
  for(const event of ['pointerdown','keydown','touchstart'])document.addEventListener(event,resetLockTimer,{passive:true});
  document.addEventListener('visibilitychange',()=>{if(!document.hidden)resetLockTimer();});
  window.addEventListener('online',()=>{syncProblem='';if(state.dirty&&state.settings.microsoft)syncOneDrive();});
  window.addEventListener('offline',()=>{syncProblem='オフライン';updateSyncStatus();});
}

async function start(){
  bindEvents();try{
    await openDatabase();await requireGoogleIdentity();await initializeKeys();await loadState();
    if(!state.settings.deviceLabel)await updateLocalStateMetadata(()=>{state.settings.deviceLabel=detectDeviceLabel();});
    if(currentGoogleUser&&state.settings.google&&state.settings.google.sub!==currentGoogleUser.sub)throw new Error('登録済みとは異なるGoogleアカウントです');
    if(currentGoogleUser&&!state.settings.google){state.settings.google={sub:currentGoogleUser.sub,email:currentGoogleUser.email,name:currentGoogleUser.name};await persistState(true);}
    ui.lockTimeout.value=String(state.settings.lockMinutes??15);render();resetLockTimer();updateRecoveryUI();
    if('serviceWorker'in navigator)navigator.serviceWorker.register('./sw.js').catch(()=>{});
    if(state.settings.microsoft&&navigator.onLine)setTimeout(()=>syncOneDrive(),500);
  }catch(error){console.error('Startup failed',error);ui.emptyState.hidden=false;ui.emptyTitle.textContent='起動できませんでした';ui.emptyMessage.textContent=error.message||'このブラウザでIndexedDBとWeb Cryptoを利用できるか確認してください。';}
}
start();
