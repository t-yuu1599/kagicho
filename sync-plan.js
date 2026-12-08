/**
 * OneDrive同期で何をするかを決める純粋関数。DOMに触れないので単体テストできる。
 *
 * クラウド版の識別子(version)は、アップロードごとに新しく作るuploadId。
 * uploadIdの無い旧形式は `rev:<revision>` で代用する。
 * 端末は「最後にクラウドと一致させたversion」(syncedVersion)を覚えておき、
 * クラウドのversionがそれと違えば、別の端末が書き込んだと判断する。
 * revisionの大小では判断しない(端末ごとに独立に増えるため、大きい方が新しいとは限らない)。
 */

/**
 * @param {{uploadId?:string,revision?:number}|null} remote クラウドのvault.enc(無ければnull)
 * @returns {string|null}
 */
export function cloudVersionOf(remote) {
  if (!remote) return null;
  return remote.uploadId || `rev:${Number(remote.revision) || 0}`;
}

/**
 * @param {{remoteVersion:string|null, syncedVersion:string|null|undefined, localDirty:boolean}} input
 * @returns {'upload'|'download'|'conflict'|'none'}
 */
export function planSync({ remoteVersion, syncedVersion, localDirty }) {
  if (!remoteVersion) return 'upload';
  const remoteChanged = !syncedVersion || remoteVersion !== syncedVersion;
  if (remoteChanged && localDirty) return 'conflict';
  if (remoteChanged) return 'download';
  if (localDirty) return 'upload';
  return 'none';
}

/**
 * アップロードするときのrevision。クラウド版より必ず大きくする。
 * @param {number} localRevision
 * @param {number|undefined} remoteRevision
 */
export function nextUploadRevision(localRevision, remoteRevision) {
  return Math.max(Number(localRevision) || 0, Number(remoteRevision) || 0) + 1;
}
