// Build a ZIP (stored, no compression) in the browser from a folder selection, so users can upload a
// source folder without typing server paths. Files are referenced, not copied, so memory stays low.
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c >>> 0; }
  return t;
})();
function crc32(buf, crc = 0xffffffff) {
  for (let i = 0; i < buf.length; i++) crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  return crc;
}

/** Paths skipped when zipping a folder: VCS metadata, dependencies and build output that ScanCentral does not need. */
export const DEFAULT_SKIP = /(^|\/)(\.git|\.svn|\.hg|node_modules|\.idea|\.vs|\.vscode|__pycache__|\.venv|venv|\.gradle)(\/|$)/;

const dosTime = d => ((d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1)) & 0xffff;
const dosDate = d => (((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate()) & 0xffff;

/**
 * @param {FileList|File[]} files  from <input webkitdirectory>
 * @param {{skip?: RegExp, onProgress?: (done:number,total:number)=>void, maxBytes?: number}} o
 * @returns {Promise<{blob: Blob, count: number, skipped: number, bytes: number, root: string}>}
 */
export async function zipFolder(files, { skip = DEFAULT_SKIP, onProgress, maxBytes = 4 * 1024 ** 3 - 1 } = {}) {
  const list = [...files].filter(f => !skip.test(f.webkitRelativePath || f.name));
  const skipped = files.length - list.length;
  if (!list.length) throw new Error('The selected folder has no files to scan.');
  if (list.length > 65000) throw new Error(`The folder has ${list.length} files — too many for a browser upload. Zip it first, or exclude build/dependency folders.`);
  const total = list.reduce((a, f) => a + f.size, 0);
  if (total > maxBytes) throw new Error('The folder is larger than 4 GB. Zip it with your own tool and upload the .zip instead.');
  const enc = new TextEncoder();
  const parts = [], central = [];
  let offset = 0, done = 0;
  const root = (list[0].webkitRelativePath || '').split('/')[0] || 'source';
  for (const f of list) {
    const name = enc.encode(f.webkitRelativePath || f.name);
    let crc = 0xffffffff;
    // Hash in chunks to keep memory flat for large files.
    for (let pos = 0; pos < f.size; pos += 8 * 1024 * 1024) crc = crc32(new Uint8Array(await f.slice(pos, pos + 8 * 1024 * 1024).arrayBuffer()), crc);
    crc = (crc ^ 0xffffffff) >>> 0;
    const d = new Date(f.lastModified || Date.now());
    const lh = new DataView(new ArrayBuffer(30));
    lh.setUint32(0, 0x04034b50, true); lh.setUint16(4, 20, true); lh.setUint16(6, 0x0800, true); lh.setUint16(8, 0, true);
    lh.setUint16(10, dosTime(d), true); lh.setUint16(12, dosDate(d), true); lh.setUint32(14, crc, true);
    lh.setUint32(18, f.size, true); lh.setUint32(22, f.size, true); lh.setUint16(26, name.length, true); lh.setUint16(28, 0, true);
    parts.push(lh.buffer, name, f);
    const ch = new DataView(new ArrayBuffer(46));
    ch.setUint32(0, 0x02014b50, true); ch.setUint16(4, 20, true); ch.setUint16(6, 20, true); ch.setUint16(8, 0x0800, true); ch.setUint16(10, 0, true);
    ch.setUint16(12, dosTime(d), true); ch.setUint16(14, dosDate(d), true); ch.setUint32(16, crc, true); ch.setUint32(20, f.size, true); ch.setUint32(24, f.size, true);
    ch.setUint16(28, name.length, true); ch.setUint32(42, offset, true);
    central.push(ch.buffer, name);
    offset += 30 + name.length + f.size;
    done += f.size;
    if (onProgress) onProgress(done, total);
  }
  const cdSize = central.reduce((a, p) => a + (p.byteLength ?? p.length), 0);
  const end = new DataView(new ArrayBuffer(22));
  end.setUint32(0, 0x06054b50, true); end.setUint16(8, list.length, true); end.setUint16(10, list.length, true);
  end.setUint32(12, cdSize, true); end.setUint32(16, offset, true);
  return { blob: new Blob([...parts, ...central, end.buffer], { type: 'application/zip' }), count: list.length, skipped, bytes: total, root };
}
