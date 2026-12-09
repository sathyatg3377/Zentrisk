'use strict';
/**
 * Minimal, dependency-free ZIP extraction for uploaded source code and GitHub/GitLab archives.
 * Supports "stored" and "deflate" entries (what browsers, GitHub, GitLab and most tools produce),
 * including ZIP64 sizes/offsets. Guards against path traversal ("zip slip"), absolute paths,
 * symlinks and decompression bombs (total size and entry count limits).
 */
const fs = require('fs');
const path = require('path');
const zlib = require('zlib');
const { pipeline } = require('stream/promises');

class ZipError extends Error {}

function readAt(fd, pos, len) {
  const buf = Buffer.alloc(len);
  let off = 0;
  while (off < len) {
    const n = fs.readSync(fd, buf, off, len - off, pos + off);
    if (!n) break;
    off += n;
  }
  return buf.subarray(0, off);
}

function findEocd(fd, size) {
  const tail = Math.min(size, 65557);
  const buf = readAt(fd, size - tail, tail);
  for (let i = buf.length - 22; i >= 0; i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) return { pos: size - tail + i, buf: buf.subarray(i) };
  }
  throw new ZipError('Not a ZIP file (no end-of-central-directory record). Upload a .zip archive.');
}

/** Read the central directory: [{name, method, csize, size, offset, dir, symlink}] */
function list(file) {
  const fd = fs.openSync(file, 'r');
  try {
    const size = fs.fstatSync(fd).size;
    const { pos, buf } = findEocd(fd, size);
    let count = buf.readUInt16LE(10), cdSize = buf.readUInt32LE(12), cdOff = buf.readUInt32LE(16);
    if (count === 0xffff || cdOff === 0xffffffff) {          // ZIP64
      const loc = readAt(fd, pos - 20, 20);
      if (loc.readUInt32LE(0) !== 0x07064b50) throw new ZipError('Corrupt ZIP64 archive');
      const z = readAt(fd, Number(loc.readBigUInt64LE(8)), 56);
      if (z.readUInt32LE(0) !== 0x06064b50) throw new ZipError('Corrupt ZIP64 archive');
      count = Number(z.readBigUInt64LE(32)); cdSize = Number(z.readBigUInt64LE(40)); cdOff = Number(z.readBigUInt64LE(48));
    }
    const cd = readAt(fd, cdOff, cdSize);
    const entries = [];
    let p = 0;
    for (let i = 0; i < count; i++) {
      if (cd.readUInt32LE(p) !== 0x02014b50) throw new ZipError('Corrupt ZIP central directory');
      const flags = cd.readUInt16LE(p + 8), method = cd.readUInt16LE(p + 10);
      let csize = cd.readUInt32LE(p + 20), usize = cd.readUInt32LE(p + 24);
      const nlen = cd.readUInt16LE(p + 28), xlen = cd.readUInt16LE(p + 30), clen = cd.readUInt16LE(p + 32);
      const madeBy = cd.readUInt16LE(p + 4) >> 8, ext = cd.readUInt32LE(p + 38);
      let offset = cd.readUInt32LE(p + 42);
      const name = cd.subarray(p + 46, p + 46 + nlen).toString(flags & 0x800 ? 'utf8' : 'latin1');
      // ZIP64 extra field
      let x = p + 46 + nlen; const xend = x + xlen;
      while (x + 4 <= xend) {
        const id = cd.readUInt16LE(x), len = cd.readUInt16LE(x + 2);
        if (id === 0x0001) {
          let q = x + 4;
          if (usize === 0xffffffff) { usize = Number(cd.readBigUInt64LE(q)); q += 8; }
          if (csize === 0xffffffff) { csize = Number(cd.readBigUInt64LE(q)); q += 8; }
          if (offset === 0xffffffff) { offset = Number(cd.readBigUInt64LE(q)); }
        }
        x += 4 + len;
      }
      const symlink = madeBy === 3 && ((ext >>> 16) & 0o170000) === 0o120000;
      entries.push({ name, method, csize, size: usize, offset, encrypted: !!(flags & 1), dir: name.endsWith('/'), symlink });
      p += 46 + nlen + xlen + clen;
    }
    return entries;
  } finally { fs.closeSync(fd); }
}

/**
 * Extract `file` into `dest`. Options: maxBytes (uncompressed total), maxEntries, skip (RegExp of paths to skip),
 * stripRoot (drop a single top-level folder, as in GitHub/GitLab archives).
 * Returns { files, bytes, root }.
 */
async function extract(file, dest, { maxBytes = 8 * 1024 ** 3, maxEntries = 500000, skip = null, stripRoot = 'auto' } = {}) {
  const entries = list(file);
  if (entries.length > maxEntries) throw new ZipError(`Archive has ${entries.length} entries (limit ${maxEntries})`);
  const total = entries.reduce((a, e) => a + e.size, 0);
  if (total > maxBytes) throw new ZipError(`Archive expands to ${(total / 1024 ** 2).toFixed(0)} MB (limit ${(maxBytes / 1024 ** 2).toFixed(0)} MB)`);

  const norm = n => n.replace(/\\/g, '/').replace(/^\.\//, '');
  const names = entries.map(e => norm(e.name)).filter(Boolean);
  let root = '';
  if (stripRoot) {
    const tops = new Set(names.map(n => n.split('/')[0]));
    if (tops.size === 1 && names.some(n => n.includes('/'))) root = [...tops][0] + '/';
  }
  const base = path.resolve(dest);
  fs.mkdirSync(base, { recursive: true });
  const fd = fs.openSync(file, 'r');
  let files = 0, bytes = 0;
  try {
    for (const e of entries) {
      let n = norm(e.name);
      if (root && n.startsWith(root)) n = n.slice(root.length);
      if (!n || e.symlink) continue;
      if (e.encrypted) throw new ZipError(`Encrypted ZIP entries are not supported (${e.name})`);
      if (/^[a-zA-Z]:|^\//.test(n) || n.split('/').includes('..')) throw new ZipError(`Unsafe path in archive: ${e.name}`);
      if (skip && skip.test('/' + n)) continue;
      const target = path.resolve(base, n);
      if (target !== base && !target.startsWith(base + path.sep)) throw new ZipError(`Unsafe path in archive: ${e.name}`);
      if (e.dir) { fs.mkdirSync(target, { recursive: true }); continue; }
      fs.mkdirSync(path.dirname(target), { recursive: true });
      const lh = readAt(fd, e.offset, 30);
      if (lh.readUInt32LE(0) !== 0x04034b50) throw new ZipError(`Corrupt local header for ${e.name}`);
      const start = e.offset + 30 + lh.readUInt16LE(26) + lh.readUInt16LE(28);
      const out = fs.createWriteStream(target);
      if (e.csize === 0) { out.end(); await new Promise(r => out.on('close', r)); files++; continue; }
      const src = fs.createReadStream(file, { start, end: start + e.csize - 1 });
      let written = 0;
      const limiter = new (require('stream').Transform)({
        transform(chunk, _enc, cb) { written += chunk.length; if (written > e.size + 1024) cb(new ZipError(`Entry ${e.name} is larger than declared`)); else cb(null, chunk); },
      });
      if (e.method === 0) await pipeline(src, limiter, out);
      else if (e.method === 8) await pipeline(src, zlib.createInflateRaw(), limiter, out);
      else throw new ZipError(`Unsupported compression method ${e.method} for ${e.name}`);
      files++; bytes += written;
    }
  } finally { fs.closeSync(fd); }
  return { files, bytes, root: root.replace(/\/$/, '') };
}

module.exports = { extract, list, ZipError };
