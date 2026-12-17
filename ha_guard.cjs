'use strict';

// Sub-Store 2.44.52, single writer only. OpenAPI.persistCache() first
// overwrites sub-store.json with writeFileSync, then writes root.json.
// This preload cannot intercept an offline restore or a different writer.
const fs = require('node:fs');
const path = require('node:path');
const {createHash} = require('node:crypto');
const {spawnSync} = require('node:child_process');

const DATABASE = path.resolve(process.env.SUB_STORE_DATA_BASE_PATH || '/var/lib/sub-store', 'sub-store.json');
const MAX_DATABASE = 16 * 1024 * 1024;
const ROUTES = {
  collection: ['external-seven', 'col', 'collections'],
  policy: ['external-seven-shadowrocket-config', 'file', 'files'],
  ads: ['external-seven-shadowrocket-ads', 'file', 'files'],
};
const PLAIN_TOKEN = new Set(['name', 'type', 'token', 'createdAt']);
const TOKEN = /^[A-Za-z0-9_-]{16,128}$/;

function record(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// Keep in sync with ha_payload._tokens and seven_fallback.authorized.
// Evaluate each scope independently, including after a partial revocation.
function shares(data) {
  if ((typeof data !== 'string' && !Buffer.isBuffer(data)) || Buffer.byteLength(data) > MAX_DATABASE) {
    throw new Error('unsupported database');
  }
  const db = JSON.parse(typeof data === 'string' ? data : new TextDecoder('utf-8', {fatal:true}).decode(data));
  if (!record(db)) throw new Error('invalid database');
  const result = {};
  if (!Array.isArray(db.tokens) || !db.tokens.every(record)) return result;
  for (const [scope, [name, type, table]] of Object.entries(ROUTES)) {
    const rows = db.tokens.filter(row => row.name === name && row.type === type);
    const items = db[table];
    if (rows.length === 1 && Object.keys(rows[0]).every(key => PLAIN_TOKEN.has(key)) &&
        typeof rows[0].token === 'string' && TOKEN.test(rows[0].token) &&
        Array.isArray(items) && items.every(record) && items.filter(item => item.name === name).length === 1) {
      result[scope] = rows[0].token;
    }
  }
  return result;
}

function guard(write, {database = DATABASE, execute = spawnSync} = {}) {
  const target = path.resolve(database);
  let stopping = false;
  return function writeFileSync(file, data, options) {
    if (typeof file !== 'string' || path.resolve(file) !== target) {
      return write.apply(this, arguments);
    }
    if (stopping) return; // No retry from a synchronous exit handler.
    try {
      const encoding = typeof options === 'string' ? options : options?.encoding;
      if ((options?.flag ?? 'w') !== 'w' || (encoding && !/^utf-?8$/i.test(encoding))) {
        throw new Error('unsupported database write');
      }
      const stat = fs.lstatSync(target);
      if (!stat.isFile() || stat.size > MAX_DATABASE) throw new Error('invalid database file');
      const original = fs.readFileSync(target);
      const before = shares(original);
      const after = shares(data);
      const deny = {};
      for (const [scope, token] of Object.entries(before)) {
        if (after[scope] !== token) deny[scope] = createHash('sha256').update(token).digest('hex');
      }
      if (Object.keys(deny).length) {
        // The bridge durably denies these exact hashes, never grants access.
        // A lost reply or failed local write must not undo that denial.
        const result = execute('/usr/bin/python3', ['-B', '/opt/argosbx-fleet/current/ha_bridge.py', 'deny'], {
          input: JSON.stringify(deny), stdio: ['pipe', 'ignore', 'ignore'],
          timeout: 15000, killSignal: 'SIGKILL',
        });
        if (result.error || result.signal || result.status !== 0 || !fs.readFileSync(target).equals(original)) {
          throw new Error('revocation not confirmed');
        }
        return write.apply(this, arguments);
      }
    } catch {
      // The app has already mutated its cache. Exit before it can serve that
      // state or catch an exception and later persist the unconfirmed change.
      stopping = true;
      try { fs.writeSync(2, 'Sub-Store HA guard stopped a database write\n'); } catch {}
      return process.exit(75);
    }
    return write.apply(this, arguments);
  };
}

fs.writeFileSync = guard(fs.writeFileSync);
module.exports = guard;
