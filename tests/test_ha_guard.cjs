'use strict';

const assert = require('node:assert/strict');
const {spawnSync} = require('node:child_process');
const {createHash} = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const guardPath = require.resolve('../ha_guard.cjs');
const guard = require(guardPath);

const tokens = {collection:'c'.repeat(16), policy:'_P-9'.repeat(32), ads:'a'.repeat(32)};
const sha = text => createHash('sha256').update(text).digest('hex');
const hashes = Object.fromEntries(Object.entries(tokens).map(([key, token]) => [key, sha(token)]));
function initial() {
  return {
    collections: [{name:'external-seven'}],
    files: [{name:'external-seven-shadowrocket-config'}, {name:'external-seven-shadowrocket-ads'}],
    tokens: [
      {name:'external-seven', type:'col', token:tokens.collection, createdAt:123},
      {name:'external-seven-shadowrocket-config', type:'file', token:tokens.policy},
      {name:'external-seven-shadowrocket-ads', type:'file', token:tokens.ads},
      {name:'elsewhere', type:'file', token:'unrelated-secret'},
    ],
    private: 'private-data',
  };
}

function fixture(t) {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'fleet-ha-guard-')));
  t.after(() => fs.rmSync(dir, {recursive:true, force:true}));
  const database = path.join(dir, 'sub-store.json');
  const root = path.join(dir, 'root.json');
  fs.writeFileSync(database, JSON.stringify(initial()));
  fs.writeFileSync(root, '{}');
  const read = () => JSON.parse(fs.readFileSync(database, 'utf8'));
  const calls = [];
  function execute(command, args, options) {
    calls.push({command, args, options, before:read()});
    return {status:0};
  }
  const write = guard(fs.writeFileSync, {database, execute});
  return {dir, database, root, read, calls, execute, write};
}

test('other files, unrelated edits and timestamp changes preserve native arguments without any bridge call', t => {
  const {database, root, execute, calls} = fixture(t);
  const saved = [];
  const write = guard(function (...args) { saved.push(args); return 23; }, {database, execute});
  const proposed = initial();
  proposed.tokens[0].createdAt++;
  proposed.tokens.pop();
  proposed.tokens.reverse();
  proposed.files[1].content = 'updated';
  proposed.collections[0].subscriptions = ['us'];
  const options = {flag:'w'};
  const callback = () => assert.fail('sync write ignores callbacks');
  const args = [database, JSON.stringify(proposed, null, 2), options, callback];
  assert.equal(write(...args), 23);
  assert.equal(write(root, 'not-json'), 23);
  assert.equal(write(database + '.backup', 'not-json'), 23);
  assert.deepEqual(saved, [args, [root, 'not-json'], [database + '.backup', 'not-json']]);
  assert.deepEqual(calls, []);
});

for (const [what, change, scopes] of [
  ['token deletion', db => db.tokens.shift(), ['collection']],
  ['token replacement', db => db.tokens[1].token = 'new'.repeat(10), ['policy']],
  ['type change', db => db.tokens[2].type = 'sub', ['ads']],
  ['object deletion', db => db.files.pop(), ['ads']],
  ['object rename', db => db.collections[0].name = 'other', ['collection']],
  ['object duplication', db => db.files.push(db.files[0]), ['policy']],
  ['duplicate share', db => db.tokens.push({...db.tokens[0], token:'z'.repeat(16)}), ['collection']],
  ['expiry', db => db.tokens[2].expiredAt = 0, ['ads']],
  ['limit', db => db.tokens[0].count = 100, ['collection']],
  ['unknown constraint', db => db.tokens[1].extra = null, ['policy']],
  ['mixed changes', db => { db.tokens.shift(); db.files.pop(); }, ['collection', 'ads']],
  ['files table deletion', db => delete db.files, ['policy', 'ads']],
  ['database replacement', db => delete db.tokens, ['collection', 'policy', 'ads']],
]) {
  test(what + ' denies only eligible prior hashes in one call before persistence', t => {
    const {database, read, calls, write} = fixture(t);
    const next = initial();
    change(next);
    write(database, JSON.stringify(next), {flag:'w'});
    assert.equal(calls.length, 1);
    const [{command, args, options, before}] = calls;
    assert.deepEqual(before, initial());
    assert.equal(command, '/usr/bin/python3');
    assert.deepEqual(args, ['-B', '/opt/argosbx-fleet/current/ha_bridge.py', 'deny']);
    assert.deepEqual(JSON.parse(options.input), Object.fromEntries(scopes.map(key => [key, hashes[key]])));
    assert.deepEqual(options.stdio, ['pipe', 'ignore', 'ignore']);
    assert.ok(options.timeout > 0);
    assert.equal(options.killSignal, 'SIGKILL');
    assert.deepEqual(read(), next);
  });
}

test('no grants on restore, each subsequent rotation denies the current hash', t => {
  const {database, calls, write} = fixture(t);
  const next = initial();
  const replace = () => write(database, Buffer.from(JSON.stringify(next)));
  next.tokens[0].token = 'r'.repeat(32);
  replace();
  next.tokens[0].token = tokens.collection;
  replace();
  next.files = [];
  replace();
  next.tokens[1].token = 's'.repeat(32);
  replace();
  next.files = initial().files;
  replace();
  next.tokens = [];
  replace();
  assert.deepEqual(calls.map(({options}) => JSON.parse(options.input)), [
    {collection:hashes.collection}, {collection:sha('r'.repeat(32))},
    {policy:hashes.policy, ads:hashes.ads}, {...hashes, policy:sha('s'.repeat(32))},
  ]);
  for (const {args} of calls) assert.equal(args.at(-1), 'deny');
});

// Exercise the real NODE_OPTIONS preload, using a child-local bridge double.
// Reproduce OpenAPI.persistCache's path, flags, extra callback and write order.
function runPreload(t, scenario) {
  const {dir, database, root} = fixture(t);
  const stub = path.join(dir, 'bridge.cjs');
  fs.writeFileSync(stub, `
    const fs = require('fs');
    require('node:child_process').spawnSync = (cmd, args, options) => {
      fs.appendFileSync('received', options.input + '\\n');
      switch (process.env.SCENARIO) {
        case 'error': throw new Error('private-data');
        case 'nonzero': return {status: 1};
        case 'timeout': return {status: 0, error: new Error('private-data')};
        case 'signal': return {status: null, signal: 'SIGKILL'};
        case 'unknown': return {};
        case 'race': fs.renameSync('concurrent', 'sub-store.json'); break;
      }
      return {status: 0};
    };
  `);
  if (scenario === 'corrupt') fs.writeFileSync(database, 'private-data');
  if (scenario === 'missing') fs.unlinkSync(database);
  if (scenario === 'race') fs.writeFileSync(path.join(dir, 'concurrent'), '{"other":1}');
  const result = spawnSync(process.execPath, ['-e', `
    const fs = require('fs');
    const scenario = process.env.SCENARIO;
    const data = ${JSON.stringify(initial())};
    data.tokens.shift();
    process.on('exit', code => {
      if (code === 75) fs.writeFileSync('./sub-store.json', '{}');
    });
    try {
      fs.writeFileSync('./sub-store.json', scenario === 'invalid' ? 'private-data' : JSON.stringify(data, null, 2),
                       {flag:scenario === 'append' ? 'a' : 'w'}, e => console.log(e));
      fs.writeFileSync('./root.json', '{"saved":true}', {flag:'w'}, e => console.log(e));
    } catch { process.exit(42); }
  `], {
    cwd:dir, encoding:'utf8', timeout:10000,
    env: {
      SCENARIO:scenario, SUB_STORE_DATA_BASE_PATH:dir,
      NODE_OPTIONS:`--dns-result-order=ipv4first --require="${stub}" --require="${guardPath}"`,
    },
  });
  const receipt = path.join(dir, 'received');
  return {result, db:fs.existsSync(database) ? fs.readFileSync(database, 'utf8') : null,
          root:JSON.parse(fs.readFileSync(root)), received:fs.existsSync(receipt) ? fs.readFileSync(receipt, 'utf8') : ''};
}

test('--require permits primary and root writes after a positive receipt', t => {
  const {result, db, root, received} = runPreload(t, 'ok');
  assert.equal(result.status, 0, result.stderr);
  const expected = initial();
  expected.tokens.shift();
  assert.deepEqual(JSON.parse(db), expected);
  assert.deepEqual(root, {saved:true});
  assert.deepEqual(JSON.parse(received), {collection:hashes.collection});
});

for (const scenario of ['nonzero', 'timeout', 'signal', 'error', 'unknown', 'race', 'corrupt', 'missing', 'invalid', 'append']) {
  test('--require exits before either write on ' + scenario, t => {
    const {result, db, root, received} = runPreload(t, scenario);
    assert.equal(result.status, 75, result.stderr);
    assert.equal(result.stdout, '');
    assert.equal(result.stderr, 'Sub-Store HA guard stopped a database write\n');
    const original = {missing:null, corrupt:'private-data', race:'{"other":1}'};
    assert.equal(db, scenario in original ? original[scenario] : JSON.stringify(initial()));
    assert.deepEqual(root, {});
    if (['corrupt', 'missing', 'invalid', 'append'].includes(scenario)) assert.equal(received, '');
    else assert.deepEqual(JSON.parse(received), {collection:hashes.collection});
  });
}
