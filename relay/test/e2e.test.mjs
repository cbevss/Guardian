// Tests for the parent app's end-to-end encryption (e2e.js).
//
//   node relay/test/e2e.test.mjs
//
// Part 1 always runs: fixed numbers that agent/src/e2e.rs checks too, so the app and
// his PC can't drift apart without a test failing on one side.
//
// Part 2 runs when GUARDIAN_TEST_RELAY is set (e.g. ws://127.0.0.1:18080) and talks to a
// real relay with the real agent behind it (see `live_agent_for_the_parent_app_test` in
// agent/src/main.rs): pairing, approval, impersonation, tampering, and what the relay sees.
import { createRequire } from 'node:module';
import assert from 'node:assert/strict';
const E = createRequire(import.meta.url)('../web/e2e.js');
const t = E._test, enc = new TextEncoder(), dec = new TextDecoder();
const hex = u => [...u].map(b => b.toString(16).padStart(2, '0')).join('');
const fill = (n, v) => new Uint8Array(n).fill(v);
let passed = 0;
const ok = name => { passed++; console.log('  ok  ' + name); };

// ---------- part 1: the same numbers as agent/src/e2e.rs ----------
{
  const key = await E.psk(' abcdefgh2345 ', '123456789');
  assert.equal(hex(key), '8b7b04e62d4bfcac782a3df7d17f90a0aa2cff9502ed2c58498b0013214a86c6');
  const th = await t.transcript('p', '123456789', fill(32, 1), fill(65, 2), fill(32, 3), fill(65, 4));
  assert.equal(hex(th), '6ee9405447c796795ca799fe7b979758b02e3d44784e029dc1398de8fe4fd7b5');
  const k = await t.derive(fill(32, 5), key, th);
  assert.equal(hex(k.a2p), '023634f66ddb9d14bfd16bfcaebb88e18e2d5bcb16d8cb944f9ad1e975e319b3');
  assert.equal(hex(k.p2a), 'd1526e38ed7c56b93a7acb268b52366deafc4a855f00ef5212c1fac13675ca5a');
  assert.equal(hex(await t.hmac(k.confirmParent, th)), '32d6193c2d2690275a17fb27e966ed40009c7331f20ca66179e67ac99b1eb237');
  assert.equal(hex(await t.hmac(k.confirmAgent, th)), 'c13a77a7347d661b3360fb354b677d246b05935c300c2841ec37a1635b67f097');
  const s = new E.Session(await t.aes(k.a2p), await t.aes(k.a2p), th);
  const rec = await s.sealBin(E.JSON_KIND, enc.encode('{"type":"hi"}'));
  assert.equal(hex(rec), '000000000000000001c521269fa47b1100a8f9fcbd80a113315c84b7101b325bd14f8bab721b');
  ok('matches his PC (agent/src/e2e.rs) number for number');

  assert.equal(dec.decode((await s.openBin(rec)).data), '{"type":"hi"}');
  await assert.rejects(s.openBin(rec), 'a replay');
  const second = await s.sealBin(E.JSON_KIND, enc.encode('{}'));
  const bent = second.slice(); bent[12] ^= 1;
  await assert.rejects(s.openBin(bent), 'a changed message');
  const asFrame = second.slice(); asFrame[0] = E.FRAME_KIND;
  await assert.rejects(s.openBin(asFrame), 'a message passed off as a screen frame');
  assert.equal(dec.decode((await s.openBin(second)).data), '{}');
  ok('replayed, changed and relabelled messages are refused');
}

// ---------- part 2: against the real relay and agent ----------
const RELAY = process.env.GUARDIAN_TEST_RELAY;
if (RELAY) {
  const ID = '123456789', CODE = 'ABCDEFGH2345';
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const newDevice = async () => ({
    id: hex(crypto.getRandomValues(new Uint8Array(16))),
    pair: await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']),
  });

  /** A parent app's socket. Everything the relay hands over is recorded in `wire` exactly as it arrived. */
  async function connect(role, code = CODE) {
    const ws = new WebSocket(`${RELAY}/ws/${role === 'c' ? 'controller' : 'parent'}?id=${ID}`);
    ws.binaryType = 'arraybuffer';
    const c = { ws, wire: [], inbox: [], frames: [], sess: null, waiters: [] };
    let chain = Promise.resolve(), hs = null;
    const got = m => { c.inbox.push(m); c.waiters = c.waiters.filter(w => !w(m)); };
    ws.onmessage = ev => { chain = chain.then(async () => {
      if (typeof ev.data !== 'string') {
        c.wire.push(new Uint8Array(ev.data));
        if (!c.sess) return;
        const r = await c.sess.openBin(ev.data);
        return r.kind === E.FRAME_KIND ? c.frames.push(r.data) : got(JSON.parse(dec.decode(r.data)));
      }
      c.wire.push(ev.data);
      const m = JSON.parse(ev.data);
      if (m.type === 'e2e_hello') { hs = await E.respond(role, ID, await E.psk(code, ID), m); c.th = null; ws.send(JSON.stringify(hs.msg)); return; }
      if (m.type === 'e2e_ready') { c.sess = await hs.finish(m); return got({ type: '_open' }); }
      if (m.type === 'e2e') return got(await c.sess.openJson(m));
      got({ ...m, _clear: true });
    }).catch(e => got({ type: '_error', error: String(e) })); };
    c.send = async obj => ws.send(role === 'c' ? await c.sess.sealBin(E.JSON_KIND, enc.encode(JSON.stringify(obj))) : JSON.stringify(await c.sess.sealJson(obj)));
    c.next = (type, ms = 8000) => new Promise((resolve, reject) => {
      const had = c.inbox.find(m => m.type === type && !m._used);
      if (had) { had._used = true; return resolve(had); }
      const timer = setTimeout(() => reject(new Error(`no "${type}" within ${ms} ms; got ${JSON.stringify(c.inbox.map(m => m.type))}`)), ms);
      c.waiters.push(m => { if (m.type !== type) return false; m._used = true; clearTimeout(timer); resolve(m); return true; });
    });
    c.auth = async dev => c.send({ type: 'auth', parent_id: dev.id, name: dev.name || 'Test', email: '', ...await E.deviceProof(c.sess.th, dev.pair) });
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = () => rej(new Error('cannot reach ' + RELAY)); });
    return c;
  }
  /** True if anything the relay carried on this socket after the handshake was readable. */
  const leaked = c => c.wire.some(w => typeof w === 'string'
    ? !['e2e_hello', 'e2e_ready', 'e2e', 'e2e_error', 'auth_failed', 'agent_left', 'busy'].includes(JSON.parse(w).type) || /policy|monitors|entries|parent_id/.test(w)
    : false);

  // Wait for the agent to be on the relay.
  let mum, mumDev = { ...await newDevice(), name: 'Mum' };
  for (let i = 0; ; i++) {
    mum = await connect('p');
    try { await mum.next('_open', 1500); break; } catch (e) { mum.ws.close(); if (i > 40) throw new Error('the agent never appeared on the relay'); await sleep(500); }
  }
  await mum.auth(mumDev);
  const hello = await mum.next('parent_hello');
  assert.equal(hello.you, mumDev.id);
  assert.ok(hello.policy && Array.isArray(hello.parents));
  ok('first parent app pairs over an encrypted channel');

  await mum.send({ type: 'list_dir', path: '' });
  assert.ok(Array.isArray((await mum.next('dir')).listing.entries));
  ok('commands and answers travel encrypted both ways');

  const wrong = await connect('p', 'ABCDEFGH2346');
  const failed = await wrong.next('auth_failed');
  assert.equal(failed.reason, 'wrong_code'); assert.equal(wrong.sess, null);
  wrong.ws.close();
  ok('a wrong pairing code is refused (and no channel opens)');

  // Things a relay, or anyone on the network, could try without the pairing code.
  const outsider = await connect('p', 'ZZZZZZZZZZZZ'); await outsider.next('auth_failed');
  const before = outsider.inbox.length;
  outsider.ws.send(JSON.stringify({ type: 'auth', code: CODE, parent_id: mumDev.id, name: 'x' })); // how old apps signed in
  outsider.ws.send(JSON.stringify({ type: 'list_dir', path: '' }));
  outsider.ws.send(JSON.stringify({ type: 'approve_parent', id: 'x' }));
  outsider.ws.send(JSON.stringify({ type: 'e2e', n: 1, c: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA' }));
  await sleep(700);
  assert.equal(outsider.inbox.length, before, 'plain or made-up messages get no answer');
  outsider.ws.close();
  ok('orders sent in the clear are ignored');

  const dad = await connect('p'), dadDev = { ...await newDevice(), name: 'Dad' };
  await dad.next('_open'); await dad.auth(dadDev);
  await dad.next('auth_pending');
  const ask = await mum.next('parent_request');
  assert.equal(ask.id, dadDev.id);
  await dad.send({ type: 'list_dir', path: '' });           // not approved yet: must get nothing
  await sleep(400); assert.ok(!dad.inbox.some(m => m.type === 'dir'));
  await mum.send({ type: 'approve_parent', id: dadDev.id });
  assert.equal((await dad.next('parent_hello')).you, dadDev.id);
  ok('a second parent app waits until an approved one lets it in');

  const thief = await connect('p'); await thief.next('_open');
  await thief.auth({ id: mumDev.id, pair: (await newDevice()).pair });     // Mum's ID, someone else's key
  assert.equal((await thief.next('auth_failed')).reason, 'device_changed');
  await thief.send({ type: 'list_dir', path: '' });
  await sleep(400); assert.ok(!thief.inbox.some(m => m.type === 'dir'));
  thief.ws.close();
  ok("knowing the pairing code and a parent's ID isn't enough to be that parent");

  // A relay replaying one of Dad's own encrypted messages.
  const again = JSON.stringify(await dad.sess.sealJson({ type: 'list_dir', path: '' }));
  dad.ws.send(again); await dad.next('dir');
  dad.ws.send(again);
  await dad.next('e2e_error');
  ok('a replayed message closes the channel instead of running twice');
  dad.ws.close();

  const view = await connect('c'); await view.next('_open'); await view.auth(mumDev);
  const vh = await view.next('hello');
  assert.ok(Array.isArray(vh.monitors));
  if (vh.monitors.length) {
    for (let i = 0; i < 80 && !view.frames.length; i++) await sleep(100);
    assert.ok(view.frames.length, 'screen frames arrive');
    const f = view.frames[0];
    assert.ok(f[1] === 0xff && f[2] === 0xd8, 'and decrypt to JPEG pictures');
    const onWire = view.wire.filter(w => typeof w !== 'string');
    assert.ok(onWire.every(w => !(w[10] === 0xff && w[11] === 0xd8)), 'but are not pictures on the wire');
    ok('the screen is streamed encrypted');
  } else ok('the viewer opens an encrypted channel (no screen on this machine to stream)');
  view.ws.close();

  for (const c of [mum, dad, view, thief]) assert.ok(!leaked(c), 'nothing readable crossed the relay');
  ok('the relay saw only handshakes and scrambled bytes');
  mum.ws.close();
} else console.log('  (set GUARDIAN_TEST_RELAY to also test against a real relay and agent)');

console.log(`${passed} checks passed`);
process.exit(0);
