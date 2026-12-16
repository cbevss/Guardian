// End-to-end encryption between this app and his PC ("guardian-e2e-v1").
// The other half, with the full description, is agent/src/e2e.rs. In short:
// the relay only carries messages, so both ends prove they know the pairing code
// (without sending it), agree on one-time keys, and then encrypt everything with
// AES-256-GCM. The relay, and anyone on the network, sees only scrambled bytes.
(function (root) {
  'use strict';
  const subtle = crypto.subtle, enc = new TextEncoder(), dec = new TextDecoder();
  const VERSION = 1, PBKDF2_ROUNDS = 600000, JSON_KIND = 0, FRAME_KIND = 1;

  const b64 = a => { const u = new Uint8Array(a); let s = ''; for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000)); return btoa(s); };
  const unb64 = t => Uint8Array.from(atob(t), c => c.charCodeAt(0));
  const cat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
  const hmac = async (key, data) => new Uint8Array(await subtle.sign('HMAC', await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']), data));
  // Compares without stopping at the first difference.
  const same = (a, b) => { if (a.length !== b.length) return false; let d = 0; for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i]; return d === 0; };

  /** The pairing code stretched into a key. Slow on purpose, so codes can't be guessed offline. */
  async function psk(code, deviceId) {
    const base = await subtle.importKey('raw', enc.encode(String(code).trim().toUpperCase()), 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', salt: enc.encode('guardian-psk-v1|' + deviceId), iterations: PBKDF2_ROUNDS, hash: 'SHA-256' }, base, 256));
  }

  /** Hash of everything both sides said. role: 'c' = screen viewer, 'p' = inbox. */
  async function transcript(role, deviceId, agentNonce, agentPub, parentNonce, parentPub) {
    return new Uint8Array(await subtle.digest('SHA-256', cat(enc.encode('guardian-e2e-v1\0' + role + deviceId), agentNonce, agentPub, parentNonce, parentPub)));
  }

  async function derive(shared, pskBytes, th) {
    const ikm = await subtle.importKey('raw', cat(shared, pskBytes), 'HKDF', false, ['deriveBits']);
    const okm = new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: th, info: enc.encode('guardian-e2e-v1 keys') }, ikm, 1024));
    const part = i => okm.slice(i * 32, i * 32 + 32);
    return { a2p: part(0), p2a: part(1), confirmParent: part(2), confirmAgent: part(3) };
  }

  const nonce = n => { const v = new Uint8Array(12); new DataView(v.buffer).setBigUint64(4, BigInt(n)); return v; };
  const aes = raw => subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);

  /** An open channel. Counters only go up, so a message can't be replayed or slipped in out of order. */
  class Session {
    constructor(sendKey, recvKey, th) { this.sendKey = sendKey; this.recvKey = recvKey; this.th = th; this.sent = 0; this.seen = 0; this.out = Promise.resolve(); }
    async seal(kind, bytes) {
      const n = ++this.sent;
      return { n, ct: new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv: nonce(n), additionalData: new Uint8Array([kind]) }, this.sendKey, bytes)) };
    }
    async open(kind, n, ct) {
      if (!Number.isSafeInteger(n) || n <= this.seen) throw new Error('replayed or out of order');
      const pt = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: nonce(n), additionalData: new Uint8Array([kind]) }, this.recvKey, ct));
      this.seen = n;
      return pt;
    }
    /** Inbox sockets carry JSON: {"type":"e2e","n":counter,"c":base64}. */
    async sealJson(obj) { const { n, ct } = await this.seal(JSON_KIND, enc.encode(JSON.stringify(obj))); return { type: 'e2e', n, c: b64(ct) }; }
    async openJson(m) { return JSON.parse(dec.decode(await this.open(JSON_KIND, m.n, unb64(m.c)))); }
    /** The viewer socket carries bytes: [kind][counter, 8 bytes][ciphertext]. */
    async sealBin(kind, bytes) {
      const { n, ct } = await this.seal(kind, bytes);
      const out = new Uint8Array(9 + ct.length); out[0] = kind; new DataView(out.buffer).setBigUint64(1, BigInt(n)); out.set(ct, 9);
      return out;
    }
    async openBin(buf) {
      const u = new Uint8Array(buf);
      if (u.length < 25) throw new Error('too short');
      const n = Number(new DataView(u.buffer, u.byteOffset).getBigUint64(1));
      return { kind: u[0], data: await this.open(u[0], n, u.subarray(9)) };
    }
    /** Queue work so messages are encrypted and sent in the order they were asked for. */
    send(fn) { this.out = this.out.then(fn).catch(() => {}); return this.out; }
  }

  /**
   * Answers his PC's e2e_hello. Returns the message to send back, and `finish(ready)`
   * which checks his PC's reply and gives the open Session (or throws if that wasn't his PC).
   */
  async function respond(role, deviceId, pskBytes, hello) {
    if (hello.v !== VERSION) throw new Error('version');
    const agentNonce = unb64(hello.nonce), agentPub = unb64(hello.pub);
    if (agentNonce.length !== 32 || agentPub.length !== 65) throw new Error('bad hello');
    const mine = await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const myPub = new Uint8Array(await subtle.exportKey('raw', mine.publicKey));
    const myNonce = crypto.getRandomValues(new Uint8Array(32));
    const theirs = await subtle.importKey('raw', agentPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []); // rejects points not on the curve
    const shared = new Uint8Array(await subtle.deriveBits({ name: 'ECDH', public: theirs }, mine.privateKey, 256));
    const th = await transcript(role, deviceId, agentNonce, agentPub, myNonce, myPub);
    const k = await derive(shared, pskBytes, th);
    return {
      msg: { type: 'e2e_auth', v: VERSION, nonce: b64(myNonce), pub: b64(myPub), tag: b64(await hmac(k.confirmParent, th)) },
      async finish(ready) {
        if (!same(unb64(String(ready.tag || '')), await hmac(k.confirmAgent, th))) throw new Error('not his PC');
        return new Session(await aes(k.p2a), await aes(k.a2p), th);
      },
    };
  }

  // ---------- this app's own device key ----------
  // Made once and kept where it can be used but never read out (non-extractable, in IndexedDB).
  // His PC remembers the public half, so nobody else can sign in as this app, even knowing its ID.
  function idb(mode, fn) {
    return new Promise((resolve, reject) => {
      const open = indexedDB.open('guardian', 1);
      open.onupgradeneeded = () => open.result.createObjectStore('keys');
      open.onerror = () => reject(open.error);
      open.onsuccess = () => {
        const tx = open.result.transaction('keys', mode), req = fn(tx.objectStore('keys'));
        tx.oncomplete = () => { open.result.close(); resolve(req.result); };
        tx.onerror = tx.onabort = () => { open.result.close(); reject(tx.error); };
      };
    });
  }
  let devicePromise = null;
  function deviceKey() {
    return devicePromise || (devicePromise = (async () => {
      let pair = await idb('readonly', s => s.get('device'));
      if (!pair) {
        pair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
        await idb('readwrite', s => s.put(pair, 'device'));
      }
      return pair;
    })().catch(e => { devicePromise = null; throw e; }));
  }
  /** Signs this session with the device key: { key, sig } to go in the auth message. */
  async function deviceProof(th, pair) {
    pair = pair || await deviceKey();
    const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, cat(enc.encode('guardian-device-v1'), th));
    return { key: b64(await subtle.exportKey('raw', pair.publicKey)), sig: b64(sig) };
  }
  /** Forget the device key (used when his PC says this app's ID belongs to a different key). */
  async function resetDevice() { devicePromise = null; await idb('readwrite', s => s.delete('device')); }

  const api = { VERSION, JSON_KIND, FRAME_KIND, psk, respond, deviceKey, deviceProof, resetDevice, Session, _test: { transcript, derive, hmac, aes, b64, unb64 } };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.GuardianE2E = api;
})(typeof self !== 'undefined' ? self : globalThis);
