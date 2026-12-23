'use strict';
// A software passkey authenticator, working the way the Bitwarden extension's
// does: the page's WebAuthn request is answered here, with a key that lives in
// the vault, and the site receives a normal credential. The browser's own
// passkey machinery refuses any tab that is not visibly on screen, so it
// cannot serve a background tab.
//
// KeePassXC's passkeys work the same way, but its tool cannot store new ones.
// Then none is made: an account must never depend on a key that is lost.
//
// It runs in a process of its own for one passkey call. Keys arrive over its
// private pipe and go back over it, and are never part of anything an MCP
// client can read.
const crypto = require('node:crypto');

// Bitwarden's authenticator id. A passkey made here is stored in Bitwarden and
// later used by Bitwarden's own apps, so sites should see the same provider.
const AAGUID = Buffer.from('d548826e79b4db40a3d811116f7e8349', 'hex');
const FLAG = { present: 0x01, verified: 0x04, backupEligible: 0x08, backedUp: 0x10, attested: 0x40 };
const b64url = (buffer) => Buffer.from(buffer).toString('base64url');
const unb64url = (text) => Buffer.from(String(text), 'base64url');
const sha256 = (data) => crypto.createHash('sha256').update(data).digest();

class Refusal extends Error {
  constructor(name, message) {
    super(message);
    this.domName = name;
  }
}
const refuse = (name, message) => {
  throw new Refusal(name, message);
};

// Minimal CBOR: unsigned and negative integers, byte and text strings, maps.
function head(major, value) {
  if (value < 24) return Buffer.from([(major << 5) | value]);
  if (value < 256) return Buffer.from([(major << 5) | 24, value]);
  const out = Buffer.alloc(3);
  out[0] = (major << 5) | 25;
  out.writeUInt16BE(value, 1);
  return out;
}
function cbor(value) {
  if (typeof value === 'number') return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  if (typeof value === 'string') {
    const text = Buffer.from(value, 'utf8');
    return Buffer.concat([head(3, text.length), text]);
  }
  if (value instanceof Map) {
    const parts = [head(5, value.size)];
    for (const [key, item] of value) parts.push(cbor(key), cbor(item));
    return Buffer.concat(parts);
  }
  throw Error('unsupported');
}

// The site a page may ask for: its own host or a parent domain of it.
function relyingParty(requested, origin) {
  const url = new URL(origin);
  const host = url.hostname.toLowerCase();
  const local = host === 'localhost';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local))
    refuse('SecurityError', 'The operation is insecure.');
  const id = requested === undefined || requested === null ? host : String(requested).toLowerCase();
  const related = id === host || host.endsWith('.' + id);
  const registrable = local
    ? id === 'localhost'
    : /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(id) && !/^\d+(\.\d+){3}$/.test(id);
  if (!related || !registrable)
    refuse(
      'SecurityError',
      'The relying party ID is not a registrable domain suffix of, nor equal to the current domain.',
    );
  return id;
}

function clientData(type, challenge, origin) {
  // Member order is fixed by the WebAuthn specification.
  return Buffer.from(
    JSON.stringify({ type, challenge: b64url(unb64url(challenge)), origin, crossOrigin: false }),
    'utf8',
  );
}

function authenticatorData(rpId, flags, counter, attested) {
  const count = Buffer.alloc(4);
  count.writeUInt32BE(counter >>> 0);
  return Buffer.concat([
    sha256(Buffer.from(rpId, 'utf8')),
    Buffer.from([flags]),
    count,
    attested || Buffer.alloc(0),
  ]);
}

class Authenticator {
  constructor() {
    this.clear();
  }

  clear() {
    this.armed = false;
    this.keeps = false;
    this.held = [];
  }

  // Passkeys from the vault, in the supervisor's exchange format. They take
  // the place of the ones loaded before (a second call names one account, and
  // only that one may then sign in); what this lease created itself stays.
  // `keeps`: whether a passkey the site creates can be stored.
  arm(credentials, keeps = true) {
    this.armed = true;
    this.keeps = keeps;
    const wanted = credentials || [];
    const ids = new Set(wanted.map((c) => c.credentialId));
    this.held = this.held.filter((c) => c.created || ids.has(c.credentialId));
    for (const one of wanted)
      if (!this.held.some((c) => c.credentialId === one.credentialId)) this.held.push({ ...one });
  }

  // Everything held, for the supervisor to store what is new or changed.
  read() {
    return this.held.map((c) => ({ ...c }));
  }

  usable(rpId) {
    return this.held.filter((c) => c.rpId === rpId);
  }

  create(options, origin) {
    if (!this.armed || !this.keeps) refuse('NotAllowedError', 'The operation either timed out or was not allowed.');
    const rpId = relyingParty(options.rp && options.rp.id, origin);
    const user = options.user || {};
    const handle = unb64url(user.id || '');
    if (!options.challenge || handle.length < 1 || handle.length > 64 || typeof user.name !== 'string')
      refuse('TypeError', 'Required member is undefined.');
    const algorithms = (options.pubKeyCredParams || []).filter((p) => p && p.type === 'public-key');
    if (!algorithms.some((p) => Number(p.alg) === -7))
      refuse('NotSupportedError', 'None of the requested algorithms are supported.');
    const excluded = new Set((options.excludeCredentials || []).map((c) => b64url(unb64url(c.id))));
    if (this.usable(rpId).some((c) => excluded.has(b64url(Buffer.from(c.credentialId, 'base64')))))
      refuse(
        'InvalidStateError',
        'The user attempted to register an authenticator that contains one of the credentials already registered with the relying party.',
      );

    const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const jwk = pair.publicKey.export({ format: 'jwk' });
    const id = crypto.randomBytes(16);
    id[6] = (id[6] & 0x0f) | 0x40; // a version 4 UUID, the form Bitwarden stores
    id[8] = (id[8] & 0x3f) | 0x80;
    const cose = cbor(
      new Map([
        [1, 2],
        [3, -7],
        [-1, 1],
        [-2, unb64url(jwk.x)],
        [-3, unb64url(jwk.y)],
      ]),
    );
    const length = Buffer.alloc(2);
    length.writeUInt16BE(id.length);
    const flags = FLAG.present | FLAG.verified | FLAG.backupEligible | FLAG.backedUp | FLAG.attested;
    const data = authenticatorData(rpId, flags, 0, Buffer.concat([AAGUID, length, id, cose]));
    const attestation = cbor(
      new Map([
        ['fmt', 'none'],
        ['attStmt', new Map()],
        ['authData', data],
      ]),
    );
    this.held.push({
      credentialId: id.toString('base64'),
      isResidentCredential: true,
      rpId,
      rpName: typeof (options.rp && options.rp.name) === 'string' ? options.rp.name.slice(0, 200) : rpId,
      privateKey: pair.privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      userHandle: handle.toString('base64'),
      userName: user.name.slice(0, 200),
      userDisplayName: typeof user.displayName === 'string' ? user.displayName.slice(0, 200) : '',
      signCount: 0,
      created: true,
    });
    return {
      id: b64url(id),
      clientDataJSON: b64url(clientData('webauthn.create', options.challenge, origin)),
      attestationObject: b64url(attestation),
      authenticatorData: b64url(data),
      publicKey: b64url(pair.publicKey.export({ type: 'spki', format: 'der' })),
      publicKeyAlgorithm: -7,
      transports: ['internal', 'hybrid'],
      extensions: options.extensions && options.extensions.credProps ? { credProps: { rk: true } } : {},
    };
  }

  get(options, origin) {
    if (!this.armed) refuse('NotAllowedError', 'The operation either timed out or was not allowed.');
    const rpId = relyingParty(options.rpId, origin);
    if (!options.challenge) refuse('TypeError', 'Required member is undefined.');
    let candidates = this.usable(rpId);
    const allowed = (options.allowCredentials || []).map((c) => b64url(unb64url(c.id)));
    if (allowed.length)
      candidates = candidates.filter((c) => allowed.includes(b64url(Buffer.from(c.credentialId, 'base64'))));
    else candidates = candidates.filter((c) => c.isResidentCredential);
    if (!candidates.length) refuse('NotAllowedError', 'The operation either timed out or was not allowed.');
    const chosen = candidates[candidates.length - 1];
    // Bitwarden's rule: a counter of zero stays zero ("no counter"), so its own
    // apps and this authenticator never disagree; otherwise it counts up.
    if (chosen.signCount > 0) chosen.signCount += 1;
    const flags = FLAG.present | FLAG.verified | FLAG.backupEligible | FLAG.backedUp;
    const data = authenticatorData(rpId, flags, chosen.signCount);
    const client = clientData('webauthn.get', options.challenge, origin);
    const key = crypto.createPrivateKey({
      key: Buffer.from(chosen.privateKey, 'base64'),
      format: 'der',
      type: 'pkcs8',
    });
    const signature = crypto.sign('sha256', Buffer.concat([data, sha256(client)]), {
      key,
      dsaEncoding: 'der',
    });
    return {
      id: b64url(Buffer.from(chosen.credentialId, 'base64')),
      clientDataJSON: b64url(client),
      authenticatorData: b64url(data),
      signature: b64url(signature),
      userHandle: chosen.userHandle ? b64url(Buffer.from(chosen.userHandle, 'base64')) : null,
      extensions: {},
    };
  }

  // One request from the page. The origin comes from the browser, never from
  // the page's own message. Only a top-level document may ask.
  answer(request, origin, topLevel) {
    try {
      if (!topLevel) refuse('NotAllowedError', 'The operation either timed out or was not allowed.');
      if (!request || typeof request !== 'object' || !request.options)
        refuse('TypeError', 'Invalid request.');
      if (request.kind === 'create') return { ok: this.create(request.options, origin) };
      if (request.kind === 'get') return { ok: this.get(request.options, origin) };
      return refuse('TypeError', 'Invalid request.');
    } catch (error) {
      if (error instanceof Refusal) return { error: error.domName, message: error.message };
      return { error: 'NotAllowedError', message: 'The operation either timed out or was not allowed.' };
    }
  }
}

module.exports = { Authenticator };

// One request per line: {op: arm|answer|read, ...}.
if (require.main === module) {
  const authenticator = new Authenticator();
  const lines = require('node:readline').createInterface({ input: process.stdin });
  lines.on('line', (line) => {
    const q = JSON.parse(line);
    let reply = {};
    if (q.op === 'arm') authenticator.arm(q.credentials, q.keeps === true);
    else if (q.op === 'answer') reply = authenticator.answer(q.request, q.origin, true);
    reply.credentials = authenticator.read();
    process.stdout.write(JSON.stringify(reply) + '\n');
  });
}
