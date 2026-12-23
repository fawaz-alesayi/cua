'use strict';
// Offline checks of the software authenticator against what a relying party verifies.
const assert = require('node:assert');
const crypto = require('node:crypto');
const path = require('node:path');
const { Authenticator } = require(path.join(__dirname, '..', 'authenticator.cjs'));
const sha = (b) => crypto.createHash('sha256').update(b).digest();
const u = (t) => Buffer.from(t, 'base64url');
const origin = 'https://login.example.org';
const challenge = () => crypto.randomBytes(32).toString('base64url');
const create = (a, extra = {}) =>
  a.answer(
    {
      kind: 'create',
      options: {
        challenge: challenge(),
        rp: { id: 'example.org', name: 'Example' },
        user: {
          id: Buffer.from('user-1').toString('base64url'),
          name: 'person@example.org',
          displayName: 'Person',
        },
        pubKeyCredParams: [
          { type: 'public-key', alg: -257 },
          { type: 'public-key', alg: -7 },
        ],
        ...extra,
      },
    },
    origin,
    true,
  );

const a = new Authenticator();
assert.strictEqual(create(a).error, 'NotAllowedError', 'nothing happens before the supervisor arms it');
a.arm([]);
const made = create(a).ok;
const auth = u(made.authenticatorData);
assert.deepStrictEqual(auth.subarray(0, 32), sha(Buffer.from('example.org')));
assert.strictEqual(auth[32], 0x5d, 'present, verified, backup eligible, backed up, attested');
assert.strictEqual(auth.readUInt32BE(33), 0);
assert.strictEqual(auth.subarray(37, 53).toString('hex'), 'd548826e79b4db40a3d811116f7e8349');
assert.strictEqual(auth.readUInt16BE(53), 16);
assert.deepStrictEqual(auth.subarray(55, 71), u(made.id));
const cose = auth.subarray(71);
assert.strictEqual(cose.subarray(0, 10).toString('hex'), 'a50102032620012158' + '20', 'ES256 P-256 COSE key');
const client = JSON.parse(u(made.clientDataJSON));
assert.deepStrictEqual(Object.keys(client), ['type', 'challenge', 'origin', 'crossOrigin']);
assert.strictEqual(client.type, 'webauthn.create');
assert.strictEqual(client.origin, origin);
const att = u(made.attestationObject);
assert.strictEqual(att.subarray(0, 9).toString('latin1'), '\xa3cfmtdnon'.slice(0, 9));
assert.ok(att.includes(auth));
// The COSE key and the SPKI key are the same point.
const jwk = crypto
  .createPublicKey({ key: u(made.publicKey), format: 'der', type: 'spki' })
  .export({ format: 'jwk' });
assert.deepStrictEqual(cose.subarray(10, 42), u(jwk.x));
assert.deepStrictEqual(cose.subarray(45, 77), u(jwk.y));

const held = a.read();
assert.strictEqual(held.length, 1);
assert.ok(held[0].created && held[0].rpName === 'Example' && held[0].userName === 'person@example.org');
assert.strictEqual(Buffer.from(held[0].credentialId, 'base64').length, 16);

// A relying party's check of a sign-in.
const ask = challenge();
const got = a.answer({ kind: 'get', options: { challenge: ask, rpId: 'example.org' } }, origin, true).ok;
const data = u(got.authenticatorData);
assert.strictEqual(data.length, 37);
assert.strictEqual(data[32], 0x1d, 'backup flags unchanged from registration');
assert.strictEqual(data.readUInt32BE(33), 0, 'a zero counter stays zero, as in Bitwarden');
assert.strictEqual(JSON.parse(u(got.clientDataJSON)).challenge, ask);
const key = crypto.createPublicKey({ key: u(made.publicKey), format: 'der', type: 'spki' });
assert.ok(
  crypto.verify(
    'sha256',
    Buffer.concat([data, sha(u(got.clientDataJSON))]),
    { key, dsaEncoding: 'der' },
    u(got.signature),
  ),
  'signature verifies',
);
assert.deepStrictEqual(u(got.userHandle), Buffer.from('user-1'));

// A stored counter above zero counts up.
const b = new Authenticator();
b.arm([{ ...held[0], created: undefined, signCount: 7 }]);
const next = b.answer(
  { kind: 'get', options: { challenge: challenge(), rpId: 'example.org' } },
  origin,
  true,
).ok;
assert.strictEqual(u(next.authenticatorData).readUInt32BE(33), 8);
assert.strictEqual(b.read()[0].signCount, 8);

// Refusals.
const refused = (request, from = origin, top = true) => b.answer(request, from, top).error;
const signIn = (rpId, allow) => ({
  kind: 'get',
  options: { challenge: challenge(), rpId, allowCredentials: allow },
});
assert.strictEqual(refused(signIn('example.org'), 'https://example.org.evil.test'), 'SecurityError');
assert.strictEqual(refused(signIn('org')), 'SecurityError', 'a bare suffix is not a site');
assert.strictEqual(refused(signIn('other.org')), 'SecurityError');
assert.strictEqual(refused(signIn('example.org'), 'http://login.example.org'), 'SecurityError', 'plain http');
assert.strictEqual(
  refused(signIn('example.org'), origin, false),
  'NotAllowedError',
  'only the top-level page',
);
assert.strictEqual(refused(signIn('login.example.org')), 'NotAllowedError', 'no passkey for that exact site');
assert.strictEqual(
  refused(signIn('example.org', [{ type: 'public-key', id: Buffer.alloc(16).toString('base64url') }])),
  'NotAllowedError',
);
assert.strictEqual(
  create(a, { pubKeyCredParams: [{ type: 'public-key', alg: -257 }] }).error,
  'NotSupportedError',
);
assert.strictEqual(
  create(a, { excludeCredentials: [{ type: 'public-key', id: made.id }] }).error,
  'InvalidStateError',
);

// Loading again replaces what was loaded before: after "use this account",
// the other account's passkey must not be the one that signs in. What the
// lease created itself is kept, and so is the state of one that stays.
const two = new Authenticator();
const first = { ...held[0], created: undefined, credentialId: Buffer.alloc(16, 1).toString('base64'), signCount: 3 };
const second = { ...held[0], created: undefined, credentialId: Buffer.alloc(16, 2).toString('base64'), signCount: 0 };
two.arm([first, second]);
const own = create(two, {
  user: { id: Buffer.from('user-3').toString('base64url'), name: 'third@example.org', displayName: 'Third' },
}).ok;
two.arm([first]);
assert.deepStrictEqual(
  two.read().map((c) => c.credentialId).sort(),
  [first.credentialId, Buffer.from(u(own.id)).toString('base64')].sort(),
  'the passkey not asked for again is gone, the created one stays',
);
assert.strictEqual(two.read().filter((c) => c.created).length, 1, 'the created passkey is kept');
const narrowed = new Authenticator();
narrowed.arm([first, second]);
narrowed.arm([first]);
assert.strictEqual(
  u(narrowed.answer({ kind: 'get', options: { challenge: challenge(), rpId: 'example.org' } }, origin, true).ok.id).toString('base64'),
  first.credentialId,
  'only the account asked for signs in',
);
assert.strictEqual(narrowed.read()[0].signCount, 4);
narrowed.arm([{ ...first, signCount: 3 }]);
assert.strictEqual(narrowed.read()[0].signCount, 4, 'a passkey that stays keeps its counter');
// A password manager that cannot store a passkey: saved ones sign in, none is made.
const reader = new Authenticator();
reader.arm([first], false);
assert.ok(reader.answer({ kind: 'get', options: { challenge: challenge(), rpId: 'example.org' } }, origin, true).ok);
assert.strictEqual(create(reader).error, 'NotAllowedError');
assert.strictEqual(reader.read().length, 1);
a.clear();
assert.strictEqual(a.read().length, 0);
assert.strictEqual(create(a).error, 'NotAllowedError');
console.log('authenticator: 38 checks passed');
