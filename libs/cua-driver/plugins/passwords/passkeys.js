// Runs inside the page for the length of one passkey call. A passkey request
// of the page then waits here until the plugin has answered it with a key from
// the vault, because the browser itself refuses a tab that is not in view. The
// page keeps the browser's own functions for everything else, and gets them
// back when the call is over. `key` is a random name the page does not know.
(key, order) => {
  const mine = globalThis[key];
  const say = (x) => '@@' + JSON.stringify(x) + '@@';
  if (mine) return say(mine(order));
  if (order.stop || order.reply) return say({ gone: true });
  const state = { origin: location.origin, top: window.top === window };
  if (!window.PublicKeyCredential || !window.CredentialsContainer) return say(state);

  const toText = (source) => {
    const view = ArrayBuffer.isView(source)
      ? new Uint8Array(source.buffer, source.byteOffset, source.byteLength)
      : new Uint8Array(source);
    let binary = '';
    for (const byte of view) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  const toBuffer = (text) => {
    const binary = atob(String(text).replace(/-/g, '+').replace(/_/g, '/'));
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
    return out.buffer;
  };
  const descriptors = (list) =>
    Array.from(list || [], (item) => ({ type: item.type, id: toText(item.id), transports: item.transports }));
  const failure = (reply) =>
    reply.error === 'TypeError'
      ? new TypeError(reply.message)
      : new DOMException(reply.message || 'The operation either timed out or was not allowed.', reply.error);

  const waiting = [];
  function ask(kind, options, signal) {
    if (signal && signal.aborted) return Promise.reject(signal.reason);
    return new Promise((resolve, reject) => {
      waiting.push({ kind, options, done: (reply) => {
        if (signal && signal.aborted) reject(signal.reason);
        else if (!reply || !reply.ok) reject(failure(reply || {}));
        else resolve(reply.ok);
      } });
    });
  }

  function credential(found, response, json) {
    const rawId = toBuffer(found.id);
    const extensions = found.extensions || {};
    const made = {
      id: found.id,
      rawId,
      type: 'public-key',
      authenticatorAttachment: 'platform',
      response,
      getClientExtensionResults: () => JSON.parse(JSON.stringify(extensions)),
      toJSON: () => ({
        id: found.id,
        rawId: found.id,
        type: 'public-key',
        authenticatorAttachment: 'platform',
        response: json,
        clientExtensionResults: JSON.parse(JSON.stringify(extensions)),
      }),
    };
    Object.setPrototypeOf(made, window.PublicKeyCredential.prototype);
    return made;
  }

  async function create(options) {
    const key = options.publicKey;
    const found = await ask(
      'create',
      {
        challenge: toText(key.challenge),
        rp: { id: key.rp && key.rp.id, name: key.rp && key.rp.name },
        user: {
          id: toText(key.user.id),
          name: String(key.user.name),
          displayName: key.user.displayName === undefined ? '' : String(key.user.displayName),
        },
        pubKeyCredParams: Array.from(key.pubKeyCredParams || [], (p) => ({ type: p.type, alg: p.alg })),
        excludeCredentials: descriptors(key.excludeCredentials),
        extensions: { credProps: Boolean(key.extensions && key.extensions.credProps) },
      },
      options.signal,
    );
    const response = {
      clientDataJSON: toBuffer(found.clientDataJSON),
      attestationObject: toBuffer(found.attestationObject),
      getAuthenticatorData: () => toBuffer(found.authenticatorData),
      getPublicKey: () => toBuffer(found.publicKey),
      getPublicKeyAlgorithm: () => found.publicKeyAlgorithm,
      getTransports: () => found.transports.slice(),
    };
    Object.setPrototypeOf(response, window.AuthenticatorAttestationResponse.prototype);
    return credential(found, response, {
      clientDataJSON: found.clientDataJSON,
      attestationObject: found.attestationObject,
      authenticatorData: found.authenticatorData,
      publicKey: found.publicKey,
      publicKeyAlgorithm: found.publicKeyAlgorithm,
      transports: found.transports.slice(),
    });
  }

  async function get(options) {
    const key = options.publicKey;
    if (options.mediation === 'conditional') {
      // Autofill-style sign-in waits for a person to pick an account. It
      // never resolves here; a site's explicit passkey button does.
      return new Promise((_, reject) => {
        if (options.signal) options.signal.addEventListener('abort', () => reject(options.signal.reason));
      });
    }
    const found = await ask(
      'get',
      {
        challenge: toText(key.challenge),
        rpId: key.rpId,
        allowCredentials: descriptors(key.allowCredentials),
      },
      options.signal,
    );
    const response = {
      clientDataJSON: toBuffer(found.clientDataJSON),
      authenticatorData: toBuffer(found.authenticatorData),
      signature: toBuffer(found.signature),
      userHandle: found.userHandle ? toBuffer(found.userHandle) : null,
    };
    Object.setPrototypeOf(response, window.AuthenticatorAssertionResponse.prototype);
    return credential(found, response, {
      clientDataJSON: found.clientDataJSON,
      authenticatorData: found.authenticatorData,
      signature: found.signature,
      userHandle: found.userHandle || undefined,
    });
  }

  const undo = [];
  const put = (object, name, value) => {
    const before = Object.getOwnPropertyDescriptor(object, name);
    Object.defineProperty(object, name, { value, configurable: true, writable: true, enumerable: !!before?.enumerable });
    undo.push(() => (before ? Object.defineProperty(object, name, before) : delete object[name]));
  };
  // On the object as well as its prototype: a password manager's extension may
  // have put functions of its own there.
  for (const place of [navigator.credentials, window.CredentialsContainer.prototype])
    for (const [name, handler] of [
      ['create', create],
      ['get', get],
    ]) {
      const original = place[name];
      put(place, name, function (options) {
        if (!options || typeof options !== 'object' || !options.publicKey) return original.call(this, options);
        return handler(options);
      });
    }
  // Sites offer passkeys only when a built-in authenticator is reported.
  put(window.PublicKeyCredential, 'isUserVerifyingPlatformAuthenticatorAvailable', () => Promise.resolve(true));
  Object.defineProperty(globalThis, key, {
    configurable: true,
    value: ({ reply, stop }) => {
      if (reply) waiting.shift()?.done(reply);
      if (stop) {
        for (const one of waiting.splice(0)) one.done(null);
        for (const back of undo) back();
        delete globalThis[key];
      }
      const next = waiting[0];
      return { ...state, request: next && !reply ? { kind: next.kind, options: next.options } : null };
    },
  });
  return say(state);
}
