// Runs inside the page, through the driver's own eval step. It finds sign-in
// fields and puts one value into one of them. It returns kinds of fields and
// fixed codes only, never what a field holds.
//
// A page often moves the cursor (many put it back into the username box a
// moment after they load). So the text goes in within the same step that takes
// the focus, no page timer can run in between, and the result is read back
// before anything is called done.
async (a) => {
  // A page cannot change what `location` says. Nothing of the page's is
  // touched before this.
  if (a.origin && location.origin !== a.origin) return '@@{"error":"stale_page"}@@';
  const say = (x) => '@@' + JSON.stringify(x) + '@@';
  const pause = (ms) => new Promise((done) => setTimeout(done, ms));

  // The paths the page view prints: "frame >> element", "host >>> element".
  const find = (path) => {
    const parts = path.split(/ (>>>|>>) /);
    let roots = [document];
    for (let i = 0; ; i += 2) {
      const found = roots.flatMap((root) => [...root.querySelectorAll(parts[i])]);
      if (i + 1 >= parts.length) return found;
      roots = found.map((el) => (parts[i + 1] === '>>>' ? el.shadowRoot : el.contentDocument)).filter(Boolean);
    }
  };
  const walk = (root, each) => {
    for (const el of root.querySelectorAll('*')) {
      each(el);
      if (el.shadowRoot) walk(el.shadowRoot, each);
      let inner = null;
      try {
        if (/^i?frame$/.test(el.localName)) inner = el.contentDocument;
      } catch {}
      if (inner) walk(inner, each);
    }
  };

  const TEXT = ['text', 'email', 'tel', 'number', 'search', 'url'];
  const kind = (el) => String(el.type || '').toLowerCase();
  const usable = (el) => !el.disabled && !el.readOnly && el.isConnected;
  const shown = (el) => {
    const box = el.getBoundingClientRect();
    return box.width > 2 && box.height > 2 && el.checkVisibility({ visibilityProperty: true });
  };
  const said = (el) =>
    [el.autocomplete, el.name, el.id, el.placeholder, el.getAttribute('aria-label'), el.labels?.[0]?.innerText]
      .join(' ')
      .toLowerCase();
  const inputs = () => {
    const all = [];
    walk(document, (el) => {
      if (el.localName === 'input' && usable(el) && shown(el)) all.push(el);
    });
    return all;
  };
  const single = (el) => el.maxLength === 1;
  const best = (list, score, least) => {
    const rated = list.map((el) => [score(el), el]).filter(([n]) => n >= least);
    const top = Math.max(0, ...rated.map(([n]) => n));
    return rated.filter(([n]) => n === top).map(([, el]) => el);
  };
  // Without a path, the field is found by what it says about itself. `sure`:
  // only take one that says it, not one that is merely alone on the page.
  const guess = (want, sure) => {
    const all = inputs();
    const secret = all.filter((el) => kind(el) === 'password');
    const plain = all.filter((el) => TEXT.includes(kind(el)));
    if (want === 'password') {
      if (a.fresh) return secret.filter((el) => !/current-password/.test(el.autocomplete));
      const current = secret.filter((el) => /current-password/.test(el.autocomplete));
      return current.length ? current : secret;
    }
    if (want === 'username') {
      const before = (el) =>
        secret.some((p) => p.form === el.form && el.compareDocumentPosition(p) & Node.DOCUMENT_POSITION_FOLLOWING);
      return best(
        plain,
        (el) => {
          if (/\b(username|email)\b/.test(el.autocomplete)) return 6;
          const words = said(el);
          if (/search|coupon|promo|captcha|otp|بحث/.test(words)) return 0;
          return (
            (kind(el) === 'email' ? 3 : 0) +
            (/user|log.?in|e-?mail|phone|mobile|account|identi|مستخدم|بريد|جوال|هوية/.test(words) ? 2 : 0) +
            (before(el) ? 2 : 0) +
            (plain.length === 1 && !sure ? 1 : 0)
          );
        },
        sure ? 2 : 1,
      );
    }
    const boxes = [...plain, ...secret].filter(single);
    if (boxes.length >= 4) return [boxes[0]];
    return best(
      [...plain, ...secret],
      (el) => {
        if (/one-time-code/.test(el.autocomplete)) return 6;
        const words = said(el);
        return (
          (/otp|one.?time|2fa|mfa|totp|verif|passcode|\bcode\b|token|رمز|تحقق/.test(words) &&
          !/zip|post|promo|coupon|country|captcha/.test(words)
            ? 3
            : 0) + (plain.length === 1 && kind(el) !== 'password' && !sure ? 1 : 0)
        );
      },
      sure ? 3 : 1,
    );
  };
  // The fields for one kind of value, or a code that says why there is none.
  const locate = (want) => {
    let found;
    if (typeof want.at === 'string') {
      try {
        found = find(want.at);
      } catch {
        return { error: 'bad_selector' };
      }
    } else found = guess(want.kind, want.sure);
    if (!found.length) return { error: 'target_missing' };
    const several = want.kind === 'password' && a.fresh && typeof want.at !== 'string';
    if (found.length > 1 && !several) return { error: 'target_many' };
    for (const el of found) {
      if (el.ownerDocument.location.origin !== location.origin) return { error: 'target_changed' };
      const type = kind(el);
      if (el.localName !== 'input') return { error: 'target_type' };
      if (want.kind === 'password' && type !== 'password') return { error: 'target_not_password' };
      if (want.kind === 'username' && !TEXT.includes(type)) return { error: 'target_type' };
      if (want.kind === 'code' && ![...TEXT, 'password'].includes(type)) return { error: 'target_type' };
      if (!usable(el)) return { error: 'target_unusable' };
    }
    return { found };
  };

  // Whatever shows a filled value is drawn as dots from then on, wherever the
  // page puts it, so that no picture of the page has it.
  const hide = (el) => el.style?.setProperty('-webkit-text-security', 'disc', 'important');
  const shows = (text, values) => !!text && values.some((v) => (v.length < 4 ? text === v : text.includes(v)));
  const look = (el, values) => {
    if (el.localName === 'input' || el.localName === 'textarea') {
      if (shows(el.value, values)) hide(el);
    } else if ([...el.childNodes].some((n) => n.nodeType === 3 && shows(n.nodeValue, values))) hide(el);
  };
  const watch = (el, value) => {
    hide(el);
    const seen = (records) => {
      for (const r of records) {
        const at = r.type === 'characterData' ? r.target.parentElement : r.target;
        if (at?.nodeType === 1) look(at, [value]);
        for (const node of r.addedNodes)
          if (node.nodeType === 1) {
            look(node, [value]);
            walk(node, (inner) => look(inner, [value]));
          }
      }
    };
    const eyes = new MutationObserver(seen);
    eyes.observe(el.ownerDocument, { subtree: true, childList: true, characterData: true, attributeFilter: ['type'] });
    setTimeout(() => eyes.disconnect(), 600000);
  };

  const insert = (el, value) => {
    const view = el.ownerDocument.defaultView;
    const focused = () => el.getRootNode().activeElement === el;
    el.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    for (let i = 0; i < 3 && !focused(); i++) el.focus({ preventScroll: true });
    if (focused()) {
      // Real editing, so that the page sees the events it would see from a person.
      el.select();
      el.ownerDocument.execCommand('insertText', false, value);
    }
    if (el.value !== value) {
      Object.getOwnPropertyDescriptor(view.HTMLInputElement.prototype, 'value').set.call(el, value);
      const event = { bubbles: true, composed: true, inputType: 'insertText', data: value };
      el.dispatchEvent(new view.InputEvent('input', event));
    }
    el.dispatchEvent(new view.Event('change', { bubbles: true }));
    return el.value === value;
  };
  const key = (el, type, one) =>
    el.dispatchEvent(new el.ownerDocument.defaultView.KeyboardEvent(type, { key: one, bubbles: true, cancelable: true }));

  // A one-time code: one box, or a row of boxes for one character each.
  const code = async (el, value) => {
    let row = [];
    if (single(el))
      for (let box = el.parentElement; box && !row.length; box = box.parentElement) {
        const all = [...box.querySelectorAll('input')].filter((x) => single(x) && usable(x) && shown(x));
        if (all.length >= value.length) row = all.slice(0, value.length);
      }
    if (!row.length) {
      if (el.maxLength > 0 && value.length > el.maxLength) return 'value_too_long';
      watch(el, value);
      insert(el, value);
      await pause(80);
      // In the field, or spread by the page over a row of its own. A page
      // that has gone on with it has taken it.
      const kept = !el.isConnected || el.value === value || inputs().map((x) => x.value).join('').includes(value);
      return kept ? '' : 'target_refused';
    }
    row.forEach(hide);
    for (let i = 0; i < row.length; i++) {
      // Each character names its own box. The page may move the focus as it likes.
      if (!row[i].isConnected) return i === row.length - 1 ? '' : 'target_refused';
      key(row[i], 'keydown', value[i]);
      insert(row[i], value[i]);
      key(row[i], 'keyup', value[i]);
      await pause(15);
    }
    await pause(80);
    return row.every((x, i) => !x.isConnected || x.value === value[i]) ? '' : 'target_refused';
  };

  if (a.do === 'look') {
    const out = { origin: location.origin, top: window.top === window, fields: {} };
    for (const want of a.want) {
      const { error, found } = locate(want);
      out.fields[want.kind] = error || (found.some((el) => el.value) ? 'ok_filled' : 'ok');
    }
    return say(out);
  }
  if (a.do === 'cover') {
    walk(document, (el) => look(el, a.values));
    return say({ done: true });
  }
  // a.do === 'fill': one value.
  const { error, found } = locate(a);
  if (error) return say({ error });
  if (a.kind === 'code') {
    const failed = await code(found[0], a.value);
    return say(failed ? { error: failed } : { done: true });
  }
  for (const el of found) {
    if (el.maxLength > 0 && a.value.length > el.maxLength) return say({ error: 'value_too_long' });
    if (a.kind === 'password') watch(el, a.value);
    const kept = insert(el, a.value);
    await pause(80);
    // The page's own handlers have run. It may rewrite a username (spaces, a
    // country code), never a password.
    if (a.kind === 'password' ? el.value !== a.value : !kept && !el.value) return say({ error: 'target_refused' });
  }
  return say({ done: true });
}
