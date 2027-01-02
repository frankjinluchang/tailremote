import test from 'node:test';
import assert from 'node:assert/strict';

const storageWrites = [];
const storage = {
  get length() { return 0; },
  key() { return null; },
  getItem() { return null; },
  setItem(key, value) { storageWrites.push([key, value]); },
  removeItem() {},
};
globalThis.localStorage = storage;
globalThis.window = {
  __trInitialStatus: null,
  __trStatusFetch: null,
  addEventListener() {},
  removeEventListener() {},
};

const {
  api,
  clearSessionAuth,
  sessionAuthHeaderValues,
  sessionAuthHeaders,
  setSessionAuth,
} = await import('../web/api.js');
const { localizeError, setLocale } = await import('../web/i18n.js');
await setLocale('en');

const SESSION = 'session-A';
const TOKEN = '0123456789abcdef'.repeat(4);
const BOTH = {
  'X-TailRemote-Session': SESSION,
  'X-TailRemote-Session-Token': TOKEN,
};

function withFetch(handler, fn) {
  const previous = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (input, init = {}) => {
    calls.push({ input: String(input), method: init.method || 'GET', init });
    return handler(input, init);
  };
  return Promise.resolve()
    .then(() => fn(calls))
    .finally(() => {
      globalThis.fetch = previous;
    });
}

const okResponse = () => ({
  ok: true,
  status: 200,
  text: async () => '{}',
});

test('session header values use the canonical names and remain associative', () => {
  assert.deepEqual(sessionAuthHeaderValues(SESSION, TOKEN), BOTH);
  assert.deepEqual(sessionAuthHeaderValues('', TOKEN), {});
  assert.deepEqual(sessionAuthHeaderValues(SESSION, ''), {});
  assert.deepEqual(sessionAuthHeaderValues(null, null), {});
});

test('memory-only session auth attaches both headers to every gated action and own session route', () => {
  setSessionAuth(SESSION, TOKEN);
  try {
    const gated = [
      ['/api/unlock', 'POST'],
      ['/api/wake', 'POST'],
      ['/api/clipboard', 'POST'],
      ['/api/files/upload', 'POST'],
      ['/api/drop-target', 'GET'],
      ['/api/drop-target?x=0.5&display=d1', 'GET'],
      ['/api/drop-target', 'POST'],
      ['/api/displays', 'POST'],
      ['/api/displays/d1', 'DELETE'],
      ['/api/displays/d1', 'POST'],
      ['/api/displays/d1/mode', 'POST'],
      ['/api/displays/virtual/mode', 'POST'],
    ];
    for (const [path, method] of gated) {
      assert.deepEqual(sessionAuthHeaders(path, method), BOTH, `${method} ${path} must be token-bound`);
    }
    for (const method of ['GET', 'POST', 'DELETE']) {
      assert.deepEqual(sessionAuthHeaders(`/api/sessions/${SESSION}/stats`, method), BOTH);
    }
    for (const suffix of ['/stream', '/audio', '/display', '/stats?x=1']) {
      assert.deepEqual(sessionAuthHeaders(`/api/sessions/${SESSION}${suffix}`, 'POST'), BOTH);
    }
    assert.deepEqual(sessionAuthHeaders('/api/sessions/session%2DA/stats', 'GET'), BOTH);
    assert.deepEqual(sessionAuthHeaders('/api/sessions/session%2DA', 'DELETE'), BOTH);
    assert.deepEqual(sessionAuthHeaders('/api/displays/d1/mode', 'post'), BOTH);

    const notGated = [
      ['/api/status', 'GET'],
      ['/api/device', 'GET'],
      ['/api/peers', 'GET'],
      ['/api/displays', 'GET'],
      ['/api/displays/d1/modes', 'GET'],
      ['/api/clipboard', 'GET'],
      ['/api/files/download?token=abc', 'GET'],
      ['/api/unlock', 'GET'],
      ['/api/clipboard', 'GET'],
      ['/api/update/install', 'POST'],
      ['/api/control-state', 'GET'],
      ['/api/control-state', 'POST'],
      ['/api/sessions/session-B/stats', 'GET'],
      ['/api/sessions/session-B', 'DELETE'],
      ['/api/sessions/', 'GET'],
    ];
    for (const [path, method] of notGated) {
      assert.deepEqual(sessionAuthHeaders(path, method), {}, `${method} ${path} must stay tokenless`);
    }
    assert.deepEqual(sessionAuthHeaders('/api/sessions/%E0%A4%A/stats', 'GET'), {});
  } finally {
    clearSessionAuth(SESSION);
  }
  assert.deepEqual(sessionAuthHeaders('/api/clipboard', 'POST'), {}, 'cleared auth is not reused');
});

test('api() adds session headers, JSON content type only with a body, and can omit auth for pre-session unlock', async () => {
  setSessionAuth(SESSION, TOKEN);
  storageWrites.length = 0;
  try {
    await withFetch(okResponse, async (calls) => {
      await api('/api/clipboard', 'POST', { text: 'hello' });
      assert.equal(calls[0].method, 'POST');
      assert.deepEqual(calls[0].init.headers, { ...BOTH, 'Content-Type': 'application/json' });
      assert.equal(calls[0].init.body, JSON.stringify({ text: 'hello' }));
      assert.equal(calls[0].init.cache, 'no-store');

      await api(`/api/sessions/${SESSION}/stats`);
      assert.deepEqual(calls[1].init.headers, BOTH);
      assert.equal(calls[1].init.body, undefined);

      await api('/api/status');
      assert.deepEqual(calls[2].init.headers, {});

      await api('/api/unlock', 'POST', { password: 'pw' }, { includeSessionAuth: false });
      assert.deepEqual(calls[3].init.headers, { 'Content-Type': 'application/json' });
      assert.equal(calls[3].init.body, JSON.stringify({ password: 'pw' }));

      await api('/api/sessions/session-B/stats');
      assert.deepEqual(calls[4].init.headers, {});
    });
    assert.deepEqual(storageWrites, [], 'session credential must never be written to storage');
    clearSessionAuth(SESSION);
    await withFetch(okResponse, async (calls) => {
      await api('/api/clipboard', 'POST', { text: 'hello' });
      assert.deepEqual(calls[0].init.headers, { 'Content-Type': 'application/json' });
      await api('/api/sessions/session-A/stats');
      assert.deepEqual(calls[1].init.headers, {});
    });
  } finally {
    clearSessionAuth();
  }
});

test('403 control-required and viewer-reload-required errors map to localized disabled-action messages', async () => {
  setSessionAuth(SESSION, TOKEN);
  try {
    await withFetch(() => ({
      ok: false,
      status: 403,
      text: async () => JSON.stringify({ error: 'You do not have control.', code: 'control-required' }),
    }), async () => {
      await assert.rejects(
        api('/api/clipboard', 'POST', { text: 'x' }),
        (error) => {
          assert.equal(error.status, 403);
          assert.equal(error.code, 'control-required');
          assert.equal(error.message, 'You do not have control.');
          return true;
        },
      );
    });
    await withFetch(() => ({
      ok: false,
      status: 403,
      text: async () => JSON.stringify({ error: 'Reload the viewer to use this action.', code: 'viewer-reload-required' }),
    }), async () => {
      await assert.rejects(
        api(`/api/sessions/${SESSION}/stats`),
        (error) => {
          assert.equal(error.status, 403);
          assert.equal(error.code, 'viewer-reload-required');
          assert.equal(error.message, 'Reload the viewer to use this action.');
          return true;
        },
      );
    });
    assert.equal(localizeError('x', 'viewer-update-required', 403), 'Reload the viewer to use this action.');
  } finally {
    clearSessionAuth();
  }
});
