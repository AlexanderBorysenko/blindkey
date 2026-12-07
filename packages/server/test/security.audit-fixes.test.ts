import { describe, expect, it } from 'vitest';
import { makeTestApp, sessionFor } from './helpers.js';
import { hashPassword } from '../src/crypto/passwords.js';
import { createAdmin } from '../src/repos/admin.js';
import { listProjects } from '../src/repos/projects.js';
import { listTokens } from '../src/repos/tokens.js';

const form = { 'content-type': 'application/x-www-form-urlencoded' };

describe('a session cookie never authenticates the JSON API or MCP', () => {
  // The router percent-decodes the path before matching, so `/%61pi/v1/me` reaches the `/api/v1/me` handler.
  // UI-vs-API must be decided by the route that matched, not by the raw URL.
  it.each(['/api/v1/me', '/%61pi/v1/me', '/api/v1/%6de', '/%61%70%69/v1/me'])('GET %s with only a cookie is refused', async (url) => {
    const t = await makeTestApp();
    t.owner();
    const cookie = `blindkey_session=${sessionFor(t.db, 'alex')}`;
    const res = await t.app.inject({ method: 'GET', url, headers: { cookie } });
    expect(res.statusCode).toBe(401);
    expect(res.json()).toMatchObject({ error: 'unauthorized' });
  });

  it('a form post to an encoded API path changes nothing', async () => {
    const t = await makeTestApp();
    t.owner();
    const cookie = `blindkey_session=${sessionFor(t.db, 'alex')}`;
    const project = await t.app.inject({ method: 'POST', url: '/%61pi/v1/projects', headers: { ...form, cookie }, payload: 'slug=csrf-made&name=CsrfMade' });
    const token = await t.app.inject({ method: 'POST', url: '/%61pi/v1/tokens', headers: { ...form, cookie }, payload: 'name=x&scopes=admin&scopes=admin' });
    expect(project.statusCode).toBe(401);
    expect(token.statusCode).toBe(401);
    expect(listProjects(t.db, null)).toHaveLength(0);
    expect(listTokens(t.db)).toHaveLength(0);
  });

  it('the MCP endpoint under an encoded path is refused too', async () => {
    const t = await makeTestApp();
    t.owner();
    const cookie = `blindkey_session=${sessionFor(t.db, 'alex')}`;
    const res = await t.app.inject({ method: 'POST', url: '/%6dcp', headers: { cookie, 'content-type': 'application/json' }, payload: { jsonrpc: '2.0', id: 1, method: 'tools/list' } });
    expect(res.statusCode).toBe(401);
  });

  it('a bearer token still works on an encoded API path, and API responses there get no UI treatment', async () => {
    const t = await makeTestApp();
    const res = await t.app.inject({ method: 'GET', url: '/%61pi/v1/me', headers: { authorization: `Bearer ${t.token(['admin'])}` } });
    expect(res.statusCode).toBe(200);
    expect(res.headers['content-security-policy']).toBeUndefined();
  });

  it('the UI itself is unaffected', async () => {
    const t = await makeTestApp();
    t.owner();
    const cookie = `blindkey_session=${sessionFor(t.db, 'alex')}`;
    expect((await t.app.inject({ method: 'GET', url: '/', headers: { cookie } })).statusCode).toBe(200);
    expect((await t.app.inject({ method: 'GET', url: '/' })).statusCode).toBe(302);
    const missing = await t.app.inject({ method: 'GET', url: '/no-such-page', headers: { cookie } });
    expect(missing.statusCode).toBe(404);
    expect(missing.headers['content-type']).toContain('text/html');
  });
});

describe('failed logins cannot bloat the audit log', () => {
  it('an oversized username is refused and stored truncated', async () => {
    const t = await makeTestApp();
    t.owner();
    const res = await t.app.inject({ method: 'POST', url: '/login', headers: form, payload: `username=${'a'.repeat(500_000)}&password=x` });
    expect(res.statusCode).toBe(401);
    const row = t.db.prepare(`SELECT meta, length(meta) AS n FROM audit_log WHERE action = 'auth.login_failed' ORDER BY id DESC LIMIT 1`).get() as { meta: string; n: number };
    expect(row.n).toBeLessThan(300);
    expect((JSON.parse(row.meta) as { username: string }).username).toHaveLength(100);
  });

  it('an oversized user agent is stored truncated', async () => {
    const t = await makeTestApp();
    t.owner();
    await t.app.inject({ method: 'POST', url: '/login', headers: { ...form, 'user-agent': 'u'.repeat(8000) }, payload: 'username=ghost&password=x' });
    const row = t.db.prepare(`SELECT length(user_agent) AS n FROM audit_log ORDER BY id DESC LIMIT 1`).get() as { n: number };
    expect(row.n).toBe(512);
  });
});

describe('login does the same password work whether or not the user exists', () => {
  const timed = async (fn: () => Promise<unknown>): Promise<number> => {
    const start = performance.now();
    await fn();
    return performance.now() - start;
  };

  it('UI and API logins for a missing user take as long as a wrong password', async () => {
    const t = await makeTestApp();
    createAdmin(t.db, 'alex', await hashPassword('correct horse battery'));
    const ui = (username: string) => () => t.app.inject({ method: 'POST', url: '/login', headers: form, payload: `username=${username}&password=wrong-wrong-wrong` });
    const api = (username: string) => () => t.app.inject({ method: 'POST', url: '/api/v1/auth/token', payload: { username, password: 'wrong-wrong-wrong', name: 'n' } });
    await timed(ui('ghost')); // warm-up: the placeholder hash is computed once
    const existing = await timed(ui('alex'));
    expect(await timed(ui('ghost'))).toBeGreaterThan(existing * 0.4);
    expect(await timed(api('ghost'))).toBeGreaterThan(existing * 0.4);
    expect(await timed(ui('a'.repeat(5000)))).toBeGreaterThan(existing * 0.4);
  });
});
