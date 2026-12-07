import { describe, it, expect } from 'vitest';
import { auth, makeTestApp, sessionFor, type TestCtx } from './helpers.js';
import { createAdmin, createUser } from '../src/repos/admin.js';
import { hashPassword } from '../src/crypto/passwords.js';
import { createToken, getTokenById } from '../src/repos/tokens.js';
import { createWorkspace, addOwner, deleteWorkspace } from '../src/repos/workspaces.js';
import { createProject } from '../src/repos/projects.js';
import { createSecret, getSecretMeta, listFieldVersions, MAX_FIELD_VERSIONS, revealField, updateSecret } from '../src/repos/secrets.js';
import { restoreFieldVersionFor } from '../src/services/secrets.js';

function wildcardToken(t: TestCtx, scopes: Parameters<TestCtx['token']>[0], workspaceIds: number[], kind: 'user' | 'agent' = 'agent'): { token: string; id: number } {
  const r = createToken(t.db, { userId: t.owner().id, name: 'wild', scopes, projectIds: [], workspaceIds, expiresAt: null, kind });
  return { token: r.token, id: r.row.id };
}

async function adminSession(t: TestCtx) {
  createAdmin(t.db, 'alex', await hashPassword('pw'));
  t.enroll('alex');
  const session = sessionFor(t.db, 'alex');
  const page = await t.app.inject({ method: 'GET', url: '/', cookies: { blindkey_session: session } });
  const csrf = /name="csrf" value="([^"]+)"/.exec(page.body)![1]!;
  const get = (url: string) => t.app.inject({ method: 'GET', url, cookies: { blindkey_session: session } });
  const post = (url: string, payload: Record<string, unknown>) =>
    t.app.inject({ method: 'POST', url, cookies: { blindkey_session: session }, payload: { csrf, ...payload } });
  return { get, post };
}

const slugs = (body: unknown) => (body as { slug: string }[]).map((p) => p.slug).sort();

describe('workspace wildcards on tokens', () => {
  it('reach every project of the workspace, including ones created after the token, and nothing else', async () => {
    const t = await makeTestApp();
    t.project('alpha');
    const other = createWorkspace(t.db, { slug: 'other', name: 'Other' });
    addOwner(t.db, other.id, t.owner().id);
    createProject(t.db, { slug: 'elsewhere', name: 'E', status: 'active', tags: [], summary: '' }, other.id);
    const { token } = wildcardToken(t, ['projects:read'], [t.workspaceId]);

    let r = await t.app.inject({ method: 'GET', url: '/api/v1/projects', headers: auth(token) });
    expect(slugs(r.json())).toEqual(['alpha']);

    t.project('later');
    r = await t.app.inject({ method: 'GET', url: '/api/v1/projects', headers: auth(token) });
    expect(slugs(r.json())).toEqual(['alpha', 'later']);
    expect((await t.app.inject({ method: 'GET', url: '/api/v1/projects/elsewhere', headers: auth(token) })).statusCode).toBe(404);
  });

  it('keep the globals of an empty wildcard workspace reachable', async () => {
    const t = await makeTestApp();
    createSecret(t.db, t.ring, { projectId: null, workspaceId: t.workspaceId, name: 'Shared', description: '', tags: [], fields: [{ key: 'host', value: 'h' }] });
    const { token } = wildcardToken(t, ['secrets:meta'], [t.workspaceId]);
    const r = await t.app.inject({ method: 'GET', url: '/api/v1/secrets?workspace=default', headers: auth(token) });
    expect(r.statusCode).toBe(200);
    expect((r.json() as { name: string }[]).map((s) => s.name)).toEqual(['Shared']);
  });

  it('are still bounded by what the user may see', async () => {
    const t = await makeTestApp();
    t.project('alpha');
    // A user who owns nothing: a wildcard on a workspace they cannot see gives them nothing.
    // (Created before the workspace: a new user adopts workspaces that have no owner yet.)
    t.owner();
    const bob = createUser(t.db, { username: 'bob', passwordHash: 'hash' });
    t.enroll('bob');
    const foreign = createWorkspace(t.db, { slug: 'foreign', name: 'Foreign' });
    addOwner(t.db, foreign.id, t.owner().id);
    createProject(t.db, { slug: 'theirs', name: 'T', status: 'active', tags: [], summary: '' }, foreign.id);
    const token = createToken(t.db, { userId: bob.id, name: 'b', scopes: ['projects:read'], projectIds: [], workspaceIds: [foreign.id], expiresAt: null, kind: 'agent' }).token;
    const r = await t.app.inject({ method: 'GET', url: '/api/v1/projects', headers: auth(token) });
    expect(slugs(r.json())).toEqual([]);
  });

  it('are scrubbed when the workspace is deleted (row ids are reused)', async () => {
    const t = await makeTestApp();
    const ws = createWorkspace(t.db, { slug: 'temp', name: 'Temp' });
    const { id } = wildcardToken(t, ['projects:read'], [t.workspaceId, ws.id]);
    deleteWorkspace(t.db, ws.id);
    expect(getTokenById(t.db, id)!.workspace_ids).toEqual([t.workspaceId]);
  });

  it('are set from the grouped picker on the tokens page and shown as ws/*', async () => {
    const t = await makeTestApp();
    t.project('alpha');
    const { get, post } = await adminSession(t);
    const tok = createToken(t.db, { userId: t.owner().id, name: 'x', scopes: ['projects:read'], projectIds: [], expiresAt: null });
    const page = await get('/tokens');
    expect(page.body).toContain('name="workspaces" value="default"');
    const r = await post(`/tokens/${tok.row.id}/projects`, { workspaces: ['default'] });
    expect(r.statusCode).toBe(302);
    expect(getTokenById(t.db, tok.row.id)!.workspace_ids).toEqual([t.workspaceId]);
    expect((await get('/tokens')).body).toContain('default/*');
  });

  it('the create form refuses a picker with nothing ticked instead of granting all projects', async () => {
    const t = await makeTestApp();
    t.project('alpha');
    const { post } = await adminSession(t);
    const r = await post('/tokens', { name: 'n', scopes: ['projects:read'], picker: '1', days: '30' });
    expect(r.statusCode).toBe(400);
    const ok = await post('/tokens', { name: 'n', scopes: ['projects:read'], picker: '1', workspaces: ['default'], days: '30' });
    expect(ok.statusCode).toBe(200);
    expect(ok.body).toContain('default/*');
  });

  it('are granted on the connect page and carried into the issued agent token', async () => {
    const t = await makeTestApp();
    t.project('alpha');
    const { post } = await adminSession(t);
    const start = (await t.app.inject({ method: 'POST', url: '/api/v1/connect/start', payload: { name: 'claude', scopes: ['projects:read'] } })).json() as {
      user_code: string;
      device_code: string;
    };
    const approve = await post('/connect/approve', { code: start.user_code, scopes: ['projects:read'], workspaces: ['default'], expires_days: '30' });
    expect(approve.statusCode).toBe(302);
    const polled = await t.app.inject({ method: 'POST', url: '/api/v1/connect/poll', payload: { device_code: start.device_code } });
    expect(polled.statusCode).toBe(200);
    const { token, projects } = polled.json() as { token: string; projects: string[] };
    expect(projects).toEqual(['alpha']);
    t.project('beta');
    const r = await t.app.inject({ method: 'GET', url: '/api/v1/projects', headers: auth(token) });
    expect(slugs(r.json())).toEqual(['alpha', 'beta']);
  });
});

describe('agents writing secret values (secrets:write, opt-in)', () => {
  const writer = (t: TestCtx) => t.token(['secrets:meta', 'secrets:meta-write', 'secrets:write'], ['alpha'], 'agent');
  const patch = (t: TestCtx, tok: string, payload: Record<string, unknown>) =>
    t.app.inject({ method: 'PATCH', url: '/api/v1/projects/alpha/secrets/Db', headers: auth(tok), payload });

  it('creates a secret with a sensitive field, but never reads it back', async () => {
    const t = await makeTestApp();
    t.project('alpha');
    const tok = writer(t);
    const r = await t.app.inject({ method: 'POST', url: '/api/v1/projects/alpha/secrets', headers: auth(tok), payload: { name: 'Db', fields: [{ key: 'password', value: 's3cret' }] } });
    expect(r.statusCode).toBe(201);
    expect(JSON.stringify(r.json())).not.toContain('s3cret');
    expect((await t.app.inject({ method: 'GET', url: '/api/v1/projects/alpha/secrets/Db/fields', headers: auth(tok) })).statusCode).toBe(403);
  });

  it('adds a new field freely, but replaces an existing one only with overwrite: true, keeping the old value as a version', async () => {
    const t = await makeTestApp();
    const p = t.project('alpha');
    const s = createSecret(t.db, t.ring, { projectId: p.id, name: 'Db', description: '', tags: [], fields: [{ key: 'password', value: 'old' }] });
    const tok = writer(t);
    expect((await patch(t, tok, { fields: [{ key: 'api_key', value: 'k1' }] })).statusCode).toBe(200);
    const clash = await patch(t, tok, { fields: [{ key: 'password', value: 'new' }] });
    expect(clash.statusCode).toBe(409);
    expect(revealField(t.db, t.ring, s.id, 'password')).toBe('old');
    expect((await patch(t, tok, { fields: [{ key: 'password', value: 'new' }], overwrite: true })).statusCode).toBe(200);
    expect(revealField(t.db, t.ring, s.id, 'password')).toBe('new');
    expect(listFieldVersions(t.db, s.id).map((v) => v.key)).toEqual(['password']);
    // Removing an existing field is an overwrite too.
    expect((await patch(t, tok, { removeFields: ['api_key'] })).statusCode).toBe(409);
  });

  it('an agent with secrets:write still cannot store a credential-looking key as a visible field', async () => {
    const t = await makeTestApp();
    t.project('alpha');
    const r = await t.app.inject({
      method: 'POST',
      url: '/api/v1/projects/alpha/secrets',
      headers: auth(writer(t)),
      payload: { name: 'Db', fields: [{ key: 'password', value: 'x', sensitive: false }] },
    });
    expect(r.statusCode).toBe(403);
  });

  it('non-sensitive fields stay freely editable by agents (no overwrite flag needed, e.g. upsert_secret_meta)', async () => {
    const t = await makeTestApp();
    const p = t.project('alpha');
    createSecret(t.db, t.ring, { projectId: p.id, name: 'Db', description: '', tags: [], fields: [{ key: 'host', value: 'h1' }] });
    const tok = t.token(['secrets:meta', 'secrets:meta-write'], ['alpha'], 'agent');
    expect((await patch(t, tok, { fields: [{ key: 'host', value: 'h2' }] })).statusCode).toBe(200);
  });

  it('an agent can never make a sensitive field visible, even with overwrite', async () => {
    const t = await makeTestApp();
    const p = t.project('alpha');
    createSecret(t.db, t.ring, { projectId: p.id, name: 'Db', description: '', tags: [], fields: [{ key: 'dsn', value: 'real' }] });
    const r = await patch(t, writer(t), { fields: [{ key: 'dsn', value: 'x', sensitive: false }], overwrite: true });
    expect(r.statusCode).toBe(403);
  });

  it('an agent renames a secret only with overwrite', async () => {
    const t = await makeTestApp();
    const p = t.project('alpha');
    createSecret(t.db, t.ring, { projectId: p.id, name: 'Db', description: '', tags: [], fields: [{ key: 'host', value: 'h' }] });
    const tok = writer(t);
    expect((await patch(t, tok, { name: 'Db-old' })).statusCode).toBe(409);
    expect((await patch(t, tok, { name: 'Db-old', overwrite: true })).statusCode).toBe(200);
  });

  it('a user token is not held to the overwrite flag', async () => {
    const t = await makeTestApp();
    const p = t.project('alpha');
    createSecret(t.db, t.ring, { projectId: p.id, name: 'Db', description: '', tags: [], fields: [{ key: 'password', value: 'old' }] });
    const tok = t.token(['secrets:write'], ['alpha']);
    expect((await patch(t, tok, { fields: [{ key: 'password', value: 'new' }] })).statusCode).toBe(200);
  });

  it('an agent can never delete a secret, even with secrets:write', async () => {
    const t = await makeTestApp();
    const p = t.project('alpha');
    createSecret(t.db, t.ring, { projectId: p.id, name: 'Db', description: '', tags: [], fields: [{ key: 'password', value: 'x' }] });
    const r = await t.app.inject({ method: 'DELETE', url: '/api/v1/projects/alpha/secrets/Db', headers: auth(writer(t)) });
    expect(r.statusCode).toBe(403);
    expect(getSecretMeta(t.db, t.ring, p.id, 'Db')).not.toBeNull();
  });

  it('an agent without secrets:write still cannot touch sensitive fields', async () => {
    const t = await makeTestApp();
    t.project('alpha');
    const tok = t.token(['secrets:meta', 'secrets:meta-write'], ['alpha'], 'agent');
    const r = await t.app.inject({ method: 'POST', url: '/api/v1/projects/alpha/secrets', headers: auth(tok), payload: { name: 'Db', fields: [{ key: 'password', value: 'x' }] } });
    expect(r.statusCode).toBe(403);
  });

  it('the agent-write toggle on /tokens adds and removes secrets:write for agent tokens only', async () => {
    const t = await makeTestApp();
    t.project('alpha');
    const { post } = await adminSession(t);
    const agentTok = createToken(t.db, { userId: t.owner().id, name: 'a', scopes: ['projects:read'], projectIds: [], expiresAt: null, kind: 'agent' });
    const userTok = createToken(t.db, { userId: t.owner().id, name: 'u', scopes: ['projects:read'], projectIds: [], expiresAt: null });
    expect((await post(`/tokens/${agentTok.row.id}/secret-write`, { enabled: 'on' })).statusCode).toBe(302);
    expect(getTokenById(t.db, agentTok.row.id)!.scopes).toContain('secrets:write');
    await post(`/tokens/${agentTok.row.id}/secret-write`, { enabled: '' });
    expect(getTokenById(t.db, agentTok.row.id)!.scopes).not.toContain('secrets:write');
    expect((await post(`/tokens/${userTok.row.id}/secret-write`, { enabled: 'on' })).statusCode).toBe(400);
  });
});

describe('secret field versions', () => {
  it('keep at most MAX_FIELD_VERSIONS per field, skip unchanged writes, and record removals', async () => {
    const t = await makeTestApp();
    const p = t.project('alpha');
    const s = createSecret(t.db, t.ring, { projectId: p.id, name: 'Db', description: '', tags: [], fields: [{ key: 'password', value: 'v0' }, { key: 'user', value: 'u' }] });
    for (let i = 1; i <= MAX_FIELD_VERSIONS + 2; i++) updateSecret(t.db, t.ring, s.id, { fields: [{ key: 'password', value: `v${i}` }] });
    updateSecret(t.db, t.ring, s.id, { fields: [{ key: 'password', value: `v${MAX_FIELD_VERSIONS + 2}` }] }); // unchanged
    expect(listFieldVersions(t.db, s.id).filter((v) => v.key === 'password')).toHaveLength(MAX_FIELD_VERSIONS);
    updateSecret(t.db, t.ring, s.id, { removeFields: ['user'] });
    expect(listFieldVersions(t.db, s.id).filter((v) => v.key === 'user')).toHaveLength(1);
  });

  it('restore puts the old value back and keeps the replaced one as a version; agents cannot restore', async () => {
    const t = await makeTestApp();
    const p = t.project('alpha');
    const s = createSecret(t.db, t.ring, { projectId: p.id, name: 'Db', description: '', tags: [], fields: [{ key: 'password', value: 'good' }] });
    updateSecret(t.db, t.ring, s.id, { fields: [{ key: 'password', value: 'bad' }] });
    const [version] = listFieldVersions(t.db, s.id);
    const actorFor = (agent: boolean) => ({
      principal: { kind: 'token' as const, id: 1, userId: t.owner().id, isSuper: true, impersonatorId: null, scopes: ['secrets:write' as const], projectIds: null, agent },
      ip: '',
      userAgent: '',
    });
    expect(() => restoreFieldVersionFor(t.ctx, actorFor(true), 'alpha', 'Db', version!.id)).toThrow(/agents cannot/);
    restoreFieldVersionFor(t.ctx, actorFor(false), 'alpha', 'Db', version!.id);
    expect(revealField(t.db, t.ring, s.id, 'password')).toBe('good');
    const after = listFieldVersions(t.db, s.id);
    expect(after).toHaveLength(1);
    // The replaced ("bad") value is now the version: restoring it again undoes the restore.
    restoreFieldVersionFor(t.ctx, actorFor(false), 'alpha', 'Db', after[0]!.id);
    expect(revealField(t.db, t.ring, s.id, 'password')).toBe('bad');
  });

  it('the secret page lists previous values with a restore button that works', async () => {
    const t = await makeTestApp();
    const { get, post } = await adminSession(t);
    const p = t.project('alpha');
    const s = createSecret(t.db, t.ring, { projectId: p.id, name: 'Db', description: '', tags: [], fields: [{ key: 'password', value: 'good' }] });
    updateSecret(t.db, t.ring, s.id, { fields: [{ key: 'password', value: 'bad' }] });
    const page = await get('/p/alpha/secrets/Db');
    expect(page.body).toContain('Previous values');
    const [version] = listFieldVersions(t.db, s.id);
    const r = await post('/p/alpha/secrets/Db/restore', { version: String(version!.id) });
    expect(r.statusCode).toBe(302);
    expect(revealField(t.db, t.ring, s.id, 'password')).toBe('good');
  });
});
