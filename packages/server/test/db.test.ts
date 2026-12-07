import { describe, it, expect } from 'vitest';
import { openDb } from '../src/db/connection.js';
import Database from 'better-sqlite3';
import { MIGRATIONS, runMigrations } from '../src/db/migrations.js';

describe('db', () => {
  it('creates all tables', () => {
    const db = openDb(':memory:');
    const names = db
      .prepare(`SELECT name FROM sqlite_master WHERE type IN ('table','view') ORDER BY name`)
      .all()
      .map((r) => (r as { name: string }).name);
    for (const t of ['projects', 'secrets', 'secret_fields', 'documents', 'documents_fts', 'api_tokens', 'audit_log', 'admin', 'sessions', 'schema_migrations']) {
      expect(names).toContain(t);
    }
  });
  it('is idempotent', () => {
    const db = openDb(':memory:');
    expect(runMigrations(db)).toBe(0);
  });
  it('migration 3 adds the second-factor lockout columns to an existing admin_totp row', () => {
    const db = new Database(':memory:');
    db.exec(`CREATE TABLE schema_migrations (id INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`);
    for (const m of MIGRATIONS.filter((x) => x.id <= 2)) {
      db.exec(m.sql);
      db.prepare(`INSERT INTO schema_migrations (id, applied_at) VALUES (?, 0)`).run(m.id);
    }
    db.prepare(`INSERT INTO admin (id, username, password_hash, created_at) VALUES (1, 'a', 'h', 0)`).run();
    db.prepare(`INSERT INTO admin_totp (admin_id, secret_enc, key_version, enabled_at, last_used_step, created_at) VALUES (1, x'00', 1, 5, 0, 0)`).run();
    // Applies migration 3 (this test's subject), migration 4 (api_tokens.kind, spec §1.1) and
    // migration 5 (connect_requests, spec §1.3) — all three are pending from this seeded
    // "post-migration-2" state.
    expect(runMigrations(db)).toBe(7); // + migration 6 (token labels) + 7 (workspaces) + 8 (2FA set up by admin) + 9 (wildcards, versions)
    expect(db.prepare(`SELECT failed_count, locked_until FROM admin_totp WHERE admin_id = 1`).get()).toEqual({ failed_count: 0, locked_until: null });
  });
  it('migration 4 adds api_tokens.kind defaulting to user', () => {
    const db = new Database(':memory:');
    db.exec(`CREATE TABLE schema_migrations (id INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`);
    for (const m of MIGRATIONS.filter((x) => x.id <= 3)) {
      db.exec(m.sql);
      db.prepare(`INSERT INTO schema_migrations (id, applied_at) VALUES (?, 0)`).run(m.id);
    }
    db.prepare(`INSERT INTO api_tokens (name, prefix, token_hash, scopes, project_ids, expires_at, created_at) VALUES ('t', 'p', 'h', '[]', NULL, NULL, 0)`).run();
    // Applies migration 4 (this test's subject) and migration 5 (connect_requests, spec §1.3) —
    // both are pending from this seeded "post-migration-3" state.
    expect(runMigrations(db)).toBe(6); // + migration 6 (token labels) + 7 (workspaces) + 8 (2FA set up by admin) + 9 (wildcards, versions)
    expect(db.prepare(`SELECT kind FROM api_tokens`).get()).toEqual({ kind: 'user' });
  });
  it('migration 5 creates connect_requests (spec §1.3)', () => {
    const db = new Database(':memory:');
    db.exec(`CREATE TABLE schema_migrations (id INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`);
    for (const m of MIGRATIONS.filter((x) => x.id <= 4)) {
      db.exec(m.sql);
      db.prepare(`INSERT INTO schema_migrations (id, applied_at) VALUES (?, 0)`).run(m.id);
    }
    expect(runMigrations(db)).toBe(5); // + migration 6 (token labels) + 7 (workspaces) + 8 (2FA set up by admin) + 9 (wildcards, versions)
    const cols = db.prepare(`SELECT name FROM pragma_table_info('connect_requests')`).all().map((r) => (r as { name: string }).name);
    for (const c of [
      'id', 'device_hash', 'user_code', 'name', 'scopes', 'projects', 'expires_days', 'status',
      'approved_scopes', 'approved_project_ids', 'approved_expires_days', 'ip', 'user_agent', 'created_at', 'expires_at',
    ]) {
      expect(cols, c).toContain(c);
    }
    db.prepare(
      `INSERT INTO connect_requests (device_hash, user_code, name, scopes, projects, expires_days, status, created_at, expires_at)
       VALUES ('h', 'ABCD-1234', 'n', '[]', '[]', 90, 'pending', 0, 1)`,
    ).run();
    expect(() =>
      db.prepare(
        `INSERT INTO connect_requests (device_hash, user_code, name, scopes, projects, expires_days, status, created_at, expires_at)
         VALUES ('h', 'WXYZ-9999', 'n', '[]', '[]', 90, 'pending', 0, 1)`,
      ).run(),
    ).toThrow(); // device_hash is UNIQUE
  });
  it('enforces foreign keys with cascade', () => {
    const db = openDb(':memory:');
    db.prepare(`INSERT INTO projects (id, slug, name, created_at, updated_at) VALUES (1, 'p', 'P', 0, 0)`).run();
    db.prepare(`INSERT INTO documents (project_id, slug, title, category, body_md, created_at, updated_at) VALUES (1, 'd', 'D', 'notes', 'x', 0, 0)`).run();
    db.prepare(`DELETE FROM projects WHERE id = 1`).run();
    expect(db.prepare(`SELECT COUNT(*) AS c FROM documents`).get()).toEqual({ c: 0 });
  });
  it('keeps FTS index in sync via triggers', () => {
    const db = openDb(':memory:');
    db.prepare(`INSERT INTO documents (id, project_id, slug, title, category, body_md, created_at, updated_at) VALUES (7, NULL, 'g', 'Guide', 'guidelines', 'deploy with caddy', 0, 0)`).run();
    const hit = db.prepare(`SELECT rowid FROM documents_fts WHERE documents_fts MATCH 'caddy'`).all();
    expect(hit).toEqual([{ rowid: 7 }]);
    db.prepare(`UPDATE documents SET body_md = 'deploy with nginx' WHERE id = 7`).run();
    expect(db.prepare(`SELECT rowid FROM documents_fts WHERE documents_fts MATCH 'caddy'`).all()).toEqual([]);
    expect(db.prepare(`SELECT rowid FROM documents_fts WHERE documents_fts MATCH 'nginx'`).all()).toEqual([{ rowid: 7 }]);
    db.prepare(`DELETE FROM documents WHERE id = 7`).run();
    expect(db.prepare(`SELECT rowid FROM documents_fts WHERE documents_fts MATCH 'nginx'`).all()).toEqual([]);
  });
  it('enforces unique secret name per workspace for globals', () => {
    const db = openDb(':memory:');
    db.prepare(`INSERT INTO workspaces (slug, name, created_at, updated_at) VALUES ('other', 'Other', 0, 0)`).run();
    const ins = db.prepare(`INSERT INTO secrets (project_id, workspace_id, name, dek_wrapped, key_version, created_at, updated_at) VALUES (?, ?, 'A', x'00', 1, 0, 0)`);
    ins.run(null, 1);
    expect(() => ins.run(null, 1)).toThrow(/UNIQUE/);
    expect(() => ins.run(null, 2)).not.toThrow();
  });
});

describe('migration 8', () => {
  it('adds admin.twofactor_by_admin defaulting to 0 for existing users', () => {
    const db = new Database(':memory:');
    db.exec(`CREATE TABLE schema_migrations (id INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`);
    for (const m of MIGRATIONS.filter((x) => x.id <= 7)) {
      db.exec(m.sql);
      db.prepare(`INSERT INTO schema_migrations (id, applied_at) VALUES (?, 0)`).run(m.id);
    }
    db.prepare(`INSERT INTO admin (id, username, password_hash, created_at) VALUES (1, 'a', 'h', 0)`).run();
    expect(runMigrations(db)).toBe(2); // 8 + 9
    expect(db.prepare(`SELECT twofactor_by_admin AS v FROM admin WHERE id = 1`).get()).toEqual({ v: 0 });
  });
});
