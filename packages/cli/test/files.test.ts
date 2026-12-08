import { describe, it, expect, beforeAll, afterAll, beforeEach } from 'vitest';
import { mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { BlindkeyClient } from '../src/client.js';
import { normalizeKeyFile, parseMode, runSecretEnv, runSecretWrite } from '../src/commands/files.js';
import { CliError } from '../src/errors.js';
import { makeServer, type ServerFixture } from './helpers.js';

let s: ServerFixture;
let dir: string;
const client = (scopes: Parameters<ServerFixture['token']>[0]) => new BlindkeyClient({ url: s.url, token: s.token(scopes) });

beforeAll(async () => {
  s = await makeServer();
  s.project('acme');
  s.secret('acme', 'DB', [
    { key: 'host', value: 'db.internal' },
    { key: 'password', value: 'hunter2hunter2' },
  ]);
  s.secret('acme', 'SSH', [{ key: 'content', value: '-----BEGIN KEY-----\nabc\n-----END KEY-----\n' }]);
});
afterAll(async () => {
  await s.close();
});
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'blindkey-files-'));
});

describe('parseMode', () => {
  it('parses octal with and without a leading zero', () => {
    expect(parseMode(undefined)).toBe(0o600);
    expect(parseMode('600')).toBe(0o600);
    expect(parseMode('0640')).toBe(0o640);
  });
  it('rejects nonsense', () => {
    expect(() => parseMode('go+rw')).toThrow(CliError);
    expect(() => parseMode('999')).toThrow(CliError);
  });
});

describe('secret write', () => {
  it('writes the raw value with mode 0600', async () => {
    const out = join(dir, 'key.pem');
    const result = await runSecretWrite(client(['secrets:reveal']), 'acme', 'SSH', 'content', { out });
    expect(readFileSync(out, 'utf8')).toBe('-----BEGIN KEY-----\nabc\n-----END KEY-----\n');
    expect(statSync(out).mode & 0o777).toBe(0o600);
    expect(result.text).toContain(out);
    expect(result.text).not.toContain('BEGIN KEY');
  });

  it('refuses to overwrite without --force and exits 2', async () => {
    const out = join(dir, 'key.pem');
    writeFileSync(out, 'existing');
    const err = await runSecretWrite(client(['secrets:reveal']), 'acme', 'SSH', 'content', { out }).catch((e: unknown) => e);
    expect((err as CliError).exitCode).toBe(2);
    expect(readFileSync(out, 'utf8')).toBe('existing');
  });

  it('overwrites with --force and still tightens the mode', async () => {
    const out = join(dir, 'key.pem');
    writeFileSync(out, 'existing', { mode: 0o644 });
    await runSecretWrite(client(['secrets:reveal']), 'acme', 'SSH', 'content', { out, force: true });
    expect(statSync(out).mode & 0o777).toBe(0o600);
    expect(readFileSync(out, 'utf8')).toContain('BEGIN KEY');
  });

  it('replaces the inode on --force so a pre-existing wide-mode file never holds the secret at its old mode', async () => {
    const out = join(dir, 'key.pem');
    writeFileSync(out, 'existing', { mode: 0o644 });
    const before = statSync(out).ino;
    await runSecretWrite(client(['secrets:reveal']), 'acme', 'SSH', 'content', { out, force: true });
    expect(statSync(out).mode & 0o777).toBe(0o600);
    expect(readFileSync(out, 'utf8')).toBe('-----BEGIN KEY-----\nabc\n-----END KEY-----\n');
    expect(statSync(out).ino).not.toBe(before);
  });

  it('honours --mode', async () => {
    const out = join(dir, 'key.pem');
    await runSecretWrite(client(['secrets:reveal']), 'acme', 'SSH', 'content', { out, mode: '640' });
    expect(statSync(out).mode & 0o777).toBe(0o640);
  });
});

describe('normalizeKeyFile', () => {
  it('gives a PEM/OpenSSH key LF line ends and exactly one final newline', () => {
    const want = '-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n';
    expect(normalizeKeyFile('-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----')).toBe(want);
    expect(normalizeKeyFile('-----BEGIN OPENSSH PRIVATE KEY-----\r\nabc\r\n-----END OPENSSH PRIVATE KEY-----\r\n\r\n')).toBe(want);
    expect(normalizeKeyFile(want)).toBe(want);
  });
  it('leaves other values verbatim', () => {
    for (const v of ['hunter2', 'a\r\nb', 'x\n', ' -----BEGIN not a key']) expect(normalizeKeyFile(v)).toBe(v);
  });
});

describe('secret env', () => {
  it('writes key=value lines with the stored keys, mode 0600', async () => {
    const out = join(dir, '.env');
    const result = await runSecretEnv(client(['secrets:reveal']), 'acme', 'DB', { out });
    expect(readFileSync(out, 'utf8')).toBe('host=db.internal\npassword=hunter2hunter2\n');
    expect(statSync(out).mode & 0o777).toBe(0o600);
    expect(result.text).not.toContain('hunter2hunter2');
    expect(JSON.stringify(result.json)).not.toContain('hunter2hunter2');
  });

  it('refuses a multi-line value and points at secret write', async () => {
    const err = await runSecretEnv(client(['secrets:reveal']), 'acme', 'SSH', { out: join(dir, '.env') }).catch((e: unknown) => e);
    expect((err as CliError).message).toMatch(/blindkey secret write/);
    expect((err as CliError).message).not.toContain('BEGIN KEY');
  });

  it('refuses to overwrite without --force', async () => {
    const out = join(dir, '.env');
    writeFileSync(out, 'existing');
    const err = await runSecretEnv(client(['secrets:reveal']), 'acme', 'DB', { out }).catch((e: unknown) => e);
    expect((err as CliError).exitCode).toBe(2);
    expect(readFileSync(out, 'utf8')).toBe('existing');
  });
});
