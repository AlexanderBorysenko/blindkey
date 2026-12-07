import { defaultSensitive, PERMS, secretLookingKey, urlWithPassword, type Perm, type SecretInput } from '@blindkey/shared';
import type { AppContext } from '../http/context.js';
import { assertScope, hasScope, type Actor, type Principal } from '../auth/principal.js';
import { accessFor, hasPerm, type Access } from '../auth/access.js';
import { AppError, ConflictError, ForbiddenError, NotFoundError, PermissionError } from '../errors.js';
import { getProjectBySlug, type ProjectRow } from '../repos/projects.js';
import { createSecret, deleteSecret, getSecretMeta, listFieldVersions, listSecrets, restoreFieldVersion, revealAllFields, revealField, updateSecret, type FieldVersion, type SecretEditPatch, type SecretMeta } from '../repos/secrets.js';
import { listAuditForTarget, type AuditRow } from '../repos/audit.js';
import { publicSecret, type PublicSecret } from '../http/serialize.js';
import { auditAs } from './common.js';

/** Where a call points: a project, or the globals of one workspace. Invisible projects/workspaces are a 404. */
interface Target {
  project: ProjectRow | null;
  workspaceId: number;
}

function targetOf(ctx: AppContext, access: Access, projectSlug: string | null, workspaceSlug: string | null | undefined): Target {
  if (projectSlug !== null) {
    const project = access.project(getProjectBySlug(ctx.db, projectSlug));
    return { project, workspaceId: project.workspace_id };
  }
  return { project: null, workspaceId: access.resolveGlobalWorkspace(workspaceSlug).id };
}

function lookup(ctx: AppContext, t: Target, name: string): SecretMeta | null {
  return getSecretMeta(ctx.db, ctx.ring, t.project?.id ?? null, name, t.workspaceId);
}

/** The secret and the caller's effective perms on it; missing and invisible are the same 404. */
function mustGet(ctx: AppContext, access: Access, t: Target, name: string): { secret: SecretMeta; perms: Perm[] } {
  const secret = lookup(ctx, t, name);
  if (!secret) throw new NotFoundError('secret not found');
  return { secret, perms: access.secret(secret) };
}

/** Non-sensitive values show only with `public.read` and a token scope that reads secrets at all. */
function showValues(principal: Principal, perms: readonly Perm[]): boolean {
  return hasPerm(perms, 'public.read') && (hasScope(principal, 'secrets:meta') || hasScope(principal, 'secrets:reveal'));
}

/** Slug of the workspace a project-less call addresses (explicit, else inferred; 400 when ambiguous). */
export function resolveGlobalWorkspaceSlug(ctx: AppContext, principal: Principal, workspaceSlug?: string | null): string {
  return accessFor(ctx.db, principal).resolveGlobalWorkspace(workspaceSlug).slug;
}

/** The secret if it exists AND the caller may see it (else null) — callers must not tell the two apart. */
export function findVisibleSecretFor(ctx: AppContext, principal: Principal, projectSlug: string | null, name: string, workspaceSlug?: string | null): SecretMeta | null {
  const access = accessFor(ctx.db, principal);
  const t = targetOf(ctx, access, projectSlug, workspaceSlug);
  const secret = lookup(ctx, t, name);
  return secret && access.secretVisible(secret) ? secret : null;
}

export function listSecretsFor(ctx: AppContext, principal: Principal, projectSlug: string | null, workspaceSlug?: string | null): PublicSecret[] {
  assertScope(principal, 'secrets:meta');
  const access = accessFor(ctx.db, principal);
  const t = targetOf(ctx, access, projectSlug, workspaceSlug);
  return listSecrets(ctx.db, ctx.ring, t.project?.id ?? null, t.workspaceId)
    .filter((s) => access.secretVisible(s))
    .map((s) => publicSecret(s, showValues(principal, access.secretPerms(s))));
}

export function getSecretFor(ctx: AppContext, principal: Principal, projectSlug: string | null, name: string, workspaceSlug?: string | null): PublicSecret {
  assertScope(principal, 'secrets:meta');
  const access = accessFor(ctx.db, principal);
  const { secret, perms } = mustGet(ctx, access, targetOf(ctx, access, projectSlug, workspaceSlug), name);
  return publicSecret(secret, showValues(principal, perms));
}

/**
 * Recent audit rows for one secret, for the secret page's "recent access" panel. Reuses the
 * same scope/permission resolution as `getSecretFor` (so a non-admin scoped to another project
 * still gets NotFoundError rather than leaking existence), and additionally requires the `admin`
 * scope: the audit log is admin-only, unlike secret metadata.
 *
 * Bounded by the secret's own `created_at`: `secrets.id` has no `AUTOINCREMENT`, so a deleted
 * secret's id can be reused by a later one, and without this bound the newer secret's page would
 * show its predecessor's audit rows (a history leak across reused ids).
 */
export function recentSecretAccessFor(ctx: AppContext, principal: Principal, projectSlug: string | null, name: string, limit = 5, workspaceSlug?: string | null): AuditRow[] {
  assertScope(principal, 'secrets:meta');
  const access = accessFor(ctx.db, principal);
  const { secret } = mustGet(ctx, access, targetOf(ctx, access, projectSlug, workspaceSlug), name);
  assertScope(principal, 'admin');
  // Super users see every row; everyone else only their own actions and those of workspaces they own.
  const visibleTo = principal.isSuper ? undefined : { userId: principal.userId, ownedWorkspaceIds: access.ownedWorkspaceIds() };
  return listAuditForTarget(ctx.db, 'secret', secret.id, limit, secret.created_at, visibleTo);
}

export function revealFieldFor(ctx: AppContext, actor: Actor, projectSlug: string | null, name: string, key: string, workspaceSlug?: string | null): string {
  if (!hasScope(actor.principal, 'secrets:meta') && !hasScope(actor.principal, 'secrets:reveal')) {
    throw new ForbiddenError('secrets:meta');
  }
  const access = accessFor(ctx.db, actor.principal);
  const { secret, perms } = mustGet(ctx, access, targetOf(ctx, access, projectSlug, workspaceSlug), name);
  const field = secret.fields.find((f) => f.key === key);
  if (!field) throw new NotFoundError('field not found');
  assertScope(actor.principal, field.sensitive ? 'secrets:reveal' : 'secrets:meta');
  const needed: Perm = field.sensitive ? 'protected.read' : 'public.read';
  if (!hasPerm(perms, needed)) throw new PermissionError(needed);
  const value = revealField(ctx.db, ctx.ring, secret.id, key);
  if (value === null) throw new NotFoundError('field not found');
  if (field.sensitive) auditAs(ctx, actor, { action: 'secret.reveal', target_type: 'secret', target_id: secret.id, workspace_id: secret.workspace_id, field_key: key });
  return value;
}

export function revealAllFor(ctx: AppContext, actor: Actor, projectSlug: string | null, name: string, workspaceSlug?: string | null): { name: string; fields: Record<string, string> } {
  assertScope(actor.principal, 'secrets:reveal');
  const access = accessFor(ctx.db, actor.principal);
  const { secret, perms } = mustGet(ctx, access, targetOf(ctx, access, projectSlug, workspaceSlug), name);
  // Every field comes back, so both halves of the read permission are needed.
  for (const needed of ['protected.read', 'public.read'] as const) {
    if (!hasPerm(perms, needed)) throw new PermissionError(needed);
  }
  const fields: Record<string, string> = {};
  for (const f of revealAllFields(ctx.db, ctx.ring, secret.id)) {
    fields[f.key] = f.value;
    if (f.sensitive) auditAs(ctx, actor, { action: 'secret.reveal', target_type: 'secret', target_id: secret.id, workspace_id: secret.workspace_id, field_key: f.key });
  }
  return { name: secret.name, fields };
}

/**
 * Substitution-only secret access (spec §1.2): `POST .../secrets/:name/use`. Returns field values
 * to the caller (unlike `secrets:meta`), but only for `secrets:use` or `secrets:reveal` — an agent
 * token can hold `secrets:use` but never `secrets:reveal`, so this is the only way it ever sees a
 * value, and only for immediate substitution (exec/write/env), never surfaced via the reveal
 * endpoints (Review Focus 1: those still require `secrets:reveal`). The user behind the token
 * needs the `cli` permission on the secret (or full read: protected.read + public.read).
 *
 * Audits one `secret.used` row per call with `{ purpose, fields: [keys], agent }` — never values.
 */
export function useSecretFor(
  ctx: AppContext,
  actor: Actor,
  projectSlug: string | null,
  name: string,
  purpose: 'exec' | 'write' | 'env',
  fields?: string[],
  workspaceSlug?: string | null,
): { name: string; fields: Record<string, string>; sensitive: string[] } {
  if (!hasScope(actor.principal, 'secrets:use') && !hasScope(actor.principal, 'secrets:reveal')) {
    throw new ForbiddenError('secrets:use');
  }
  const access = accessFor(ctx.db, actor.principal);
  const { secret, perms } = mustGet(ctx, access, targetOf(ctx, access, projectSlug, workspaceSlug), name);
  if (!hasPerm(perms, 'cli') && !(hasPerm(perms, 'protected.read') && hasPerm(perms, 'public.read'))) throw new PermissionError('cli');
  const knownKeys = new Set(secret.fields.map((f) => f.key));
  const wanted = fields ?? secret.fields.map((f) => f.key);
  for (const key of wanted) {
    if (!knownKeys.has(key)) throw new NotFoundError('field not found');
  }
  const values = new Map(revealAllFields(ctx.db, ctx.ring, secret.id).map((f) => [f.key, f.value]));
  const result: Record<string, string> = {};
  for (const key of wanted) result[key] = values.get(key)!;
  auditAs(ctx, actor, { action: 'secret.used', target_type: 'secret', target_id: secret.id, workspace_id: secret.workspace_id, meta: { purpose, fields: wanted, agent: actor.principal.agent } });
  // Which of the returned keys are sensitive, so a client redacts only those from command output.
  const sensitive = secret.fields.filter((f) => f.sensitive && wanted.includes(f.key)).map((f) => f.key);
  return { name: secret.name, fields: result, sensitive };
}

/** 403 `forbidden` raised where `secrets:meta-write` is not enough — a sensitive field would be created, touched or removed (spec §1.1). */
const SENSITIVE_FORBIDDEN = () => new AppError(403, 'forbidden', 'sensitive fields need secrets:write');

/**
 * Without `secrets:write`, `sensitive: false` is honoured only for keys that do not look like a
 * credential (`secretLookingKey`): otherwise meta-write could create a visible `password` field,
 * ask the user to fill it in, and read the value back through list_secrets.
 */
function assertNoVisibleSecretLookingKey(fields: { key: string; value?: string; sensitive?: boolean }[]): void {
  for (const f of fields) {
    if (f.sensitive === false && secretLookingKey(f.key)) {
      throw new AppError(403, 'forbidden', `field "${f.key}" looks like a credential and must stay sensitive`);
    }
    // A non-sensitive value is readable through list_secrets and unmasked in exec output, so a URL
    // with an embedded password (`postgres://u:PASS@h`) must go through a sensitive field instead.
    const visible = f.sensitive === false || (f.sensitive === undefined && !defaultSensitive(f.key));
    if (visible && f.value !== undefined && urlWithPassword(f.value)) {
      throw new AppError(403, 'forbidden', `field "${f.key}" contains a URL with a password; store it as a sensitive field`);
    }
  }
}

/**
 * `secrets:meta-write` (spec §1.1) may create a secret only when every field resolves to
 * non-sensitive (explicit `sensitive: false`, or a key outside `NON_SENSITIVE_KEYS` defaulting
 * to sensitive would fail this).
 */
function assertMetaWriteCreateAllowed(input: SecretInput): void {
  assertNoVisibleSecretLookingKey(input.fields);
  const hasSensitive = input.fields.some((f) => f.sensitive ?? defaultSensitive(f.key));
  if (hasSensitive) throw SENSITIVE_FORBIDDEN();
}

/**
 * `secrets:meta-write` may PATCH name/description/tags/order freely, and `fields`/`removeFields`
 * only for keys that are non-sensitive both before and after the patch (Review Focus 2: flipping
 * a field from non-sensitive to sensitive, or touching/adding/removing a sensitive field, is
 * refused — that always needs `secrets:write`).
 *
 * A key listed in both `removeFields` and `fields` is rejected outright: the repo runs the
 * delete before the upsert (`updateSecret` in repos/secrets.ts), so by the time it resolves the
 * re-added field's default sensitivity, the row is already gone and `defaultSensitive` decides
 * alone — a meta-write patch could otherwise "remove" a sensitive field and immediately
 * "re-add" it with an attacker-chosen value, silently overwriting a secret it can't read. Guarded
 * two ways: the explicit overlap check below, and (mirroring that same delete-then-upsert order)
 * a re-added key's `willBeSensitive` never falls back to its pre-patch sensitivity.
 */
function assertMetaWritePatchAllowed(existing: SecretMeta, patch: SecretEditPatch): void {
  assertNoVisibleSecretLookingKey(patch.fields ?? []);
  const priorSensitive = new Map(existing.fields.map((f) => [f.key, f.sensitive]));
  const removed = new Set(patch.removeFields ?? []);
  for (const f of patch.fields ?? []) {
    if (removed.has(f.key)) throw SENSITIVE_FORBIDDEN();
    const wasSensitive = priorSensitive.get(f.key) ?? false;
    const priorForDefault = removed.has(f.key) ? undefined : priorSensitive.get(f.key);
    const willBeSensitive = f.sensitive ?? priorForDefault ?? defaultSensitive(f.key);
    if (wasSensitive || willBeSensitive) throw SENSITIVE_FORBIDDEN();
  }
  for (const k of removed) {
    if (priorSensitive.get(k)) throw SENSITIVE_FORBIDDEN();
  }
  // A carried field is touched too: it may not be, or become, sensitive, nor take a credential-looking key while visible.
  const carry = patch.carryFields ?? [];
  assertNoVisibleSecretLookingKey(carry.map((c) => ({ key: c.to, sensitive: c.sensitive ?? false })));
  for (const c of carry) {
    if (priorSensitive.get(c.from) !== false || c.sensitive === true || removed.has(c.from)) throw SENSITIVE_FORBIDDEN();
  }
}

/**
 * How a write may proceed. Full (any field, sensitive included) needs the `secrets:write` scope AND
 * `protected.write`; otherwise it is a meta write — scope `secrets:meta-write` (or `secrets:write`)
 * plus `public.write` — and the sensitive-field guards above apply.
 */
function writeMode(principal: Principal, perms: readonly Perm[]): 'full' | 'meta' {
  if (hasScope(principal, 'secrets:write') && hasPerm(perms, 'protected.write')) return 'full';
  if (!hasScope(principal, 'secrets:meta-write') && !hasScope(principal, 'secrets:write')) throw new ForbiddenError('secrets:meta-write');
  if (!hasPerm(perms, 'public.write')) throw new PermissionError('public.write');
  return 'meta';
}

/** The scope half of a write, checked before anything is looked up (so a scope error never depends on the data). */
function assertWriteScope(principal: Principal): void {
  if (!hasScope(principal, 'secrets:meta-write') && !hasScope(principal, 'secrets:write')) throw new ForbiddenError('secrets:meta-write');
}

export function createSecretFor(ctx: AppContext, actor: Actor, projectSlug: string | null, input: SecretInput, workspaceSlug?: string | null): PublicSecret {
  assertWriteScope(actor.principal);
  const access = accessFor(ctx.db, actor.principal);
  const t = targetOf(ctx, access, projectSlug, workspaceSlug);
  // A project secret needs a project-level grant; globals are created by workspace owners only.
  const perms = t.project ? access.projectPerms(t.project) : access.owns(t.workspaceId) ? [...PERMS] : [];
  if (writeMode(actor.principal, perms) === 'meta') assertMetaWriteCreateAllowed(input);
  // An agent never stores a credential-looking key (or a URL with a password) as a visible field, write access or not.
  else if (actor.principal.agent) assertAgentKeepsSensitivity(null, input.fields);
  const s = createSecret(ctx.db, ctx.ring, { ...input, projectId: t.project?.id ?? null, workspaceId: t.workspaceId });
  auditAs(ctx, actor, { action: 'secret.create', target_type: 'secret', target_id: s.id, workspace_id: s.workspace_id, meta: { name: s.name, keys: s.fields.map((f) => f.key) } });
  return publicSecret(s, showValues(actor.principal, access.secretPerms(s)));
}

/**
 * An agent replaces or removes a sensitive field that already exists only when it says so (`overwrite: true`): a
 * name clash must never silently replace a stored secret value (the replaced value is kept as a version either
 * way). Renaming the secret counts too: it would free the name for a secret with values the agent chose.
 * Non-sensitive fields are visible anyway and stay freely editable (upsert_secret_meta has no overwrite flag).
 */
function assertAgentOverwriteAllowed(principal: Principal, existing: SecretMeta, patch: SecretEditPatch): void {
  if (!principal.agent || patch.overwrite === true) return;
  const sensitive = new Set(existing.fields.filter((f) => f.sensitive).map((f) => f.key));
  const touched = [...(patch.fields ?? []).map((f) => f.key), ...(patch.removeFields ?? [])].filter((k) => sensitive.has(k));
  if (touched.length > 0) {
    throw new ConflictError(`field "${touched[0]}" already exists; pass overwrite: true to replace it (the old value is kept as a version)`);
  }
  if (patch.name !== undefined && patch.name !== existing.name) {
    throw new ConflictError('renaming a secret needs overwrite: true');
  }
}

/**
 * An agent with `secrets:write` (full mode) still never makes a value visible that should not be: it cannot lower
 * a field's sensitivity (a later value typed by a person would then show in list_secrets), nor store a
 * credential-looking key or a URL with a password as a visible field. Visibility is resolved the way the repo
 * resolves it: explicit flag, else the field's current sensitivity, else the key's default.
 */
function assertAgentKeepsSensitivity(existing: SecretMeta | null, fields: { key: string; value?: string; sensitive?: boolean }[]): void {
  const prior = new Map((existing?.fields ?? []).map((f) => [f.key, f.sensitive]));
  for (const f of fields) {
    if (prior.get(f.key) === true && f.sensitive === false) {
      throw new AppError(403, 'forbidden', `field "${f.key}" is sensitive; an agent cannot make it visible`);
    }
  }
  assertNoVisibleSecretLookingKey(fields.map((f) => ({ ...f, sensitive: f.sensitive ?? prior.get(f.key) ?? defaultSensitive(f.key) })));
}

export function updateSecretFor(ctx: AppContext, actor: Actor, projectSlug: string | null, name: string, patchInput: SecretEditPatch, workspaceSlug?: string | null): PublicSecret {
  assertWriteScope(actor.principal);
  const access = accessFor(ctx.db, actor.principal);
  const { secret: existing, perms } = mustGet(ctx, access, targetOf(ctx, access, projectSlug, workspaceSlug), name);
  const { overwrite: _overwrite, ...patch } = patchInput;
  if (writeMode(actor.principal, perms) === 'meta') assertMetaWritePatchAllowed(existing, patch);
  else if (actor.principal.agent) assertAgentKeepsSensitivity(existing, patch.fields ?? []);
  assertAgentOverwriteAllowed(actor.principal, existing, patchInput);
  // Un-locking a carried field makes its stored value readable, so it needs the same right as revealing it.
  for (const c of patch.carryFields ?? []) {
    const prior = existing.fields.find((f) => f.key === c.from);
    if (prior?.sensitive && c.sensitive === false && !hasPerm(perms, 'protected.read')) throw new PermissionError('protected.read');
  }
  const s = updateSecret(ctx.db, ctx.ring, existing.id, patch);
  auditAs(ctx, actor, {
    action: 'secret.update',
    target_type: 'secret',
    target_id: s.id,
    workspace_id: s.workspace_id,
    meta: {
      fields: patch.fields?.map((f) => f.key) ?? [],
      removed: patch.removeFields ?? [],
      // Keys only, never values: which carried fields changed key, and which only changed sensitivity.
      ...(patch.carryFields?.length
        ? {
            renamed: patch.carryFields.filter((c) => c.from !== c.to).map((c) => ({ from: c.from, to: c.to })),
            resensitized: patch.carryFields.filter((c) => c.sensitive !== undefined).map((c) => c.to),
          }
        : {}),
      meta: Object.keys(patch).filter((k) => k !== 'fields' && k !== 'removeFields' && k !== 'carryFields'),
      ...(actor.principal.agent ? { agent: true } : {}),
    },
  });
  return publicSecret(s, showValues(actor.principal, perms));
}

export function deleteSecretFor(ctx: AppContext, actor: Actor, projectSlug: string | null, name: string, workspaceSlug?: string | null): void {
  assertScope(actor.principal, 'secrets:write');
  // Agents may write values but never delete a secret: deleting drops its whole history with it.
  if (actor.principal.agent) throw new AppError(403, 'forbidden', 'agents cannot delete secrets');
  const access = accessFor(ctx.db, actor.principal);
  const t = targetOf(ctx, access, projectSlug, workspaceSlug);
  const { secret: existing, perms } = mustGet(ctx, access, t, name);
  if (!hasPerm(perms, 'protected.write')) throw new PermissionError('protected.write');
  deleteSecret(ctx.db, t.project?.id ?? null, name, t.workspaceId);
  auditAs(ctx, actor, { action: 'secret.delete', target_type: 'secret', target_id: existing.id, workspace_id: existing.workspace_id, meta: { name } });
}

/** Previous values are for people only: an agent never lists or restores them. Needs `protected.write`. */
function assertVersionAccess(principal: Principal, perms: readonly Perm[]): void {
  if (principal.agent) throw new AppError(403, 'forbidden', 'agents cannot use secret versions');
  assertScope(principal, 'secrets:write');
  if (!hasPerm(perms, 'protected.write')) throw new PermissionError('protected.write');
}

export function listFieldVersionsFor(ctx: AppContext, principal: Principal, projectSlug: string | null, name: string, workspaceSlug?: string | null): FieldVersion[] {
  const access = accessFor(ctx.db, principal);
  const { secret, perms } = mustGet(ctx, access, targetOf(ctx, access, projectSlug, workspaceSlug), name);
  assertVersionAccess(principal, perms);
  return listFieldVersions(ctx.db, secret.id);
}

export function restoreFieldVersionFor(ctx: AppContext, actor: Actor, projectSlug: string | null, name: string, versionId: number, workspaceSlug?: string | null): void {
  const access = accessFor(ctx.db, actor.principal);
  const { secret, perms } = mustGet(ctx, access, targetOf(ctx, access, projectSlug, workspaceSlug), name);
  assertVersionAccess(actor.principal, perms);
  const key = restoreFieldVersion(ctx.db, secret.id, versionId);
  auditAs(ctx, actor, { action: 'secret.restore', target_type: 'secret', target_id: secret.id, workspace_id: secret.workspace_id, field_key: key, meta: { name: secret.name, version: versionId } });
}
