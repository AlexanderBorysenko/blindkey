import type { Db } from '../db/connection.js';
import { now } from './util.js';

export interface AuditEntry {
  actor_type: 'admin' | 'token';
  actor_id: number | null;
  action: string;
  target_type?: string | null;
  target_id?: number | null;
  field_key?: string | null;
  /** The workspace the event concerns, when known (drives who may see the row). */
  workspace_id?: number | null;
  ip?: string;
  user_agent?: string;
  meta?: Record<string, unknown> | null;
}

export interface AuditRow {
  id: number;
  ts: number;
  actor_type: 'admin' | 'token';
  actor_id: number | null;
  action: string;
  target_type: string | null;
  target_id: number | null;
  field_key: string | null;
  workspace_id: number | null;
  ip: string;
  user_agent: string;
  meta: Record<string, unknown> | null;
}

/** The user agent is client-supplied and stored on every row, public routes included: keep only a recognisable head. */
const MAX_USER_AGENT = 512;

export function writeAudit(db: Db, e: AuditEntry, ts: number = now()): number {
  const info = db
    .prepare(
      `INSERT INTO audit_log (ts, actor_type, actor_id, action, target_type, target_id, field_key, workspace_id, ip, user_agent, meta)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(ts, e.actor_type, e.actor_id, e.action, e.target_type ?? null, e.target_id ?? null, e.field_key ?? null, e.workspace_id ?? null, e.ip ?? '', (e.user_agent ?? '').slice(0, MAX_USER_AGENT), e.meta ? JSON.stringify(e.meta) : null);
  return Number(info.lastInsertRowid);
}

export interface AuditQuery {
  limit?: number;
  /** exclusive upper bound on audit row id (cursor) */
  before?: number;
  action?: string;
  actorType?: string;
  /** Limits rows to what one user may see: their own actions (and their tokens') and rows of workspaces they own. Omit for everything. */
  visibleTo?: { userId: number; ownedWorkspaceIds: number[] };
}

/** SQL fragment + params for `AuditQuery.visibleTo`. */
function visibleToClause(v: { userId: number; ownedWorkspaceIds: number[] }): { sql: string; params: unknown[] } {
  const ws = v.ownedWorkspaceIds.length ? ` OR workspace_id IN (${v.ownedWorkspaceIds.map(() => '?').join(',')})` : '';
  return {
    // User and token ids are reused after a delete (no AUTOINCREMENT), so a row only counts as "theirs"
    // when it is not older than the user (or the token) it names: no inheriting a predecessor's history.
    sql: `((actor_type = 'admin' AND actor_id = ? AND ts >= (SELECT created_at FROM admin WHERE id = ?))
      OR (actor_type = 'token' AND EXISTS (SELECT 1 FROM api_tokens t WHERE t.id = audit_log.actor_id AND t.user_id = ? AND audit_log.ts >= t.created_at))${ws})`,
    params: [v.userId, v.userId, v.userId, ...v.ownedWorkspaceIds],
  };
}

type RawAuditRow = Omit<AuditRow, 'meta'> & { meta: string | null };

function mapAuditRow(r: RawAuditRow): AuditRow {
  return { ...r, meta: r.meta ? (JSON.parse(r.meta) as Record<string, unknown>) : null };
}

export function listAudit(db: Db, q: AuditQuery): AuditRow[] {
  const where: string[] = [];
  const params: unknown[] = [];
  if (q.before !== undefined) { where.push('id < ?'); params.push(q.before); }
  if (q.action) { where.push('action = ?'); params.push(q.action); }
  if (q.actorType) { where.push('actor_type = ?'); params.push(q.actorType); }
  if (q.visibleTo) {
    const c = visibleToClause(q.visibleTo);
    where.push(c.sql);
    params.push(...c.params);
  }
  const limit = Math.min(Math.max(q.limit ?? 100, 1), 1000);
  const sql = `SELECT id, ts, actor_type, actor_id, action, target_type, target_id, field_key, workspace_id, ip, user_agent, meta FROM audit_log
    ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY ts DESC, id DESC LIMIT ?`;
  const rows = db.prepare(sql).all(...params, limit) as RawAuditRow[];
  return rows.map(mapAuditRow);
}

/**
 * Recent audit rows for one target (e.g. a secret), newest first. Used by the secret page's
 * "recent access" panel.
 *
 * `sinceTs`, when given, adds `AND ts >= ?`: `target_id` is not guaranteed unique across the
 * lifetime of a row's target (e.g. `secrets.id` is `INTEGER PRIMARY KEY` without `AUTOINCREMENT`,
 * so a deleted secret's id can be reused by a later one), so a caller that can be reused this way
 * must bound the query by its own creation time to avoid showing a predecessor's audit history.
 */
export function listAuditForTarget(
  db: Db,
  targetType: string,
  targetId: number,
  limit = 5,
  sinceTs?: number,
  visibleTo?: { userId: number; ownedWorkspaceIds: number[] },
): AuditRow[] {
  const lim = Math.min(Math.max(limit, 1), 50);
  const where = ['target_type = ?', 'target_id = ?'];
  const params: unknown[] = [targetType, targetId];
  if (sinceTs !== undefined) {
    where.push('ts >= ?');
    params.push(sinceTs);
  }
  if (visibleTo) {
    const c = visibleToClause(visibleTo);
    where.push(c.sql);
    params.push(...c.params);
  }
  const rows = db
    .prepare(
      `SELECT id, ts, actor_type, actor_id, action, target_type, target_id, field_key, workspace_id, ip, user_agent, meta
       FROM audit_log WHERE ${where.join(' AND ')} ORDER BY ts DESC, id DESC LIMIT ?`,
    )
    .all(...params, lim) as RawAuditRow[];
  return rows.map(mapAuditRow);
}
