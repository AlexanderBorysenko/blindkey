import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { DOC_CATEGORIES, PROJECT_STATUSES, projectCreateSchema, secretRequestPath, secretInputSchema, secretKeySchema, secretNameSchema, secretPatchSchema, slugSchema, tagsSchema, type Scope } from '@blindkey/shared';
import type { AppContext } from './context.js';
import { actorOf, originOf, parseBody } from './helpers.js';
import { hasScope, type Actor, type Principal } from '../auth/principal.js';
import { AppError } from '../errors.js';
import { createProjectFor, getProjectDetailFor, listProjectsFor, listWorkspacesFor, updateProjectFor } from '../services/projects.js';
import { listDocumentsFor, readDocumentFor, writeDocumentFor } from '../services/documents.js';
import { createSecretFor, findVisibleSecretFor, listSecretsFor, resolveGlobalWorkspaceSlug, updateSecretFor } from '../services/secrets.js';
import { loadProjectFor } from '../services/common.js';
import { searchFor } from '../services/search.js';

const INSTRUCTIONS = `blindkey stores project documentation and named secrets.
Secret VALUES are never returned through MCP: only names, descriptions, tags and field keys (with a "sensitive" flag).
Values are consumed ONLY via the Blindkey CLI — never any other way:
  blindkey secret exec <project|global> "<name>" -- <command>   # fields injected as BLINDKEY_<KEY> env vars
  blindkey secret write <project|global> "<name>" <field> --out <path> --mode 600
  blindkey secret env <project|global> "<name>" --out .env
Everything lives in a workspace. Tools that take "project" address the globals of a workspace when it is omitted; pass
"workspace" (a slug from list_workspaces) to pick one — it may be left out when you can see only one.
Documents reference secrets with {{secret:Name}}, {{secret:global/Name}} or {{secret:<project-slug>/Name}}. Never paste secret values into documents.
create_project creates a project (needs projects:create and ownership of the workspace; pass "workspace" unless you own just one); it is added to your own token's projects at once.
update_project changes name/status/tags/summary (needs projects:write). upsert_secret_meta creates or patches a
secret's non-sensitive fields (needs secrets:meta-write); a field may be declared sensitive:false unless its key
looks like a credential — anything sensitive is refused. To get a sensitive value
in front of the user, call secret_request_link for a prefilled admin-UI link (it points at the new-secret form for a
name that doesn't exist yet, or the existing secret's edit page otherwise), hand it to them, then call list_secrets
to confirm once they've submitted it.
write_secret stores values you already have (one you were given, generated, or read from a command's output) when your
token holds secrets:write (the user opts in on the connect page). It is write-only: you still never read values back.
A field that already exists is replaced only with overwrite:true (the old value is kept as a restorable version).
For a value you should not see (generated, or piped from another command), prefer the CLI, which reads it from stdin:
  <command producing the value> | blindkey secret set <project|global> "<name>" <field> --create [--overwrite]
Without secrets:write, or when only the user knows the value, use secret_request_link.`;

/** Any scope that touches secrets at all — the minimum bar for `secret_request_link` (spec §1.5: "any secrets scope"). */
const SECRETS_SCOPES: Scope[] = ['secrets:meta', 'secrets:meta-write', 'secrets:reveal', 'secrets:use', 'secrets:write'];

function assertAnySecretsScope(principal: Principal): void {
  if (!SECRETS_SCOPES.some((s) => hasScope(principal, s))) {
    throw new AppError(403, 'missing_scope', 'requires any secrets scope', { scopes: SECRETS_SCOPES });
  }
}

type ToolResult = { content: { type: 'text'; text: string }[]; isError?: boolean };

function ok(value: unknown): ToolResult {
  return { content: [{ type: 'text', text: typeof value === 'string' ? value : JSON.stringify(value, null, 2) }] };
}

function fail(err: unknown): ToolResult {
  const text = err instanceof AppError ? `${err.code}: ${err.message} ${JSON.stringify(err.details)}` : 'internal error';
  return { content: [{ type: 'text', text }], isError: true };
}

function run(fn: () => unknown): ToolResult {
  try {
    return ok(fn());
  } catch (err) {
    return fail(err);
  }
}

export function buildMcpServer(ctx: AppContext, actor: Actor, origin: string): McpServer {
  const server = new McpServer({ name: 'blindkey', version: '0.1.0' }, { instructions: INSTRUCTIONS });
  const p = actor.principal;

  server.registerTool(
    'list_workspaces',
    { description: 'List the workspaces visible to this token (slug, name, role owner|member).', inputSchema: {} },
    async () => run(() => listWorkspacesFor(ctx, p)),
  );

  server.registerTool(
    'list_projects',
    { description: 'List projects visible to this token (slug, name, status, tags, summary).', inputSchema: {} },
    async () => run(() => listProjectsFor(ctx, p)),
  );

  server.registerTool(
    'get_project',
    { description: 'Get a project with its document index and secret metadata (no sensitive values).', inputSchema: { slug: slugSchema } },
    async ({ slug }) => run(() => getProjectDetailFor(ctx, p, slug)),
  );

  server.registerTool(
    'list_documents',
    {
      description: 'List documents of a project (or global documents of a workspace when project is omitted).',
      inputSchema: { project: slugSchema.optional(), workspace: slugSchema.optional() },
    },
    async ({ project, workspace }) => run(() => listDocumentsFor(ctx, p, project ?? null, workspace)),
  );

  server.registerTool(
    'read_document',
    {
      description: 'Read a Markdown document. Omit project for global documents (e.g. "guidelines"). Includes resolved secret refs (keys only).',
      inputSchema: { project: slugSchema.optional(), workspace: slugSchema.optional(), slug: slugSchema },
    },
    async ({ project, workspace, slug }) => run(() => readDocumentFor(ctx, p, project ?? null, slug, true, workspace)),
  );

  server.registerTool(
    'write_document',
    {
      description: 'Create or update a Markdown document. Rejected if it looks like it contains secret values or references unknown secrets; pass force=true to override.',
      inputSchema: {
        project: slugSchema.optional(),
        workspace: slugSchema.optional(),
        slug: slugSchema,
        title: z.string().min(1).max(300),
        category: z.enum(DOC_CATEGORIES),
        body_md: z.string().max(2_000_000),
        force: z.boolean().optional(),
      },
    },
    async ({ project, workspace, slug, title, category, body_md, force }) =>
      run(() => writeDocumentFor(ctx, actor, project ?? null, slug, { title, category, body_md, force: force ?? false }, workspace)),
  );

  server.registerTool(
    'search',
    { description: 'Search project names, document text and secret names. Never searches secret values.', inputSchema: { query: z.string().min(1) } },
    async ({ query }) => run(() => searchFor(ctx, p, query)),
  );

  server.registerTool(
    'list_secrets',
    {
      description: 'List secret metadata for a project (or the globals of a workspace when project omitted): name, description, tags, field keys and non-sensitive values.',
      inputSchema: { project: slugSchema.optional(), workspace: slugSchema.optional() },
    },
    async ({ project, workspace }) => run(() => listSecretsFor(ctx, p, project ?? null, workspace)),
  );

  server.registerTool(
    'update_project',
    {
      description: 'Update a project\'s name, status, tags or summary (never its slug). Requires projects:write.',
      inputSchema: {
        slug: slugSchema,
        name: z.string().min(1).max(200).optional(),
        status: z.enum(PROJECT_STATUSES).optional(),
        tags: tagsSchema.optional(),
        summary: z.string().max(5000).optional(),
      },
    },
    async ({ slug, name, status, tags, summary }) => run(() => updateProjectFor(ctx, actor, slug, { name, status, tags, summary })),
  );

  server.registerTool(
    'create_project',
    {
      description:
        'Create a project. Requires projects:create and ownership of the workspace (omit workspace only if you own exactly one). ' +
        'The new project is added to this token\'s projects immediately, so you can write its documents and secrets straight away.',
      inputSchema: {
        workspace: slugSchema.optional(),
        slug: slugSchema,
        name: z.string().min(1).max(200),
        status: z.enum(PROJECT_STATUSES).optional(),
        tags: tagsSchema.optional(),
        summary: z.string().max(5000).optional(),
      },
    },
    async ({ workspace, slug, name, status, tags, summary }) =>
      run(() => createProjectFor(ctx, actor, parseBody(projectCreateSchema, { workspace, slug, name, status, tags, summary }))),
  );

  server.registerTool(
    'upsert_secret_meta',
    {
      description:
        'Create a secret (project omitted for a workspace global) or patch an existing one\'s description/tags/fields, by name. ' +
        'Requires secrets:meta-write. Fields may only be non-sensitive both before and after: keys that are non-sensitive ' +
        'by default (host, port, url, username, database, public_key), or any other key passed with sensitive:false ' +
        'unless it looks like a credential (pass, secret, token, key, salt, auth, private, ...). Creating or touching a ' +
        'sensitive field is refused with a 403; use secret_request_link instead so the user types the value in.',
      inputSchema: {
        project: slugSchema.optional(),
        workspace: slugSchema.optional(),
        name: secretNameSchema,
        description: z.string().max(5000).optional(),
        tags: tagsSchema.optional(),
        fields: z
          .array(z.object({ key: secretKeySchema, value: z.string().max(1_000_000), sensitive: z.literal(false).optional() }))
          .max(200)
          .optional(),
        // Not an input of this tool: any value is a validation error rather than being silently dropped.
        carryFields: z.never().optional(),
      },
    },
    async ({ project, workspace, name, description, tags, fields }) =>
      run(() => {
        // A secret the caller cannot see counts as missing, so create-vs-update never reveals it.
        const existing = findVisibleSecretFor(ctx, p, project ?? null, name, workspace);
        const fieldInputs = (fields ?? []).map((f) => ({ key: f.key, value: f.value, ...(f.sensitive === false ? { sensitive: false } : {}) }));
        if (!existing) {
          // Validated the same way the UI's create form is (min 1 field, unique keys, size caps):
          // a duplicate key or an empty field list comes back as a validation error, not "internal error".
          const input = parseBody(secretInputSchema, { name, description: description ?? '', tags: tags ?? [], fields: fieldInputs });
          return createSecretFor(ctx, actor, project ?? null, input, workspace);
        }
        const patch = parseBody(secretPatchSchema, {
          ...(description !== undefined ? { description } : {}),
          ...(tags !== undefined ? { tags } : {}),
          ...(fieldInputs.length ? { fields: fieldInputs } : {}),
        });
        return updateSecretFor(ctx, actor, project ?? null, name, patch, workspace);
      }),
  );

  server.registerTool(
    'write_secret',
    {
      description:
        'Store secret values you already have (given to you, generated, or taken from command output): creates the ' +
        'secret (project omitted for a workspace global) or adds fields to an existing one. Requires secrets:write (opt-in ' +
        'by the user when connecting; without it use secret_request_link). Write-only: values are never returned. A field ' +
        'that already exists is replaced only with overwrite:true; the previous value is kept as a version the user can ' +
        'restore. Fields default to sensitive (except host, port, url, username, database, public_key). Agents cannot ' +
        'delete secrets.',
      inputSchema: {
        project: slugSchema.optional(),
        workspace: slugSchema.optional(),
        name: secretNameSchema,
        description: z.string().max(5000).optional(),
        tags: tagsSchema.optional(),
        fields: z
          .array(z.object({ key: secretKeySchema, value: z.string().min(1).max(1_000_000), sensitive: z.boolean().optional() }))
          .min(1)
          .max(200),
        overwrite: z.boolean().optional(),
      },
    },
    async ({ project, workspace, name, description, tags, fields, overwrite }) =>
      run(() => {
        if (!hasScope(p, 'secrets:write')) {
          throw new AppError(403, 'missing_scope', 'write_secret needs secrets:write: ask the user to allow secret writes for this agent, or use secret_request_link');
        }
        const existing = findVisibleSecretFor(ctx, p, project ?? null, name, workspace);
        const fieldInputs = fields.map((f) => ({ key: f.key, value: f.value, ...(f.sensitive === undefined ? {} : { sensitive: f.sensitive }) }));
        if (!existing) {
          const input = parseBody(secretInputSchema, { name, description: description ?? '', tags: tags ?? [], fields: fieldInputs });
          return createSecretFor(ctx, actor, project ?? null, input, workspace);
        }
        const patch = parseBody(secretPatchSchema, {
          ...(description !== undefined ? { description } : {}),
          ...(tags !== undefined ? { tags } : {}),
          fields: fieldInputs,
          ...(overwrite === true ? { overwrite: true } : {}),
        });
        return updateSecretFor(ctx, actor, project ?? null, name, patch, workspace);
      }),
  );

  server.registerTool(
    'secret_request_link',
    {
      description:
        'Build a prefilled admin-UI link for creating or updating a secret\'s values: give this link to the user; they ' +
        'type the values; then call list_secrets to confirm. Points at the new-secret form for a name that does not ' +
        'exist yet, or at that existing secret\'s edit page otherwise (existing fields are left alone; only keys not ' +
        'already on the secret get an empty row to fill in). sensitive:false is honoured only for keys that are ' +
        'non-sensitive by default (host, port, url, username, database, public_key); any other key stays sensitive. ' +
        'Works with any secrets scope. Never returns or asks for a value.',
      inputSchema: {
        project: slugSchema.optional(),
        workspace: slugSchema.optional(),
        name: secretNameSchema,
        description: z.string().max(5000).optional(),
        tags: tagsSchema.optional(),
        keys: z
          .array(z.object({ key: secretKeySchema, sensitive: z.boolean() }))
          .min(1)
          .max(200),
      },
    },
    async ({ project, workspace, name, description, tags, keys }) =>
      run(() => {
        assertAnySecretsScope(p);
        if (project) loadProjectFor(ctx, p, project);
        const existing = findVisibleSecretFor(ctx, p, project ?? null, name, workspace);
        // A global secret's link carries its workspace so the user lands in the right one.
        const ws = project ? undefined : resolveGlobalWorkspaceSlug(ctx, p, workspace);
        return { url: `${origin}${secretRequestPath({ project: project ?? null, workspace: ws, name, exists: Boolean(existing), description, tags, keys })}` };
      }),
  );

  return server;
}

export function registerMcpRoutes(app: FastifyInstance, ctx: AppContext): void {
  app.post('/mcp', async (req, reply) => {
    const actor = actorOf(req);
    const server = buildMcpServer(ctx, actor, originOf(req));
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
    reply.hijack();
    reply.raw.on('close', () => {
      void transport.close().catch(() => {});
      void server.close().catch(() => {});
    });
    try {
      await server.connect(transport);
      await transport.handleRequest(req.raw, reply.raw, req.body);
    } catch (err) {
      req.log.error({ err }, 'mcp request failed');
      if (!reply.raw.headersSent) {
        reply.raw.writeHead(500, { 'content-type': 'application/json' });
        reply.raw.end(JSON.stringify({ error: 'internal' }));
      } else {
        reply.raw.destroy();
      }
    }
  });

  app.get('/mcp', async (_req, reply) => reply.status(405).send({ error: 'method_not_allowed' }));
  app.delete('/mcp', async (_req, reply) => reply.status(405).send({ error: 'method_not_allowed' }));
}
