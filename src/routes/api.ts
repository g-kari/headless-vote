import { Hono, type Context } from "hono";
import { deleteAccountData, deleteWorkspace, listMemberships } from "../account";
import { pollSubmissionSeries, workspaceSubmissionSeries } from "../analytics";
import { actorLabel, listAuditEvents, recordAudit } from "../audit";
import { bearerToken, getSessionUser, optionalVoterIdentity, requireAdmin } from "../auth";
import { ballotCount, dedupLevelOf, hashVoterKey, upsertBallot, type DedupLevel } from "../ballots";
import { bestTextOn, readableOnWhite } from "../color";
import { addTenantOrigin, listTenantOrigins, isAllowedTenantOrigin, removeTenantOrigin } from "../cors";
import { randomId } from "../crypto";
import { resultsToCsv } from "../export";
import {
  assertSchedule,
  canViewPublicResults,
  computeResults,
  getPollRow,
  isClosedForVoting,
  isNotYetOpen,
  jsonBody,
  listOptionRows,
  nowIso,
  optBool,
  optIsoDate,
  optString,
  pollToJson,
  reqString,
} from "../domain";
import { putImageWithQuota } from "../image-quota";
import { ApiError, badRequest, conflict, forbidden, notFound, unauthorized } from "../errors";
import { findActiveApiKey, issueApiKey, limitKeyRotation, listApiKeys, provisionTenant, publicKey, revokeApiKey, rotatePresentedKey } from "../keys";
import { addMember, cancelInvite, inviteMemberByEmail, listInvites, listMembers, removeMember, setMemberRole } from "../members";
import { assertDailyVoteQuota, tenantQuotas } from "../quotas";
import {
  ballotDocument,
  legacyQuestion,
  listQuestionRows,
  parseBallotDocument,
  parseQuestions,
  replaceQuestionStatements,
  resolveAnswers,
  questionTextStatements,
  type QuestionInput,
} from "../questions";
import { CSV_IMPORT_MAX_BYTES, parseQuestionsCsv } from "../csv-import";
import { createObjectStore } from "../platform/objects";
import { selectAuthProvider } from "../platform";
import { assertPlainText, assertSameOriginMutation, isSafeImageKey, normalizeUuid, rateLimitByIp, readBodyLimited, sniffImage } from "../security";
import { createWebhook, disableWebhook, dispatchWebhooks, listWebhooks, WEBHOOK_EVENTS, type WebhookEvent } from "../webhooks";
import { hashPassphrase, verifyPassphrase } from "../passphrase";
import {
  clientIpOf,
  ipMatchesEntries,
  ipRestrictionAvailable,
  isAdminIpAllowed,
  loadIpRestriction,
  saveIpRestriction,
  validateIpEntries,
} from "../ip-restriction";
import { qrSvg } from "../qr";
import { escapeHtml } from "../views";
import type { Env, OptionRow, PollRow, QuestionRow, TenantRow, Variables } from "../types";

export const api = new Hono<{ Bindings: Env; Variables: Variables }>();

/**
 * Per-workspace admin IP allowlist, enforced before any tenant-scoped admin
 * route runs. Only /tenants/:tenantId routes are guarded; the public voting
 * routes (/polls/*) and account routes (/me) are intentionally outside it.
 */
async function adminIpGuard(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  next: () => Promise<void>,
): Promise<void> {
  const tenantId = normalizeUuid(c.req.param("tenantId") ?? "");
  if (tenantId && !(await isAdminIpAllowed(c.env, tenantId, clientIpOf(c)))) {
    throw forbidden("Admin access is not allowed from this IP address");
  }
  await next();
}
api.use("/tenants/:tenantId", adminIpGuard);
api.use("/tenants/:tenantId/*", adminIpGuard);

const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const IMAGE_TYPES: Record<string, string> = {
  "image/png": "png",
  "image/jpeg": "jpg",
  "image/webp": "webp",
  "image/gif": "gif",
};

function originOf(c: { req: { url: string } }): string {
  return new URL(c.req.url).origin;
}

/**
 * Estimated glyph advance (px) for share-image text. Full-width scripts
 * (kana, kanji, hangul, fullwidth forms) advance one em; latin text is
 * narrower. Counting characters instead of width made long full-width
 * titles overflow the 1200px canvas (21 chars x 56px > 1060px usable).
 */
function shareCharWidth(ch: string, fontSize: number): number {
  const cp = ch.codePointAt(0) ?? 0;
  const wide =
    (cp >= 0x1100 && cp <= 0x115f) || // Hangul Jamo
    (cp >= 0x2e80 && cp <= 0xa4cf) || // CJK radicals, kana, kanji
    (cp >= 0xac00 && cp <= 0xd7a3) || // Hangul syllables
    (cp >= 0xf900 && cp <= 0xfaff) || // CJK compatibility ideographs
    (cp >= 0xfe30 && cp <= 0xfe4f) || // CJK compatibility forms
    (cp >= 0xff00 && cp <= 0xff60) || // fullwidth forms
    (cp >= 0xffe0 && cp <= 0xffe6) ||
    cp === 0x2026 || // ellipsis
    cp >= 0x20000; // CJK ext. B and later
  if (wide) return fontSize;
  if (ch === " ") return fontSize * 0.3;
  return fontSize * 0.55;
}

export function shareTextWidth(text: string, fontSize: number): number {
  let w = 0;
  for (const ch of text) w += shareCharWidth(ch, fontSize);
  return w;
}

/** Split a title into lines that fit `maxWidth` px at `fontSize` for share images. */
export function wrapShareText(
  text: string,
  maxWidth: number,
  fontSize: number,
  maxLines: number,
): string[] {
  const clean = text.replace(/[\r\n]+/g, " ");
  const all: string[] = [];
  let line = "";
  let lineWidth = 0;
  for (const ch of clean) {
    const w = shareCharWidth(ch, fontSize);
    if (line.length > 0 && lineWidth + w > maxWidth) {
      all.push(line);
      line = "";
      lineWidth = 0;
    }
    line += ch;
    lineWidth += w;
  }
  if (line.length > 0 || all.length === 0) all.push(line);
  if (all.length <= maxLines) return all;
  const kept = all.slice(0, maxLines);
  let last = kept[maxLines - 1] ?? "";
  while (last.length > 0 && shareTextWidth(`${last}…`, fontSize) > maxWidth) {
    last = Array.from(last).slice(0, -1).join("");
  }
  kept[maxLines - 1] = `${last}…`;
  return kept;
}

/** Truncate a share-image label with an ellipsis so it fits `maxWidth` px. */
function fitShareLabel(label: string, fontSize: number, maxWidth: number): string {
  if (shareTextWidth(label, fontSize) <= maxWidth) return label;
  let out = "";
  for (const ch of label) {
    if (shareTextWidth(`${out}${ch}…`, fontSize) > maxWidth) break;
    out += ch;
  }
  return `${out}…`;
}

/* ------------------------------------------------------------------ */
/* Tenants                                                             */
/* ------------------------------------------------------------------ */

/**
 * Self-serve tenant creation (SaaS onboarding). A verified login session is
 * required (KAZAMI-306 #10): the creator is recorded as the workspace owner,
 * so a workspace is never provisioned for an anonymous caller. The total
 * number of workspaces is capped inside provisionTenant. The API key is
 * shown once.
 */
api.post("/tenants", async (c) => {
  await rateLimitByIp(c, "tenant-create", 80, 3600);
  assertSameOriginMutation(c);
  const user = await getSessionUser(c);
  if (!user) throw unauthorized("UNAUTHORIZED", "Login is required to create a workspace");
  const body = await jsonBody(c);
  const name = reqString(body, "name", { max: 120 });
  const { tenantId, apiKey } = await provisionTenant(c.env, name, user.accountId);
  return c.json(
    { tenant: { id: tenantId, name }, api_key: apiKey },
    201,
  );
});

/** Rotate the presented API key (old key stops working; a new write key is returned once). */
api.post("/tenants/:tenantId/rotate-key", async (c) => {
  const tenantId = c.req.param("tenantId");
  const token = bearerToken(c);
  if (!token) throw unauthorized("UNAUTHORIZED", "API key required");
  const found = await findActiveApiKey(c.env, token);
  if (!found || found.tenant.id !== tenantId) {
    throw unauthorized("INVALID_API_KEY", "API key is not valid for this tenant");
  }
  if (found.key.scope !== "write") throw forbidden("This API key is read-only");
  await limitKeyRotation(c.env, tenantId);
  const apiKey = await rotatePresentedKey(c.env, tenantId, found);
  return c.json({ api_key: apiKey });
});

api.get("/tenants/:tenantId/api-keys", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  const keys = await listApiKeys(c.env, tenantId);
  return c.json({ api_keys: keys.map(publicKey) });
});

api.post("/tenants/:tenantId/api-keys", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  const body = await jsonBody(c);
  const name = reqString(body, "name", { max: 80 });
  const scope = body["scope"];
  if (scope !== "read" && scope !== "write") throw badRequest('"scope" must be read or write');
  const issued = await issueApiKey(c.env, tenantId, name, scope, admin);
  return c.json({ api_key: issued.apiKey, key: issued.key }, 201);
});

api.post("/tenants/:tenantId/api-keys/:keyId/revoke", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  await revokeApiKey(c.env, tenantId, c.req.param("keyId"), admin);
  return c.json({ revoked: true });
});

/* ------------------------------------------------------------------ */
/* Admin: polls (API key or admin-UI session)                          */
/* ------------------------------------------------------------------ */

interface OptionInput {
  label: string;
  image_key: string | null;
}

function parseOptions(body: Record<string, unknown>): OptionInput[] {
  const raw = body["options"];
  if (!Array.isArray(raw) || raw.length < 2 || raw.length > 50) {
    throw badRequest('"options" must be an array of 2 to 50 items');
  }
  return raw.map((item, index) => {
    if (typeof item !== "object" || item === null) {
      throw badRequest(`options[${index}] must be an object`);
    }
    const o = item as Record<string, unknown>;
    const label = reqString(o, "label", { max: 200 });
    const imageKey = optString(o, "image_key", { max: 300 });
    return { label, image_key: imageKey };
  });
}

async function assertImageKeyBelongsToTenant(
  env: Env,
  tenantId: string,
  imageKey: string | null,
): Promise<void> {
  if (imageKey === null) return;
  if (!isSafeImageKey(imageKey, tenantId)) {
    throw badRequest("image_key does not belong to this tenant");
  }
  const obj = await createObjectStore(env).head(imageKey);
  if (!obj) throw badRequest("image_key does not reference an uploaded image");
}

async function renderPoll(c: { env: Env; req: { url: string } }, poll: PollRow) {
  const questions = await listQuestionRows(c.env, poll.id);
  const options = await listOptionRows(c.env, poll.id);
  return pollToJson(originOf(c), poll, options, questions);
}

async function questionInputsFromBody(
  c: { env: Env },
  tenantId: string,
  body: Record<string, unknown>,
  title: string,
  allowMultiple: boolean,
): Promise<QuestionInput[]> {
  const parsed = parseQuestions(body);
  const questions = parsed ?? [legacyQuestion(title, allowMultiple, parseOptions(body))];
  for (const q of questions) {
    await assertImageKeyBelongsToTenant(c.env, tenantId, q.image_key);
    for (const o of q.options) await assertImageKeyBelongsToTenant(c.env, tenantId, o.image_key);
  }
  return questions;
}

async function loadPollForAdmin(
  c: { env: Env },
  tenantId: string,
  pollId: string,
): Promise<PollRow> {
  const poll = await getPollRow(c.env, pollId);
  if (!poll || poll.tenant_id !== tenantId) throw notFound("Poll not found");
  return poll;
}

function parseResultsVisibility(raw: unknown): string {
  if (raw === undefined || raw === null) return "public";
  if (raw === "public" || raw === "after_close" || raw === "admin_only") return raw;
  throw badRequest('"results_visibility" must be public, after_close, or admin_only');
}

/** Anonymous-vote dedup level (KAZAMI-306 #11): token / ip / browser. */
function parseDedupLevel(raw: unknown): DedupLevel {
  if (raw === "token" || raw === "ip" || raw === "browser") return raw;
  throw badRequest('"dedup_level" must be token, ip, or browser', { field: "dedup_level" });
}

/**
 * Level for a create/import body: an explicit dedup_level wins; the legacy
 * ip_single_vote flag maps to "ip"; the default is "token".
 */
function dedupLevelFromBody(body: Record<string, unknown>): DedupLevel {
  if (body["dedup_level"] !== undefined) return parseDedupLevel(body["dedup_level"]);
  return optBool(body, "ip_single_vote") ? "ip" : "token";
}

/** Reminder lead time in hours (1-720); falls back when not provided. */
function readLeadHours(body: Record<string, unknown>, fallback: number): number {
  const raw = body["reminder_lead_hours"];
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 1 || raw > 720) {
    throw badRequest('"reminder_lead_hours" must be an integer between 1 and 720', {
      field: "reminder_lead_hours",
    });
  }
  return raw;
}

/** Optional voting passphrase from a create/patch body (null = not provided). */
function readPassphrase(body: Record<string, unknown>): string | null {
  const raw = body["passphrase"];
  if (raw === undefined || raw === null) return null;
  if (typeof raw !== "string") throw badRequest('"passphrase" must be a string');
  const value = raw.trim();
  if (value.length < 4 || value.length > 128) {
    throw badRequest('"passphrase" must be 4 to 128 characters', { field: "passphrase" });
  }
  return value;
}

api.post("/tenants/:tenantId/polls", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId);
  const body = await jsonBody(c);
  const question = reqString(body, "question", { max: 300 });
  const description = optString(body, "description", { max: 5000, newlines: true }) ?? "";
  const imageKey = optString(body, "image_key", { max: 300 });
  const allowMultiple = optBool(body, "allow_multiple");
  const requireLogin = optBool(body, "require_login");
  const opensAt = optIsoDate(body, "opens_at");
  const closesAt = optIsoDate(body, "closes_at");
  assertSchedule(opensAt, closesAt);
  const resultsVisibility = parseResultsVisibility(body["results_visibility"]);
  const dedupLevel = dedupLevelFromBody(body);
  const confirmRequired = optBool(body, "confirm_required");
  const passphrase = readPassphrase(body);
  const reminderEnabled = optBool(body, "reminder_enabled");
  const reminderLeadHours = readLeadHours(body, 24);
  const questions = await questionInputsFromBody(c, tenantId, body, question, allowMultiple);
  const poll = await createPollRecord(
    c,
    tenantId,
    {
      question,
      description,
      image_key: imageKey,
      require_login: requireLogin,
      results_visibility: resultsVisibility,
      dedup_level: dedupLevel,
      confirm_required: confirmRequired,
      passphrase_hash: passphrase ? await hashPassphrase(c.env, passphrase) : null,
      reminder_enabled: reminderEnabled,
      reminder_lead_hours: reminderLeadHours,
      opens_at: opensAt,
      closes_at: closesAt,
      allow_multiple_fallback: allowMultiple,
      questions,
    },
    admin,
    "poll.create",
  );
  return c.json({ poll: await renderPoll(c, poll) }, 201);
});

/* ------------------------------------------------------------------ */
/* CSV import                                                          */
/* ------------------------------------------------------------------ */

/** JSON body reader with a caller-chosen cap (jsonBody is capped at 64 KiB). */
async function jsonBodyWithLimit(
  c: Context<{ Bindings: Env; Variables: Variables }>,
  maxBytes: number,
): Promise<Record<string, unknown>> {
  let parsed: unknown;
  try {
    const bytes = await readBodyLimited(c.req.raw, maxBytes);
    if (bytes.byteLength === 0) throw badRequest("Request body must be valid JSON");
    parsed = JSON.parse(new TextDecoder().decode(bytes));
  } catch (err) {
    if (err instanceof ApiError) throw err;
    throw badRequest("Request body must be valid JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw badRequest("Request body must be a JSON object");
  }
  return parsed as Record<string, unknown>;
}

/** The CSV text of a parse request: a raw text/csv body or { csv } JSON. */
async function readCsvText(
  c: Context<{ Bindings: Env; Variables: Variables }>,
): Promise<string> {
  const contentType = c.req.header("content-type") ?? "";
  if (contentType.includes("text/csv")) {
    const bytes = await readBodyLimited(c.req.raw, CSV_IMPORT_MAX_BYTES);
    return new TextDecoder().decode(bytes);
  }
  const body = await jsonBodyWithLimit(c, CSV_IMPORT_MAX_BYTES + 16 * 1024);
  const csv = body["csv"];
  if (typeof csv !== "string") throw badRequest('"csv" must be a string');
  return csv;
}

/**
 * Validate CSV question data without storing anything. Returns the same
 * questions payload shape that poll creation accepts.
 */
api.post("/tenants/:tenantId/polls/parse-csv", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId);
  const result = parseQuestionsCsv(await readCsvText(c));
  if (!result.questions) {
    throw badRequest("CSV を取り込めませんでした", { errors: result.errors });
  }
  return c.json({ questions: result.questions });
});

/** Create a draft poll whose questions come from CSV data. */
api.post("/tenants/:tenantId/polls/import-csv", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId);
  const body = await jsonBodyWithLimit(c, CSV_IMPORT_MAX_BYTES + 16 * 1024);
  const csv = body["csv"];
  if (typeof csv !== "string") throw badRequest('"csv" must be a string');
  const result = parseQuestionsCsv(csv);
  if (!result.questions) {
    throw badRequest("CSV を取り込めませんでした", { errors: result.errors });
  }
  const question = reqString(body, "question", { max: 300 });
  const description = optString(body, "description", { max: 5000, newlines: true }) ?? "";
  const imageKey = optString(body, "image_key", { max: 300 });
  const requireLogin = optBool(body, "require_login");
  const opensAt = optIsoDate(body, "opens_at");
  const closesAt = optIsoDate(body, "closes_at");
  assertSchedule(opensAt, closesAt);
  const resultsVisibility = parseResultsVisibility(body["results_visibility"]);
  const dedupLevel = dedupLevelFromBody(body);
  const confirmRequired = optBool(body, "confirm_required");
  const passphrase = readPassphrase(body);
  const reminderEnabled = optBool(body, "reminder_enabled");
  const reminderLeadHours = readLeadHours(body, 24);
  const poll = await createPollRecord(
    c,
    tenantId,
    {
      question,
      description,
      image_key: imageKey,
      require_login: requireLogin,
      results_visibility: resultsVisibility,
      dedup_level: dedupLevel,
      confirm_required: confirmRequired,
      passphrase_hash: passphrase ? await hashPassphrase(c.env, passphrase) : null,
      reminder_enabled: reminderEnabled,
      reminder_lead_hours: reminderLeadHours,
      opens_at: opensAt,
      closes_at: closesAt,
      allow_multiple_fallback: false,
      questions: result.questions,
    },
    admin,
    "poll.import_csv",
  );
  return c.json({ poll: await renderPoll(c, poll) }, 201);
});

interface PollSpec {
  question: string;
  description: string;
  image_key: string | null;
  require_login: boolean;
  results_visibility: string;
  dedup_level: DedupLevel;
  confirm_required: boolean;
  passphrase_hash: string | null;
  reminder_enabled: boolean;
  reminder_lead_hours: number;
  opens_at: string | null;
  closes_at: string | null;
  allow_multiple_fallback: boolean;
  questions: QuestionInput[];
}

type Admin = Awaited<ReturnType<typeof requireAdmin>>;

/** Shared poll creation for the create endpoint, duplication, and templates. */
async function createPollRecord(
  c: { env: Env },
  tenantId: string,
  spec: PollSpec,
  admin: Admin,
  auditAction: string,
): Promise<PollRow> {
  const firstChoice = spec.questions.find((q) => q.kind !== "text");
  const multiple = firstChoice ? firstChoice.kind === "multiple" : spec.allow_multiple_fallback;
  const quotas = await tenantQuotas(c.env, tenantId);
  const existingPolls = await c.env.DB.prepare(
    "SELECT COUNT(*) AS n FROM polls WHERE tenant_id = ?1",
  )
    .bind(tenantId)
    .first<{ n: number }>();
  if (Number(existingPolls?.n ?? 0) >= quotas.polls) {
    throw conflict("QUOTA_EXCEEDED", `A workspace can have at most ${quotas.polls} polls`);
  }
  await assertImageKeyBelongsToTenant(c.env, tenantId, spec.image_key);
  const pollId = randomId();
  const now = nowIso();
  const revision = randomId();
  const insertPoll = c.env.DB.prepare(
    `INSERT INTO polls (id, tenant_id, question, description, image_key, status, allow_multiple, require_login, opens_at, closes_at, results_visibility, ip_single_vote, dedup_level, confirm_required, passphrase_hash, reminder_enabled, reminder_lead_hours, created_at, updated_at, revision)
     SELECT ?1, ?2, ?3, ?4, ?5, 'draft', ?6, ?7, ?8, ?9, ?12, ?13, ?18, ?14, ?15, ?16, ?17, ?10, ?10, ?11
     WHERE (SELECT COUNT(*) FROM polls WHERE tenant_id = ?2) <
       (SELECT quota_polls FROM tenants WHERE id = ?2)`,
  ).bind(
    pollId,
    tenantId,
    spec.question,
    spec.description,
    spec.image_key,
    multiple ? 1 : 0,
    spec.require_login ? 1 : 0,
    spec.opens_at,
    spec.closes_at,
    now,
    revision,
    spec.results_visibility,
    // ip_single_vote stays in sync with the level for existing readers.
    spec.dedup_level !== "token" ? 1 : 0,
    spec.confirm_required ? 1 : 0,
    spec.passphrase_hash,
    spec.reminder_enabled ? 1 : 0,
    spec.reminder_lead_hours,
    spec.dedup_level,
  );
  const [created] = await c.env.DB.batch([
    insertPoll,
    ...replaceQuestionStatements(c.env, pollId, spec.questions, revision),
  ]);
  if (Number(created?.meta.changes ?? 0) !== 1) throw conflict("QUOTA_EXCEEDED", "Poll quota exceeded");
  await recordAudit(c.env, { tenantId, actor: actorLabel(admin), action: auditAction, target: pollId });
  const poll = await getPollRow(c.env, pollId);
  return poll as PollRow;
}

/** Client-shaped questions payload rebuilt from stored rows (ids preserved). */
function rawQuestionsFromRows(questions: QuestionRow[], options: OptionRow[]): unknown[] {
  return questions.map((q) => ({
    id: q.id,
    prompt: q.prompt,
    description: q.description,
    image_key: q.image_key,
    kind: q.kind,
    required: q.required === 1,
    show_if:
      q.show_if_question_id && q.show_if_option_id
        ? { question_id: q.show_if_question_id, option_id: q.show_if_option_id }
        : null,
    options: options
      .filter((o) => o.question_id === q.id)
      .map((o) => ({ id: o.id, label: o.label, image_key: o.image_key })),
  }));
}

async function specFromPoll(c: { env: Env }, source: PollRow): Promise<PollSpec> {
  const questions = await listQuestionRows(c.env, source.id);
  const options = await listOptionRows(c.env, source.id);
  return {
    question: source.question,
    description: source.description,
    image_key: source.image_key,
    require_login: source.require_login === 1,
    results_visibility: source.results_visibility,
    dedup_level: dedupLevelOf(source),
    confirm_required: source.confirm_required === 1,
    // A passphrase is a shared secret for voters: a duplicate or template
    // copy starts without one and the admin sets a fresh passphrase.
    passphrase_hash: null,
    reminder_enabled: source.reminder_enabled === 1,
    reminder_lead_hours: source.reminder_lead_hours,
    opens_at: null,
    closes_at: null,
    allow_multiple_fallback: source.allow_multiple === 1,
    questions: parseQuestions({ questions: rawQuestionsFromRows(questions, options) }) ?? [],
  };
}

api.post("/tenants/:tenantId/polls/:pollId/duplicate", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId);
  const source = await loadPollForAdmin(c, tenantId, c.req.param("pollId"));
  const spec = await specFromPoll(c, source);
  const body: Record<string, unknown> = await jsonBody(c).catch(() => ({}));
  const title = body["question"];
  if (typeof title === "string" && title.trim().length > 0) {
    spec.question = reqString(body, "question", { max: 300 });
  }
  const poll = await createPollRecord(c, tenantId, spec, admin, "poll.duplicate");
  return c.json({ poll: await renderPoll(c, poll) }, 201);
});

/* ------------------------------------------------------------------ */
/* Poll templates                                                      */
/* ------------------------------------------------------------------ */

interface TemplateRow {
  id: string;
  tenant_id: string;
  name: string;
  payload: string;
  created_at: string;
}

api.post("/tenants/:tenantId/templates", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId);
  const body = await jsonBody(c);
  const name = reqString(body, "name", { max: 100 });
  const pollId = typeof body["poll_id"] === "string" ? body["poll_id"] : "";
  const source = await loadPollForAdmin(c, tenantId, pollId);
  const spec = await specFromPoll(c, source);
  const payload = JSON.stringify({
    question: spec.question,
    description: spec.description,
    image_key: spec.image_key,
    require_login: spec.require_login,
    results_visibility: spec.results_visibility,
    ip_single_vote: spec.dedup_level !== "token",
    dedup_level: spec.dedup_level,
    confirm_required: spec.confirm_required,
    reminder_enabled: spec.reminder_enabled,
    reminder_lead_hours: spec.reminder_lead_hours,
    allow_multiple_fallback: spec.allow_multiple_fallback,
    questions: rawQuestionsFromRows(
      await listQuestionRows(c.env, source.id),
      await listOptionRows(c.env, source.id),
    ),
  });
  const id = randomId();
  await c.env.DB.prepare(
    "INSERT INTO poll_templates (id, tenant_id, name, payload, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
  )
    .bind(id, tenantId, name, payload, nowIso())
    .run();
  await recordAudit(c.env, { tenantId, actor: actorLabel(admin), action: "template.create", target: id });
  return c.json({ template: { id, name, created_at: nowIso() } }, 201);
});

api.get("/tenants/:tenantId/templates", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  const res = await c.env.DB.prepare(
    "SELECT id, name, created_at FROM poll_templates WHERE tenant_id = ?1 ORDER BY created_at DESC",
  )
    .bind(tenantId)
    .all<{ id: string; name: string; created_at: string }>();
  return c.json({ templates: res.results });
});

api.post("/tenants/:tenantId/templates/:templateId/polls", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId);
  const row = await c.env.DB.prepare(
    "SELECT * FROM poll_templates WHERE id = ?1 AND tenant_id = ?2",
  )
    .bind(c.req.param("templateId"), tenantId)
    .first<TemplateRow>();
  if (!row) throw notFound("Template not found");
  const stored = JSON.parse(row.payload) as {
    question: string;
    description: string;
    image_key: string | null;
    require_login: boolean;
    results_visibility: string;
    ip_single_vote: boolean;
    dedup_level?: string;
    confirm_required: boolean;
    reminder_enabled?: boolean;
    reminder_lead_hours?: number;
    allow_multiple_fallback: boolean;
    questions: unknown[];
  };
  const body: Record<string, unknown> = await jsonBody(c).catch(() => ({}));
  const spec: PollSpec = {
    question:
      typeof body["question"] === "string" && (body["question"] as string).trim().length > 0
        ? reqString(body, "question", { max: 300 })
        : stored.question,
    description: stored.description,
    image_key: stored.image_key,
    require_login: stored.require_login,
    results_visibility: stored.results_visibility,
    // Templates saved before dedup levels existed only carry ip_single_vote.
    dedup_level:
      stored.dedup_level === "ip" || stored.dedup_level === "browser" || stored.dedup_level === "token"
        ? stored.dedup_level
        : stored.ip_single_vote
          ? "ip"
          : "token",
    confirm_required: stored.confirm_required,
    passphrase_hash: null,
    reminder_enabled: stored.reminder_enabled ?? false,
    reminder_lead_hours: stored.reminder_lead_hours ?? 24,
    opens_at: null,
    closes_at: null,
    allow_multiple_fallback: stored.allow_multiple_fallback,
    questions: parseQuestions({ questions: stored.questions }) ?? [],
  };
  const poll = await createPollRecord(c, tenantId, spec, admin, "poll.create");
  return c.json({ poll: await renderPoll(c, poll) }, 201);
});

api.delete("/tenants/:tenantId/templates/:templateId", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId);
  const res = await c.env.DB.prepare(
    "DELETE FROM poll_templates WHERE id = ?1 AND tenant_id = ?2",
  )
    .bind(c.req.param("templateId"), tenantId)
    .run();
  if (Number(res.meta.changes ?? 0) !== 1) throw notFound("Template not found");
  await recordAudit(c.env, {
    tenantId,
    actor: actorLabel(admin),
    action: "template.delete",
    target: c.req.param("templateId"),
  });
  return c.body(null, 204);
});

/* ------------------------------------------------------------------ */
/* Branding                                                            */
/* ------------------------------------------------------------------ */

api.patch("/tenants/:tenantId/branding", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  const body = await jsonBody(c);
  let color: string | null = null;
  if (body["brand_color"] !== undefined && body["brand_color"] !== null) {
    if (typeof body["brand_color"] !== "string" || !/^#[0-9a-fA-F]{6}$/.test(body["brand_color"])) {
      throw badRequest('"brand_color" must be a #RRGGBB hex color or null');
    }
    color = body["brand_color"].toLowerCase();
  }
  let logoKey: string | null = null;
  if (body["brand_logo_key"] !== undefined && body["brand_logo_key"] !== null) {
    logoKey = optString(body, "brand_logo_key", { max: 300 });
    await assertImageKeyBelongsToTenant(c.env, tenantId, logoKey);
  }
  await c.env.DB.prepare("UPDATE tenants SET brand_color = ?1, brand_logo_key = ?2 WHERE id = ?3")
    .bind(color, logoKey, tenantId)
    .run();
  await recordAudit(c.env, { tenantId, actor: actorLabel(admin), action: "tenant.branding", target: tenantId });
  return c.json({ tenant: { id: tenantId, brand_color: color, brand_logo_key: logoKey } });
});

api.get("/tenants/:tenantId/polls", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  const res = await c.env.DB.prepare(
    "SELECT * FROM polls WHERE tenant_id = ?1 ORDER BY created_at DESC",
  )
    .bind(tenantId)
    .all<PollRow>();
  const polls = [];
  for (const poll of res.results) polls.push(await renderPoll(c, poll));
  return c.json({ polls });
});

api.get("/tenants/:tenantId/polls/:pollId", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  const poll = await loadPollForAdmin(c, tenantId, c.req.param("pollId"));
  return c.json({ poll: await renderPoll(c, poll) });
});

api.patch("/tenants/:tenantId/polls/:pollId", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId);
  const poll = await loadPollForAdmin(c, tenantId, c.req.param("pollId"));
  if (poll.status === "closed") {
    throw conflict("POLL_CLOSED", "A closed poll can no longer be edited");
  }
  const body = await jsonBody(c);
  // Browser editors opt in with the revision rendered alongside the form.
  // Other clients may omit it and keep the existing compare-on-write behavior.
  if (Object.hasOwn(body, "expected_revision")) {
    const expected = reqString(body, "expected_revision", { max: 128 });
    if (expected !== poll.revision) {
      throw conflict("STALE_POLL_EDITOR", "The poll has changed since this editor was opened.");
    }
  }
  const question =
    body["question"] !== undefined
      ? reqString(body, "question", { max: 300 })
      : poll.question;
  const description =
    body["description"] !== undefined
      ? (optString(body, "description", { max: 5000, newlines: true }) ?? "")
      : poll.description;
  const imageKey =
    body["image_key"] !== undefined
      ? optString(body, "image_key", { max: 300 })
      : poll.image_key;
  let allowMultiple =
    body["allow_multiple"] !== undefined
      ? optBool(body, "allow_multiple")
      : poll.allow_multiple === 1;
  const requireLogin =
    body["require_login"] !== undefined
      ? optBool(body, "require_login")
      : poll.require_login === 1;
  const opensAt =
    body["opens_at"] !== undefined ? optIsoDate(body, "opens_at") : poll.opens_at;
  const closesAt =
    body["closes_at"] !== undefined ? optIsoDate(body, "closes_at") : poll.closes_at;
  assertSchedule(opensAt, closesAt);
  const resultsVisibility =
    body["results_visibility"] !== undefined
      ? parseResultsVisibility(body["results_visibility"])
      : poll.results_visibility;
  const dedupLevel =
    body["dedup_level"] !== undefined
      ? parseDedupLevel(body["dedup_level"])
      : body["ip_single_vote"] !== undefined
        ? optBool(body, "ip_single_vote")
          ? "ip"
          : "token"
        : dedupLevelOf(poll);
  const ipSingleVote = dedupLevel !== "token";
  const confirmRequired =
    body["confirm_required"] !== undefined
      ? optBool(body, "confirm_required")
      : poll.confirm_required === 1;
  // Passphrase: a new "passphrase" replaces the stored hash,
  // "clear_passphrase": true removes it, and neither keeps it as is.
  const newPassphrase = readPassphrase(body);
  if (newPassphrase && body["clear_passphrase"] === true) {
    throw badRequest('Pass either "passphrase" or "clear_passphrase", not both', {
      field: "passphrase",
    });
  }
  const passphraseHash = newPassphrase
    ? await hashPassphrase(c.env, newPassphrase)
    : body["clear_passphrase"] === true
      ? null
      : poll.passphrase_hash;
  const reminderEnabled =
    body["reminder_enabled"] !== undefined
      ? optBool(body, "reminder_enabled")
      : poll.reminder_enabled === 1;
  const reminderLeadHours = readLeadHours(body, poll.reminder_lead_hours);

  await assertImageKeyBelongsToTenant(c.env, tenantId, imageKey);

  const cast = await ballotCount(c.env, poll.id);
  if (cast > 0) {
    if (
      allowMultiple !== (poll.allow_multiple === 1) ||
      requireLogin !== (poll.require_login === 1) ||
      dedupLevel !== dedupLevelOf(poll)
    ) {
      throw conflict(
        "RULES_LOCKED",
        "Voting rules cannot be changed after votes have been cast",
      );
    }
  }

  let replacement: QuestionInput[] | null = null;
  let textEdits: D1PreparedStatement[] = [];
  const newRevision = randomId();
  if (body["questions"] !== undefined || body["options"] !== undefined) {
    const existingQuestions = await listQuestionRows(c.env, poll.id);
    const existingOptions = await listOptionRows(c.env, poll.id);
    if (body["questions"] !== undefined) {
      replacement = await questionInputsFromBody(c, tenantId, body, question, allowMultiple);
    } else if (existingQuestions.length !== 1) {
      throw badRequest("Replace questions explicitly when a poll has more than one");
    } else {
      const only = existingQuestions[0];
      const legacy = legacyQuestion(question, allowMultiple, parseOptions(body));
      replacement = [{ ...legacy, id: only?.id, prompt: only?.prompt ?? legacy.prompt }];
      for (const o of replacement[0]?.options ?? []) {
        await assertImageKeyBelongsToTenant(c.env, tenantId, o.image_key);
      }
    }
    if (cast > 0) {
      if (body["questions"] === undefined) {
        throw conflict(
          "OPTIONS_LOCKED",
          "Options cannot be replaced after votes have been cast",
        );
      }
      textEdits = questionTextStatements(c.env, poll.id, replacement, existingQuestions, existingOptions, newRevision);
      replacement = null;
    }
  }

  if (replacement) {
    const first = replacement.find((q) => q.kind !== "text");
    if (first) allowMultiple = first.kind === "multiple";
  }

  // revision always changes, so a matching WHERE is a real write even when
  // the other columns stay the same. Concurrent editors lose the compare.
  const updatePoll = c.env.DB.prepare(
    `UPDATE polls SET question = ?1, description = ?2, image_key = ?3,
     allow_multiple = ?4, require_login = ?5, opens_at = ?6, closes_at = ?7, updated_at = ?8,
     revision = ?9, results_visibility = ?13, ip_single_vote = ?14, confirm_required = ?15,
     passphrase_hash = ?16, reminder_enabled = ?17, reminder_lead_hours = ?18, dedup_level = ?19
     WHERE id = ?10 AND revision = ?11 AND status != 'closed'
       AND (?12 = 0 OR NOT EXISTS (SELECT 1 FROM vote_ballots WHERE poll_id = ?10))`,
  ).bind(
    question,
    description,
    imageKey,
    allowMultiple ? 1 : 0,
    requireLogin ? 1 : 0,
    opensAt,
    closesAt,
    nowIso(),
    newRevision,
    poll.id,
    poll.revision,
    replacement || allowMultiple !== (poll.allow_multiple === 1) || requireLogin !== (poll.require_login === 1) ? 1 : 0,
    resultsVisibility,
    ipSingleVote ? 1 : 0,
    confirmRequired ? 1 : 0,
    passphraseHash,
    reminderEnabled ? 1 : 0,
    reminderLeadHours,
    dedupLevel,
  );

  const [updatedPoll] = await c.env.DB.batch([
    updatePoll,
    ...(replacement ? replaceQuestionStatements(c.env, poll.id, replacement, newRevision) : textEdits),
  ]);
  if (Number(updatedPoll?.meta.changes ?? 0) !== 1) {
    throw conflict("CONCURRENT_UPDATE", "The poll changed or received votes. Reload and try again.");
  }

  const updated = await getPollRow(c.env, poll.id);
  await dispatchWebhooks(c.env, tenantId, "poll.updated", { poll_id: poll.id });
  return c.json({ poll: await renderPoll(c, updated as PollRow) });
});

api.post("/tenants/:tenantId/polls/:pollId/status", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId);
  const poll = await loadPollForAdmin(c, tenantId, c.req.param("pollId"));
  const body = await jsonBody(c);
  const status = body["status"];
  if (status !== "published" && status !== "closed" && status !== "draft") {
    throw badRequest('"status" must be one of draft/published/closed');
  }
  const allowed: Record<PollRow["status"], PollRow["status"][]> = {
    draft: ["published", "closed"],
    published: ["closed", "draft"],
    closed: [],
  };
  if (!allowed[poll.status].includes(status)) {
    throw conflict(
      "INVALID_STATUS_TRANSITION",
      `Cannot move a ${poll.status} poll to ${status}`,
    );
  }
  const changed = await c.env.DB.prepare("UPDATE polls SET status = ?1, updated_at = ?2, revision = ?4 WHERE id = ?3 AND status = ?5 AND revision = ?6")
    .bind(status, nowIso(), poll.id, randomId(), poll.status, poll.revision)
    .run();
  if (Number(changed.meta.changes ?? 0) !== 1) throw conflict("CONCURRENT_UPDATE", "Poll status changed. Reload and try again.");
  await recordAudit(c.env, {
    tenantId,
    actor: actorLabel(admin),
    action: "poll.status",
    target: poll.id,
    detail: `${poll.status}->${status}`,
  });
  const event = status === "published" ? "poll.published" : status === "closed" ? "poll.closed" : "poll.updated";
  await dispatchWebhooks(c.env, tenantId, event, { poll_id: poll.id, status });
  const updated = await getPollRow(c.env, poll.id);
  return c.json({ poll: await renderPoll(c, updated as PollRow) });
});

api.get("/tenants/:tenantId/polls/:pollId/results", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  const poll = await loadPollForAdmin(c, tenantId, c.req.param("pollId"));
  return c.json({ results: await computeResults(c.env, originOf(c), poll, { includeText: true }) });
});

/* ------------------------------------------------------------------ */
/* Admin: image upload (R2)                                            */
/* ------------------------------------------------------------------ */

api.post("/tenants/:tenantId/images", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId);
  await rateLimitByIp(c, `image:${tenantId}`, 30, 3600);
  const contentType = (c.req.header("content-type") ?? "").split(";")[0]?.trim().toLowerCase() ?? "";
  if (!IMAGE_TYPES[contentType]) {
    throw badRequest("Content-Type must be image/png, image/jpeg, image/webp or image/gif");
  }
  const bytes = await readBodyLimited(c.req.raw, MAX_IMAGE_BYTES);
  if (bytes.byteLength === 0) throw badRequest("Image body is empty");
  const sniffed = sniffImage(bytes, contentType);
  if (!sniffed) throw badRequest("File contents do not match the declared image type");
  const key = `t/${tenantId}/${randomId()}.${sniffed.ext}`;
  await putImageWithQuota(c.env, tenantId, key, bytes, sniffed.contentType);
  const stillExists = await c.env.DB.prepare("SELECT id FROM tenants WHERE id = ?1").bind(tenantId).first();
  if (!stillExists) {
    await c.env.DB.prepare("INSERT INTO object_cleanup (tenant_id, created_at, generation) VALUES (?1, ?2, lower(hex(randomblob(16)))) ON CONFLICT(tenant_id) DO UPDATE SET generation = excluded.generation")
      .bind(tenantId, nowIso()).run();
    throw notFound("Workspace not found");
  }
  return c.json({ key, url: `${originOf(c)}/images/${key}` }, 201);
});

/* ------------------------------------------------------------------ */
/* Public voting API (headless)                                        */
/* ------------------------------------------------------------------ */

async function loadPublicPoll(env: Env, pollId: string): Promise<PollRow> {
  const poll = await getPollRow(env, pollId);
  if (!poll || poll.status === "draft") throw notFound("Poll not found");
  return poll;
}

api.get("/polls/:pollId", async (c) => {
  const poll = await loadPublicPoll(c.env, c.req.param("pollId"));
  return c.json({ poll: await renderPoll(c, poll) });
});

api.get("/polls/:pollId/results", async (c) => {
  const poll = await loadPublicPoll(c.env, c.req.param("pollId"));
  if (!canViewPublicResults(poll)) {
    throw forbidden("Results for this poll are not public");
  }
  return c.json({ results: await computeResults(c.env, originOf(c), poll) });
});

api.get("/polls/:pollId/ballot", async (c) => {
  await rateLimitByIp(c, "ballot-read", 600, 60);
  const poll = await loadPublicPoll(c.env, c.req.param("pollId"));
  const sub = await optionalVoterIdentity(c);
  if (poll.require_login === 1 && !sub) {
    throw unauthorized("LOGIN_REQUIRED", "This poll requires voters to log in");
  }
  let rawKey: string | null = null;
  if (sub) {
    rawKey = `user:${sub}`;
  } else {
    const token = new URL(c.req.url).searchParams.get("voter_token")?.trim() ?? "";
    if (token.length >= 8 && token.length <= 128) rawKey = `anon:${token}`;
  }
  if (!rawKey) {
    throw badRequest('"voter_token" (8-128 chars) is required to look up an anonymous ballot');
  }
  const stored = await hashVoterKey(c.env, rawKey);
  const row = await c.env.DB.prepare(
    "SELECT option_ids, updated_at FROM vote_ballots WHERE poll_id = ?1 AND voter_key = ?2",
  )
    .bind(poll.id, stored)
    .first<{ option_ids: string; updated_at: string }>();
  const questions = await listQuestionRows(c.env, poll.id);
  const editable =
    poll.status === "published" && !isNotYetOpen(poll) && !isClosedForVoting(poll);
  return c.json({
    ballot: row
      ? {
          answers: parseBallotDocument(row.option_ids, questions[0]?.id ?? poll.id).map((a) => ({
            question_id: a.question_id,
            option_ids: a.option_ids,
            text: a.text,
            scores: a.scores,
            value: a.value,
          })),
          updated_at: row.updated_at,
        }
      : null,
    editable,
  });
});

api.get("/polls/:pollId/qr.svg", async (c) => {
  const poll = await loadPublicPoll(c.env, c.req.param("pollId"));
  const url = `${originOf(c)}/polls/${poll.id}/results-page`;
  c.header("content-type", "image/svg+xml");
  c.header("cache-control", "public, max-age=3600");
  return c.body(qrSvg(url));
});

api.get("/polls/:pollId/og.svg", async (c) => {
  const poll = await loadPublicPoll(c.env, c.req.param("pollId"));
  const tenant = await c.env.DB.prepare("SELECT brand_color FROM tenants WHERE id = ?1")
    .bind(poll.tenant_id)
    .first<{ brand_color: string | null }>();
  const color = tenant?.brand_color ?? "#1e4fd8";
  // The band is painted in the free-form brand color while the title used to
  // be hard-coded white: a light brand color (e.g. #ffffff) made the band
  // and title vanish into the white canvas. Pick the title color by
  // contrast against the band, and darken the bar color enough to stay
  // visible on white.
  const titleColor = bestTextOn(color);
  const barColor = readableOnWhite(color);
  const questionLines = wrapShareText(poll.question, 1060, 56, 3);
  const bandHeight = 110 + questionLines.length * 72;
  const visible = canViewPublicResults(poll);
  let detail = "";
  if (visible) {
    const results = await computeResults(c.env, originOf(c), poll);
    const first = results.questions[0];
    const allBars = (first?.options ?? []).slice(0, 4);
    // Rows start below the band; with a 3-line title the band reaches y=326,
    // so starting at the old fixed y=330 overlapped it and 4 rows would run
    // into the footer. Shift down and drop rows that no longer fit.
    const rowsTop = Math.max(330, bandHeight + 76);
    const maxRows = Math.max(
      1,
      Math.min(allBars.length, Math.floor((556 - 30 - rowsTop) / 62) + 1),
    );
    const bars = allBars.slice(0, maxRows);
    const denom = Math.max(1, bars.reduce((sum, o) => sum + o.votes, 0));
    detail =
      bars
        .map((o, i) => {
          const w = Math.round((o.votes / denom) * 560);
          const label = fitShareLabel(o.label, 30, 1060);
          return `<text x="70" y="${rowsTop + i * 62}" font-size="30" fill="#222222">${escapeHtml(label)}</text><rect x="70" y="${rowsTop + 12 + i * 62}" width="${w}" height="18" fill="${barColor}"/><text x="${86 + w}" y="${rowsTop + 30 + i * 62}" font-size="26" fill="#222222">${o.votes}</text>`;
        })
        .join("") +
      `<text x="70" y="600" font-size="26" fill="#555555">投票者数 ${results.total_voters} 人</text>`;
  } else {
    // Results are hidden either only until the poll closes (after_close) or
    // indefinitely (admin_only, and unknown values fail closed). Only the
    // former may promise a later reveal; the wording matches the results
    // page (ui.ts) for each case.
    const hiddenNote =
      poll.results_visibility === "after_close"
        ? "結果は締切後に公開されます"
        : "結果は非公開です";
    detail = `<text x="70" y="${Math.max(360, bandHeight + 76)}" font-size="34" fill="#222222">${hiddenNote}</text>`;
  }
  const titleSvg = questionLines
    .map(
      (line, i) =>
        `<text x="70" y="${150 + i * 72}" font-size="56" font-weight="bold" fill="${titleColor}">${escapeHtml(line)}</text>`,
    )
    .join("");
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630"><rect width="1200" height="630" fill="#ffffff"/><rect width="1200" height="${bandHeight}" fill="${color}"/>${titleSvg}${detail}<text x="1130" y="600" font-size="24" fill="#555555" text-anchor="end">Hyo</text></svg>`;
  c.header("content-type", "image/svg+xml");
  c.header("cache-control", "public, max-age=300");
  return c.body(svg);
});

api.post("/polls/:pollId/vote", async (c) => {
  await rateLimitByIp(c, "vote", 600, 60);
  const poll = await loadPublicPoll(c.env, c.req.param("pollId"));
  if (isNotYetOpen(poll)) {
    throw conflict("POLL_NOT_OPEN", "This poll is not open for voting yet");
  }
  if (isClosedForVoting(poll)) {
    throw conflict("POLL_CLOSED", "This poll is closed for voting");
  }

  // Voter identity: a verified login wins over an anonymous voter token.
  const sub = await optionalVoterIdentity(c);
  if (sub && !bearerToken(c)) {
    const origin = c.req.header("origin");
    const site = c.req.header("sec-fetch-site");
    if (origin) {
      if (origin === "null" || (origin !== originOf(c) && !(await isAllowedTenantOrigin(c.env, poll.tenant_id, origin)))) {
        throw forbidden("Untrusted voting origin");
      }
    } else if (site === "cross-site" || site === "same-site") {
      throw forbidden("Voting origin required");
    }
  }
  const body = await jsonBody(c);

  let voterKey: string;
  if (sub) {
    voterKey = `user:${sub}`;
  } else {
    if (poll.require_login === 1) {
      throw unauthorized(
        "LOGIN_REQUIRED",
        "This poll requires voters to log in",
      );
    }
    const voterToken = body["voter_token"];
    if (typeof voterToken !== "string") {
      throw badRequest(
        '"voter_token" (8-128 chars) is required when voting anonymously',
      );
    }
    const trimmedToken = voterToken.trim();
    if (trimmedToken.length < 8 || trimmedToken.length > 128) {
      throw badRequest(
        '"voter_token" (8-128 chars) is required when voting anonymously',
      );
    }
    assertPlainText(trimmedToken);
    voterKey = `anon:${trimmedToken}`;

  }
  if (poll.passphrase_hash) {
    const provided = body["passphrase"];
    if (typeof provided !== "string" || provided.length === 0) {
      const err = new ApiError(403, "PASSPHRASE_REQUIRED", "This poll requires a passphrase to vote");
      err.details = { field: "passphrase" };
      throw err;
    }
    const matches = await verifyPassphrase(c.env, poll.passphrase_hash, provided);
    if (!matches) {
      // Failed attempts draw from a small per-IP budget for this poll, so
      // guessing the passphrase is rate limited well below the vote limit.
      await rateLimitByIp(c, `passphrase:${poll.id}`, 20, 600);
      const err = new ApiError(403, "PASSPHRASE_INVALID", "The passphrase is incorrect");
      err.details = { field: "passphrase" };
      throw err;
    }
  }

  if (poll.confirm_required === 1 && body["confirm"] !== true) {
    throw conflict(
      "CONFIRM_REQUIRED",
      "This poll requires an explicit confirmation step before the vote is recorded",
    );
  }

  await assertDailyVoteQuota(c.env, poll.tenant_id);
  const questions = await listQuestionRows(c.env, poll.id);
  const options = await listOptionRows(c.env, poll.id);
  const answers = resolveAnswers(body, questions, options);
  const presented = body["voter_token"];
  const mergeToken = typeof presented === "string" ? presented.trim() : "";
  await upsertBallot(c.env, poll, voterKey, ballotDocument(answers), sub !== null, {
    ip: c.req.header("cf-connecting-ip"),
    userAgent: c.req.header("user-agent"),
    anonymousToken: sub && mergeToken.length >= 8 && mergeToken.length <= 128 ? mergeToken : undefined,
  });
  await dispatchWebhooks(c.env, poll.tenant_id, "vote.cast", {
    poll_id: poll.id,
    voter: sub ? "user" : "anonymous",
    answers: answers.map((answer) => ({
      question_id: answer.question_id,
      option_ids: answer.option_ids,
      text_length: answer.text ? answer.text.length : 0,
    })),
  });

  // Voting does not grant permission to view restricted aggregate results.
  const results = canViewPublicResults(poll)
    ? await computeResults(c.env, originOf(c), poll)
    : null;
  return c.json({
    vote: {
      poll_id: poll.id,
      option_ids: answers.flatMap((a) => a.option_ids),
      answers,
      voter: sub ? "user" : "anonymous",
    },
    results,
  });
});

/* ------------------------------------------------------------------ */
/* Images (public read through the Worker)                             */
/* ------------------------------------------------------------------ */

export async function serveImage(env: Env, key: string): Promise<Response> {
  const match =
    /^t\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.(png|jpg|webp|gif)$/.exec(
      key.toLowerCase(),
    );
  if (!match) {
    return Response.json(
      { error: { code: "NOT_FOUND", message: "Image not found" } },
      { status: 404 },
    );
  }
  const ext = match[3];
  const contentType =
    ext === "png" ? "image/png" :
    ext === "jpg" ? "image/jpeg" :
    ext === "webp" ? "image/webp" :
    ext === "gif" ? "image/gif" :
    null;
  if (!contentType || !ext) {
    return Response.json(
      { error: { code: "NOT_FOUND", message: "Image not found" } },
      { status: 404 },
    );
  }
  const tenant = await env.DB.prepare("SELECT id FROM tenants WHERE id = ?1").bind(match[1]).first();
  if (!tenant) return Response.json({ error: { code: "NOT_FOUND", message: "Image not found" } }, { status: 404 });
  const obj = await createObjectStore(env).get(key.toLowerCase());
  if (!obj) {
    return Response.json(
      { error: { code: "NOT_FOUND", message: "Image not found" } },
      { status: 404 },
    );
  }
  const headers = new Headers();
  headers.set("content-type", contentType);
  headers.set("x-content-type-options", "nosniff");
  headers.set("content-disposition", `inline; filename="image.${ext}"`);
  headers.set("cache-control", "no-store");
  headers.set("etag", obj.httpEtag);
  return new Response(obj.body, { headers });
}

api.get("/tenants/:tenantId/origins", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  return c.json({ origins: await listTenantOrigins(c.env, tenantId) });
});

api.post("/tenants/:tenantId/origins", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  await rateLimitByIp(c, `origins:${tenantId}`, 60, 3600);
  const body = await jsonBody(c);
  const raw = body["origin"];
  if (typeof raw !== "string") throw badRequest('"origin" must be a string');
  const saved = await addTenantOrigin(c.env, tenantId, raw);
  if (saved.created) {
    await recordAudit(c.env, {
      tenantId,
      actor: actorLabel(admin),
      action: "origin.add",
      detail: saved.origin,
    });
  }
  return c.json(saved, saved.created ? 201 : 200);
});

api.delete("/tenants/:tenantId/origins", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  const body = await jsonBody(c);
  const raw = body["origin"];
  if (typeof raw !== "string") throw badRequest('"origin" must be a string');
  const removed = await removeTenantOrigin(c.env, tenantId, raw);
  if (!removed) throw notFound("Origin is not on the allowlist");
  await recordAudit(c.env, {
    tenantId,
    actor: actorLabel(admin),
    action: "origin.remove",
    detail: raw.slice(0, 200),
  });
  return c.json({ removed: true });
});

/* Admin IP allowlist (owner only). Entries are stored AES-GCM-encrypted;
   responses return them only to the workspace owner who manages them. */
api.get("/tenants/:tenantId/admin-ip-restriction", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read", "owner");
  const available = await ipRestrictionAvailable(c.env);
  const state = await loadIpRestriction(c.env, tenantId);
  return c.json({
    available,
    enabled: state.kind === "enabled",
    entries: state.kind === "enabled" ? state.entries : [],
    undecryptable: state.kind === "error",
    current_ip: clientIpOf(c) || null,
  });
});

api.put("/tenants/:tenantId/admin-ip-restriction", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  if (!(await ipRestrictionAvailable(c.env))) {
    throw badRequest("IP_LIST_ENCRYPTION_KEY is not configured on this deployment");
  }
  const body = await jsonBody(c);
  const raw = body["entries"];
  if (!Array.isArray(raw) || raw.some((e) => typeof e !== "string")) {
    throw badRequest('"entries" must be an array of IP addresses or CIDR ranges');
  }
  const entries = validateIpEntries(raw as string[]);
  const currentIp = clientIpOf(c);
  if (
    entries.length > 0 &&
    body["confirm_lockout"] !== true &&
    !(currentIp && ipMatchesEntries(currentIp, entries))
  ) {
    throw badRequest(
      "Your current IP address is not in the new allowlist. Resend with \"confirm_lockout\": true to save anyway.",
    );
  }
  await saveIpRestriction(c.env, tenantId, entries);
  await recordAudit(c.env, {
    tenantId,
    actor: actorLabel(admin),
    action: "admin_ip_restriction.update",
    detail: entries.length > 0 ? `entries=${entries.length}` : "restriction cleared",
  });
  return c.json({ enabled: entries.length > 0, entries });
});

api.get("/tenants/:tenantId/notifications", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  const res = await c.env.DB.prepare(
    "SELECT id, poll_id, kind, message, created_at, read_at FROM app_notifications WHERE tenant_id = ?1 ORDER BY created_at DESC LIMIT 50",
  )
    .bind(tenantId)
    .all<{
      id: string;
      poll_id: string | null;
      kind: string;
      message: string;
      created_at: string;
      read_at: string | null;
    }>();
  return c.json({ notifications: res.results });
});

api.post("/tenants/:tenantId/notifications/:notificationId/read", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId);
  const res = await c.env.DB.prepare(
    "UPDATE app_notifications SET read_at = ?1 WHERE id = ?2 AND tenant_id = ?3 AND read_at IS NULL",
  )
    .bind(nowIso(), c.req.param("notificationId"), tenantId)
    .run();
  if (Number(res.meta.changes ?? 0) !== 1) throw notFound("Notification not found");
  return c.json({ ok: true });
});

api.get("/tenants/:tenantId/audit", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  return c.json({ events: await listAuditEvents(c.env, tenantId) });
});

api.get("/tenants/:tenantId/polls/:pollId/export", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "read");
  const poll = await loadPollForAdmin(c, tenantId, c.req.param("pollId"));
  const results = await computeResults(c.env, originOf(c), poll, { includeText: true });
  const format = c.req.query("format") === "csv" ? "csv" : "json";
  await recordAudit(c.env, {
    tenantId,
    actor: actorLabel(admin),
    action: "results.export",
    target: poll.id,
    detail: format,
  });
  if (format === "csv") {
    c.header("content-type", "text/csv; charset=utf-8");
    c.header("content-disposition", 'attachment; filename="results.csv"');
    return c.body(resultsToCsv(poll, results));
  }
  c.header("content-disposition", 'attachment; filename="results.json"');
  return c.json({ poll: await renderPoll(c, poll), results });
});

api.get("/tenants/:tenantId/export", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "read");
  const tenant = await c.env.DB.prepare("SELECT id, name, created_at FROM tenants WHERE id = ?1")
    .bind(tenantId)
    .first<{ id: string; name: string; created_at: string }>();
  if (!tenant) throw notFound("Workspace not found");
  const polls = await c.env.DB.prepare("SELECT * FROM polls WHERE tenant_id = ?1")
    .bind(tenantId)
    .all<PollRow>();
  const exported = [];
  for (const poll of polls.results) {
    const options = await listOptionRows(c.env, poll.id);
    exported.push({
      poll: await renderPoll(c, poll),
      results: await computeResults(c.env, originOf(c), poll, { includeText: true }),
    });
  }
  await recordAudit(c.env, {
    tenantId,
    actor: actorLabel(admin),
    action: "tenant.export",
  });
  c.header("content-disposition", 'attachment; filename="workspace.json"');
  return c.json({
    tenant,
    polls: exported,
    origins: await listTenantOrigins(c.env, tenantId),
    api_keys: (await listApiKeys(c.env, tenantId)).map(publicKey),
    audit: await listAuditEvents(c.env, tenantId, 200),
  });
});

api.get("/tenants/:tenantId/quotas", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  const quotas = await tenantQuotas(c.env, tenantId);
  const polls = await c.env.DB.prepare("SELECT COUNT(*) AS n FROM polls WHERE tenant_id = ?1")
    .bind(tenantId)
    .first<{ n: number }>();
  const keys = await c.env.DB.prepare(
    "SELECT COUNT(*) AS n FROM api_keys WHERE tenant_id = ?1 AND revoked_at IS NULL",
  )
    .bind(tenantId)
    .first<{ n: number }>();
  const hooks = await c.env.DB.prepare(
    "SELECT COUNT(*) AS n FROM webhooks WHERE tenant_id = ?1 AND disabled_at IS NULL",
  )
    .bind(tenantId)
    .first<{ n: number }>();
  return c.json({
    plan: quotas.plan,
    limits: {
      polls: quotas.polls,
      api_keys: quotas.keys,
      webhooks: quotas.webhooks,
      votes_per_day: quotas.votesPerDay,
    },
    used: {
      polls: Number(polls?.n ?? 0),
      api_keys: Number(keys?.n ?? 0),
      webhooks: Number(hooks?.n ?? 0),
    },
  });
});

api.get("/tenants/:tenantId/analytics", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  return c.json({
    days: await workspaceSubmissionSeries(c.env, tenantId),
    note: "Counts are submission events, not unique people.",
  });
});

api.get("/tenants/:tenantId/polls/:pollId/analytics", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  const poll = await loadPollForAdmin(c, tenantId, c.req.param("pollId"));
  return c.json({
    poll_id: poll.id,
    days: await pollSubmissionSeries(c.env, poll.id),
    note: "Counts are submission events, not unique people.",
  });
});

api.get("/tenants/:tenantId/members", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  return c.json({
    members: await listMembers(c.env, tenantId),
    invites: await listInvites(c.env, tenantId),
  });
});

api.post("/tenants/:tenantId/members", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  const body = await jsonBody(c);
  const accountId = body["account_id"];
  const email = body["email"];
  if (typeof accountId === "string") {
    const member = await addMember(c.env, tenantId, accountId, body["role"] ?? "member", admin);
    return c.json({ member }, 201);
  }
  if (typeof email === "string") {
    const outcome = await inviteMemberByEmail(c.env, tenantId, email, body["role"] ?? "member", admin);
    return outcome.kind === "member"
      ? c.json({ member: outcome.member }, 201)
      : c.json({ invite: outcome.invite }, 201);
  }
  throw badRequest('"account_id" or "email" must be a string');
});

api.patch("/tenants/:tenantId/members", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  const body = await jsonBody(c);
  const accountId = body["account_id"];
  if (typeof accountId !== "string") throw badRequest('"account_id" must be a string');
  await setMemberRole(c.env, tenantId, accountId, body["role"], admin);
  return c.json({ updated: true });
});

api.delete("/tenants/:tenantId/members", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  const body = await jsonBody(c);
  const accountId = body["account_id"];
  if (typeof accountId !== "string") throw badRequest('"account_id" must be a string');
  await removeMember(c.env, tenantId, accountId, admin);
  return c.json({ removed: true });
});

api.delete("/tenants/:tenantId/member-invites", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  const body = await jsonBody(c);
  const email = body["email"];
  if (typeof email !== "string") throw badRequest('"email" must be a string');
  await cancelInvite(c.env, tenantId, email, admin);
  return c.json({ removed: true });
});

api.get("/tenants/:tenantId/webhooks", async (c) => {
  const tenantId = c.req.param("tenantId");
  await requireAdmin(c, tenantId, "read");
  return c.json({ webhooks: await listWebhooks(c.env, tenantId) });
});

api.post("/tenants/:tenantId/webhooks", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  const body = await jsonBody(c);
  const url = body["url"];
  if (typeof url !== "string") throw badRequest('"url" must be a string');
  const rawEvents = body["events"];
  const events = Array.isArray(rawEvents) && rawEvents.length > 0
    ? rawEvents.filter((event): event is WebhookEvent => typeof event === "string" && (WEBHOOK_EVENTS as readonly string[]).includes(event))
    : [...WEBHOOK_EVENTS];
  const created = await createWebhook(c.env, tenantId, url, events);
  await recordAudit(c.env, {
    tenantId,
    actor: actorLabel(admin),
    action: "webhook.create",
    target: created.id,
    detail: created.url.slice(0, 200),
  });
  return c.json({ webhook: { id: created.id, url: created.url, events }, secret: created.secret }, 201);
});

api.post("/tenants/:tenantId/webhooks/:webhookId/disable", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  const ok = await disableWebhook(c.env, tenantId, c.req.param("webhookId"));
  if (!ok) throw notFound("Webhook not found");
  await recordAudit(c.env, {
    tenantId,
    actor: actorLabel(admin),
    action: "webhook.disable",
    target: c.req.param("webhookId"),
  });
  return c.json({ disabled: true });
});

api.get("/me", async (c) => {
  const user = await getSessionUser(c);
  if (!user) throw unauthorized("UNAUTHORIZED", "Sign in required");
  return c.json({
    profile: { account_id: user.accountId, email: user.email, name: user.name },
    auth: "oidc",
    password: null,
    note: selectAuthProvider(c.env.AUTH_PROVIDER).capabilities.localPasswords
      ? "This deployment stores passwords. Email confirmation and password reset use the configured email adapter."
      : "Sign-in is delegated to the configured identity provider. This app stores no password.",
    workspaces: await listMemberships(c.env, user.accountId),
  });
});

api.get("/me/export", async (c) => {
  const user = await getSessionUser(c);
  if (!user) throw unauthorized("UNAUTHORIZED", "Sign in required");
  c.header("content-disposition", 'attachment; filename="account.json"');
  c.header("cache-control", "private, no-store");
  return c.json({
    profile: { account_id: user.accountId, email: user.email, name: user.name },
    workspaces: await listMemberships(c.env, user.accountId),
    note: "Secrets, voter tokens, and free-text answers are omitted.",
  });
});

api.delete("/me", async (c) => {
  assertSameOriginMutation(c);
  const user = await getSessionUser(c);
  if (!user) throw unauthorized("UNAUTHORIZED", "Sign in required");
  const body = await jsonBody(c);
  if (body["confirm"] !== "delete my data") {
    throw badRequest('Send {"confirm":"delete my data"} to delete this app\'s copy of your data');
  }
  const result = await deleteAccountData(c.env, user.accountId);
  return c.json({ deleted: true, ...result, idp_account: "unchanged" });
});

api.delete("/tenants/:tenantId", async (c) => {
  const tenantId = c.req.param("tenantId");
  const admin = await requireAdmin(c, tenantId, "write", "owner");
  const body = await jsonBody(c);
  const confirm = body["confirm_name"];
  if (typeof confirm !== "string") throw badRequest('"confirm_name" must match the workspace name');
  const tenant = await c.env.DB.prepare("SELECT name FROM tenants WHERE id = ?1")
    .bind(tenantId)
    .first<{ name: string }>();
  if (!tenant) throw notFound("Workspace not found");
  if (confirm !== tenant.name) throw badRequest('"confirm_name" must match the workspace name');
  await recordAudit(c.env, {
    tenantId,
    actor: actorLabel(admin),
    action: "tenant.delete",
    detail: tenant.name.slice(0, 80),
  });
  await deleteWorkspace(c.env, tenantId);
  return c.json({ deleted: true });
});

export { ApiError };
export type { OptionRow, TenantRow };
