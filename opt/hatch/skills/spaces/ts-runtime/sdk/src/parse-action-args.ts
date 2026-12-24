import { z } from "zod";
import { requestIssueMessage } from "./request-messages";

const MAX_REPAIR_PASSES = 2;
const MAX_INLINE_FILE_DATA_CHARS = 8 * 1024;
const UNSAFE_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export interface ParseActionArgsOptions {
  readonly rejectInlineFileData?: boolean;
}

export interface ActionArgsError {
  readonly message: string;
  readonly issues: readonly z.core.$ZodIssue[];
}

export type ParseActionArgsResult<T> =
  | { readonly success: true; readonly data: T }
  | { readonly success: false; readonly error: ActionArgsError };

function isInlineFileData(text: string): boolean {
  if (text.length <= MAX_INLINE_FILE_DATA_CHARS) {
    return false;
  }
  let payload = text;
  if (text.startsWith("data:")) {
    const marker = text.indexOf(";base64,");
    if (marker === -1) {
      return false;
    }
    payload = text.slice(marker + ";base64,".length);
  }
  for (let i = 0; i < payload.length; i += 1) {
    const code = payload.charCodeAt(i);
    const ok =
      (code >= 48 && code <= 57) ||
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      code === 43 ||
      code === 47 ||
      code === 45 ||
      code === 95 ||
      code === 61;
    if (!ok) {
      return false;
    }
  }
  return true;
}

function containsDisallowedPayload(
  value: unknown,
  rejectInlineFileData: boolean,
): boolean {
  if (typeof value === "string") {
    return rejectInlineFileData && isInlineFileData(value);
  }
  if (Array.isArray(value)) {
    return value.some((item) =>
      containsDisallowedPayload(item, rejectInlineFileData),
    );
  }
  if (isPlainObject(value)) {
    if (Object.prototype.hasOwnProperty.call(value, "$file")) {
      return true;
    }
    for (const key of Object.keys(value)) {
      if (containsDisallowedPayload(value[key], rejectInlineFileData)) {
        return true;
      }
    }
  }
  return false;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function tryParseJsonObject(raw: string): Record<string, unknown> | undefined {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    return isPlainObject(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

function isSafeSegment(segment: PropertyKey): segment is string | number {
  if (typeof segment === "symbol") {
    return false;
  }
  return !UNSAFE_KEYS.has(String(segment));
}

function readAtPath(root: unknown, path: readonly PropertyKey[]): unknown {
  let current = root;
  for (const segment of path) {
    if (!isSafeSegment(segment)) {
      return undefined;
    }
    if (Array.isArray(current)) {
      const index = typeof segment === "number" ? segment : Number(segment);
      if (!Number.isInteger(index) || index < 0 || index >= current.length) {
        return undefined;
      }
      current = current[index];
    } else if (isPlainObject(current)) {
      const key = String(segment);
      if (!Object.prototype.hasOwnProperty.call(current, key)) {
        return undefined;
      }
      current = current[key];
    } else {
      return undefined;
    }
  }
  return current;
}

function cloneOnce<T extends object>(value: T, clones: WeakMap<object, object>): T {
  const existing = clones.get(value);
  if (existing !== undefined) {
    return existing as T;
  }
  const copy = (Array.isArray(value) ? value.slice() : { ...value }) as T;
  clones.set(value, copy);
  clones.set(copy, copy);
  return copy;
}

function writeAtPathCow(
  root: unknown,
  path: readonly PropertyKey[],
  replacement: unknown,
  clones: WeakMap<object, object>,
): unknown {
  if (path.length === 0) {
    return replacement;
  }
  if (!Array.isArray(root) && !isPlainObject(root)) {
    return root;
  }
  const rootClone = cloneOnce(root, clones);
  let cursor: unknown = rootClone;
  for (let i = 0; i < path.length - 1; i += 1) {
    const segment = path[i];
    if (segment === undefined || !isSafeSegment(segment)) {
      return rootClone;
    }
    if (Array.isArray(cursor)) {
      const index = typeof segment === "number" ? segment : Number(segment);
      if (!Number.isInteger(index) || index < 0 || index >= cursor.length) {
        return rootClone;
      }
      const child = cursor[index];
      if (!Array.isArray(child) && !isPlainObject(child)) {
        return rootClone;
      }
      const next = cloneOnce(child, clones);
      cursor[index] = next;
      cursor = next;
    } else if (isPlainObject(cursor)) {
      const key = String(segment);
      if (!Object.prototype.hasOwnProperty.call(cursor, key)) {
        return rootClone;
      }
      const child = cursor[key];
      if (!Array.isArray(child) && !isPlainObject(child)) {
        return rootClone;
      }
      const next = cloneOnce(child, clones);
      cursor[key] = next;
      cursor = next;
    } else {
      return rootClone;
    }
  }
  const last = path[path.length - 1];
  if (last === undefined || !isSafeSegment(last)) {
    return rootClone;
  }
  if (Array.isArray(cursor)) {
    const index = typeof last === "number" ? last : Number(last);
    if (Number.isInteger(index) && index >= 0 && index < cursor.length) {
      cursor[index] = replacement;
    }
  } else if (isPlainObject(cursor)) {
    const key = String(last);
    if (Object.prototype.hasOwnProperty.call(cursor, key)) {
      cursor[key] = replacement;
    }
  }
  return rootClone;
}

function repairStringifiedObjects(
  rawArgs: unknown,
  issues: readonly z.core.$ZodIssue[],
  rejectInlineFileData: boolean,
): { value: unknown; changed: boolean } {
  let current = rawArgs;
  let changed = false;
  const clones = new WeakMap<object, object>();
  for (const issue of issues) {
    if (issue.code !== "invalid_type") {
      continue;
    }
    const expected = (issue as { expected?: unknown }).expected;
    if (expected !== "object") {
      continue;
    }
    const existing = readAtPath(current, issue.path);
    if (typeof existing !== "string") {
      continue;
    }
    const decoded = tryParseJsonObject(existing);
    if (
      decoded === undefined ||
      containsDisallowedPayload(decoded, rejectInlineFileData)
    ) {
      continue;
    }
    current = writeAtPathCow(current, issue.path, decoded, clones);
    changed = true;
  }
  return { value: current, changed };
}

function isZodLikeError(err: unknown): err is ActionArgsError {
  if (err instanceof z.ZodError) {
    return true;
  }
  if (typeof err !== "object" || err === null) {
    return false;
  }
  const candidate = err as { name?: unknown; issues?: unknown; message?: unknown };
  return (
    candidate.name === "ZodError" &&
    Array.isArray(candidate.issues) &&
    typeof candidate.message === "string"
  );
}

function invokeRequestSchema<T extends z.ZodType>(
  schema: T,
  value: unknown,
): ParseActionArgsResult<z.output<T>> {
  const runtimeSchema = schema as unknown as {
    safeParse?: (
      input: unknown,
      params?: { error: typeof requestIssueMessage },
    ) => ParseActionArgsResult<z.output<T>>;
    parse: (
      input: unknown,
      params?: { error: typeof requestIssueMessage },
    ) => z.output<T>;
  };
  if (typeof runtimeSchema.safeParse === "function") {
    return runtimeSchema.safeParse(value, { error: requestIssueMessage });
  }
  try {
    return {
      success: true,
      data: runtimeSchema.parse(value, { error: requestIssueMessage }),
    };
  } catch (err) {
    if (isZodLikeError(err)) {
      return { success: false, error: err };
    }
    throw err;
  }
}

export function parseActionArgs<T extends z.ZodType>(
  schema: T,
  rawArgs: unknown,
  options?: ParseActionArgsOptions,
): ParseActionArgsResult<z.output<T>> {
  const rejectInlineFileData = options?.rejectInlineFileData === true;
  let current = rawArgs;
  let result = invokeRequestSchema(schema, current);
  if (result.success) {
    return result;
  }
  for (let pass = 0; pass < MAX_REPAIR_PASSES; pass += 1) {
    const issues = (result.error as { issues?: unknown } | undefined)?.issues;
    if (!Array.isArray(issues)) {
      return result;
    }
    const repaired = repairStringifiedObjects(
      current,
      issues as readonly z.core.$ZodIssue[],
      rejectInlineFileData,
    );
    if (!repaired.changed) {
      return result;
    }
    current = repaired.value;
    result = invokeRequestSchema(schema, current);
    if (result.success) {
      return result;
    }
  }
  return result;
}
