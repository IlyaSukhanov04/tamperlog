/**
 * Event schema for OT/SCADA and compliance records.
 *
 * Validation is strict: unknown payload fields are rejected so that a typo such
 * as `newVaule` never ends up signed into an append-only file.
 */

export interface SetpointOverride {
  plc: string;
  tag: string;
  unit: string;
  oldValue: number;
  newValue: number;
  /** Engineering limits for the tag, when known. */
  lowLimit?: number;
  highLimit?: number;
  reason?: string;
}

export type AlarmSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface AlarmAcknowledged {
  alarmId: string;
  tag: string;
  severity: AlarmSeverity;
  message: string;
  raisedAt: string;
  comment?: string;
}

export type PpeItem = 'hard_hat' | 'hi_vis_vest' | 'eye_protection' | 'gloves' | 'ear_protection' | 'harness';

export interface PpeObservation {
  camera: string;
  zone: string;
  item: PpeItem;
  compliant: boolean;
  /** Detector confidence between 0 and 1. */
  confidence: number;
  /** SHA-256 of the stored frame, so the image can live outside the ledger. */
  frameSha256?: string;
}

export interface OperatorLogin {
  workstation: string;
  method: 'password' | 'badge' | 'mfa';
  success: boolean;
  role?: string;
}

export interface CiDeployment {
  pipeline: string;
  commit: string;
  environment: string;
  status: 'succeeded' | 'failed' | 'rolled_back';
  artifactSha256?: string;
  approvedBy?: string;
}

export interface PayloadByType {
  'plc.setpoint_override': SetpointOverride;
  'alarm.acknowledged': AlarmAcknowledged;
  'safety.ppe': PpeObservation;
  'operator.login': OperatorLogin;
  'ci.deployment': CiDeployment;
}

export type EventType = keyof PayloadByType;

/** What callers hand to the ledger. Index, time, hashes and signature are added on append. */
export type EventInput = {
  [T in EventType]: {
    type: T;
    /** Who did it: operator id, service account, detector name. */
    actor: string;
    /** Where it was recorded: HMI, SCADA node, camera gateway, CI runner. */
    source: string;
    payload: PayloadByType[T];
  };
}[EventType];

type Check = (value: unknown) => string | null;
interface Field {
  check: Check;
  optional?: boolean;
}

const MAX_TEXT = 2_000;

const text: Check = (v) =>
  typeof v !== 'string' || v.trim() === ''
    ? 'must be a non-empty string'
    : v.length > MAX_TEXT
      ? `must be at most ${MAX_TEXT} characters`
      : null;
const number: Check = (v) => (typeof v === 'number' && Number.isFinite(v) ? null : 'must be a finite number');
const boolean: Check = (v) => (typeof v === 'boolean' ? null : 'must be true or false');
const ratio: Check = (v) => (typeof v === 'number' && v >= 0 && v <= 1 ? null : 'must be a number between 0 and 1');
const digest: Check = (v) =>
  typeof v === 'string' && /^[0-9a-f]{64}$/.test(v) ? null : 'must be a lowercase SHA-256 hex digest';
const commit: Check = (v) =>
  typeof v === 'string' && /^[0-9a-f]{7,64}$/.test(v) ? null : 'must be a hexadecimal commit id';
const timestamp: Check = (v) => (isTimestamp(v) ? null : 'must be a UTC timestamp like 2025-12-22T06:00:00.000Z');
const oneOf =
  (...allowed: string[]): Check =>
  (v) =>
    typeof v === 'string' && allowed.includes(v) ? null : `must be one of ${allowed.join(', ')}`;

const required = (check: Check): Field => ({ check });
const optional = (check: Check): Field => ({ check, optional: true });

const FIELDS: Record<EventType, Record<string, Field>> = {
  'plc.setpoint_override': {
    plc: required(text),
    tag: required(text),
    unit: required(text),
    oldValue: required(number),
    newValue: required(number),
    lowLimit: optional(number),
    highLimit: optional(number),
    reason: optional(text),
  },
  'alarm.acknowledged': {
    alarmId: required(text),
    tag: required(text),
    severity: required(oneOf('low', 'medium', 'high', 'critical')),
    message: required(text),
    raisedAt: required(timestamp),
    comment: optional(text),
  },
  'safety.ppe': {
    camera: required(text),
    zone: required(text),
    item: required(oneOf('hard_hat', 'hi_vis_vest', 'eye_protection', 'gloves', 'ear_protection', 'harness')),
    compliant: required(boolean),
    confidence: required(ratio),
    frameSha256: optional(digest),
  },
  'operator.login': {
    workstation: required(text),
    method: required(oneOf('password', 'badge', 'mfa')),
    success: required(boolean),
    role: optional(text),
  },
  'ci.deployment': {
    pipeline: required(text),
    commit: required(commit),
    environment: required(text),
    status: required(oneOf('succeeded', 'failed', 'rolled_back')),
    artifactSha256: optional(digest),
    approvedBy: optional(text),
  },
};

export const EVENT_TYPES = Object.keys(FIELDS) as EventType[];

export class SchemaError extends Error {
  override name = 'SchemaError';
  constructor(readonly problems: string[]) {
    super(`invalid event: ${problems.join('; ')}`);
  }
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** True for the one timestamp spelling the ledger writes: ISO 8601, UTC, milliseconds. */
export function isTimestamp(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const time = Date.parse(value);
  return Number.isFinite(time) && new Date(time).toISOString() === value;
}

/** Return every problem found in an event; an empty list means it is valid. */
export function validateEvent(event: unknown): string[] {
  if (!isPlainObject(event)) return ['event must be an object'];
  const problems: string[] = [];

  for (const key of Object.keys(event)) {
    if (!['type', 'actor', 'source', 'payload'].includes(key)) problems.push(`unknown field "${key}"`);
  }
  for (const key of ['actor', 'source']) {
    const problem = text(event[key]);
    if (problem) problems.push(`${key} ${problem}`);
  }

  const type = event['type'];
  if (typeof type !== 'string' || !Object.hasOwn(FIELDS, type)) {
    problems.push(`type must be one of ${EVENT_TYPES.join(', ')}`);
    return problems;
  }
  const payload = event['payload'];
  if (!isPlainObject(payload)) {
    problems.push('payload must be an object');
    return problems;
  }

  const fields = FIELDS[type as EventType];
  for (const [name, field] of Object.entries(fields)) {
    if (payload[name] === undefined) {
      if (!field.optional) problems.push(`payload.${name} is required`);
      continue;
    }
    const problem = field.check(payload[name]);
    if (problem) problems.push(`payload.${name} ${problem}`);
  }
  for (const name of Object.keys(payload)) {
    if (!Object.hasOwn(fields, name)) problems.push(`unknown field "payload.${name}"`);
  }

  const { lowLimit, highLimit } = payload;
  if (typeof lowLimit === 'number' && typeof highLimit === 'number' && lowLimit >= highLimit) {
    problems.push('payload.lowLimit must be below payload.highLimit');
  }
  return problems;
}

export function assertEvent(event: unknown): asserts event is EventInput {
  const problems = validateEvent(event);
  if (problems.length > 0) throw new SchemaError(problems);
}
