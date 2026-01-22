import type { LedgerEntry } from './entry.js';
import { validateEvent, type EventType, type PayloadByType } from './schema.js';

/**
 * Rules that look for suspicious behaviour in entries that are otherwise
 * intact. A valid signature says who recorded an event, not that it was wise.
 */

export type AnomalyRule =
  | 'SETPOINT_BURST'
  | 'SETPOINT_OUT_OF_BAND'
  | 'SETPOINT_JUMP'
  | 'SETPOINT_DISCONTINUITY'
  | 'ALARM_MASS_ACK'
  | 'LOGIN_BRUTE_FORCE'
  | 'DEPLOY_UNAPPROVED';

export type AnomalySeverity = 'low' | 'medium' | 'high';
export const SEVERITIES: readonly AnomalySeverity[] = ['low', 'medium', 'high'];

export interface Anomaly {
  rule: AnomalyRule;
  severity: AnomalySeverity;
  /** Entries that triggered the rule, oldest first. */
  indices: number[];
  /** Tag, workstation or environment the finding is about. */
  subject: string;
  actors: string[];
  from: string;
  to: string;
  message: string;
}

export interface AnomalyConfig {
  /** Overrides of one tag inside the window that count as a burst. */
  burstCount: number;
  burstWindowSeconds: number;
  /** Largest unremarkable step, as a fraction of the engineering range. */
  jumpFraction: number;
  /** Alarms acknowledged by one person inside the window that count as rubber-stamping. */
  ackCount: number;
  ackWindowSeconds: number;
  /** Failed logins on one workstation inside the window that count as guessing. */
  loginFailureCount: number;
  loginWindowSeconds: number;
}

export const DEFAULT_ANOMALY_CONFIG: AnomalyConfig = {
  burstCount: 5,
  burstWindowSeconds: 120,
  jumpFraction: 0.25,
  ackCount: 8,
  ackWindowSeconds: 30,
  loginFailureCount: 5,
  loginWindowSeconds: 300,
};

type EntryOf<T extends EventType> = Omit<LedgerEntry, 'payload'> & { payload: PayloadByType[T] };

const ofType = <T extends EventType>(entries: readonly LedgerEntry[], type: T): EntryOf<T>[] =>
  entries.filter((entry) => entry.type === type) as unknown as EntryOf<T>[];

const time = (entry: { timestamp: string }): number => Date.parse(entry.timestamp);

function groupBy<T>(items: readonly T[], key: (item: T) => string): Map<string, T[]> {
  const groups = new Map<string, T[]>();
  for (const item of items) {
    const group = groups.get(key(item));
    if (group) group.push(item);
    else groups.set(key(item), [item]);
  }
  return groups;
}

/** Runs of items with at least `count` inside a sliding window. Overlapping windows are merged. */
function findBursts<T extends { timestamp: string }>(items: readonly T[], count: number, windowSeconds: number): T[][] {
  const bursts: { from: number; to: number }[] = [];
  let from = 0;
  items.forEach((item, to) => {
    while (time(item) - time(items[from]!) > windowSeconds * 1_000) from++;
    if (to - from + 1 < count) return;
    const last = bursts.at(-1);
    if (last && from <= last.to) last.to = to;
    else bursts.push({ from, to });
  });
  return bursts.map((burst) => items.slice(burst.from, burst.to + 1));
}

type Hit = Pick<LedgerEntry, 'index' | 'actor' | 'timestamp'>;

function finding(
  rule: AnomalyRule,
  severity: AnomalySeverity,
  subject: string,
  hits: readonly Hit[],
  message: string,
): Anomaly {
  return {
    rule,
    severity,
    indices: hits.map((hit) => hit.index),
    subject,
    actors: [...new Set(hits.map((hit) => hit.actor))],
    from: hits[0]!.timestamp,
    to: hits.at(-1)!.timestamp,
    message,
  };
}

const seconds = (hits: readonly Hit[]): number => Math.round((time(hits.at(-1)!) - time(hits[0]!)) / 1_000);
const rounded = (value: number): string => String(Number(value.toPrecision(6)));

function setpointRules(entries: readonly LedgerEntry[], config: AnomalyConfig): Anomaly[] {
  const found: Anomaly[] = [];
  const rank = new Map(entries.map((e) => e.index).sort((a, b) => a - b).map((index, i) => [index, i]));
  /** False when entries between the two are missing here, which could explain a difference. */
  const isComplete = (from: number, to: number): boolean => rank.get(to)! - rank.get(from)! === to - from;
  const byTag = groupBy(ofType(entries, 'plc.setpoint_override'), (e) => `${e.payload.plc}/${e.payload.tag}`);

  for (const [subject, overrides] of byTag) {
    for (const burst of findBursts(overrides, config.burstCount, config.burstWindowSeconds)) {
      found.push(
        finding('SETPOINT_BURST', 'high', subject, burst, `${burst.length} overrides within ${seconds(burst)} s`),
      );
    }

    overrides.forEach((entry, i) => {
      const { oldValue, newValue, lowLimit, highLimit, unit } = entry.payload;

      if ((lowLimit !== undefined && newValue < lowLimit) || (highLimit !== undefined && newValue > highLimit)) {
        const band = `${lowLimit ?? '-∞'} to ${highLimit ?? '∞'} ${unit}`;
        found.push(
          finding('SETPOINT_OUT_OF_BAND', 'high', subject, [entry], `${newValue} ${unit} is outside ${band}`),
        );
      }

      // Without limits the old value is the only scale available.
      const range = lowLimit !== undefined && highLimit !== undefined ? highLimit - lowLimit : Math.abs(oldValue);
      const step = Math.abs(newValue - oldValue);
      if (range > 0 && step / range > config.jumpFraction) {
        const percent = Math.round((step / range) * 100);
        found.push(
          finding(
            'SETPOINT_JUMP',
            'medium',
            subject,
            [entry],
            `moved ${rounded(step)} ${unit} in one step (${oldValue} to ${newValue}), ${percent}% of range`,
          ),
        );
      }

      // The recorded "before" should be the last recorded "after".
      const previous = overrides[i - 1];
      if (previous && previous.payload.newValue !== oldValue && isComplete(previous.index, entry.index)) {
        found.push(
          finding(
            'SETPOINT_DISCONTINUITY',
            'medium',
            subject,
            [previous, entry],
            `was left at ${previous.payload.newValue} ${unit} but started from ${oldValue}; a change was not recorded`,
          ),
        );
      }
    });
  }
  return found;
}

function alarmRules(entries: readonly LedgerEntry[], config: AnomalyConfig): Anomaly[] {
  const found: Anomaly[] = [];
  for (const [actor, acks] of groupBy(ofType(entries, 'alarm.acknowledged'), (e) => e.actor)) {
    for (const burst of findBursts(acks, config.ackCount, config.ackWindowSeconds)) {
      const serious = burst.filter((e) => e.payload.severity === 'high' || e.payload.severity === 'critical').length;
      found.push(
        finding(
          'ALARM_MASS_ACK',
          serious > 0 ? 'high' : 'medium',
          actor,
          burst,
          `${burst.length} alarms acknowledged within ${seconds(burst)} s, ${serious} of them high or critical`,
        ),
      );
    }
  }
  return found;
}

function loginRules(entries: readonly LedgerEntry[], config: AnomalyConfig): Anomaly[] {
  const found: Anomaly[] = [];
  for (const [workstation, logins] of groupBy(ofType(entries, 'operator.login'), (e) => e.payload.workstation)) {
    const failures = logins.filter((e) => !e.payload.success);
    for (const burst of findBursts(failures, config.loginFailureCount, config.loginWindowSeconds)) {
      const end = time(burst.at(-1)!);
      const breach = logins.find(
        (e) => e.payload.success && time(e) >= end && time(e) - end <= config.loginWindowSeconds * 1_000,
      );
      const message = `${burst.length} failed logins within ${seconds(burst)} s`;
      found.push(
        breach
          ? finding('LOGIN_BRUTE_FORCE', 'high', workstation, [...burst, breach], `${message}, then a success as ${breach.actor}`)
          : finding('LOGIN_BRUTE_FORCE', 'medium', workstation, burst, message),
      );
    }
  }
  return found;
}

function deploymentRules(entries: readonly LedgerEntry[]): Anomaly[] {
  return ofType(entries, 'ci.deployment').flatMap((entry) => {
    const { approvedBy, environment, pipeline, commit } = entry.payload;
    if (approvedBy !== undefined && approvedBy !== entry.actor) return [];
    const why = approvedBy === undefined ? 'deployed without a recorded approver' : 'approved by the person who deployed it';
    return [
      finding('DEPLOY_UNAPPROVED', 'medium', environment, [entry], `${pipeline} ${commit.slice(0, 7)} was ${why}`),
    ];
  });
}

export function detectAnomalies(
  entries: readonly LedgerEntry[],
  overrides: Partial<AnomalyConfig> = {},
): Anomaly[] {
  const config = { ...DEFAULT_ANOMALY_CONFIG, ...overrides };
  // Entries read from a damaged file can hold anything, so skip what the rules cannot interpret.
  const usable = entries.filter(({ type, actor, source, payload }) => validateEvent({ type, actor, source, payload }).length === 0);
  const ordered = usable.sort((a, b) => time(a) - time(b) || a.index - b.index);
  return [
    ...setpointRules(ordered, config),
    ...alarmRules(ordered, config),
    ...loginRules(ordered, config),
    ...deploymentRules(ordered),
  ].sort((a, b) => a.indices[0]! - b.indices[0]! || a.rule.localeCompare(b.rule));
}
