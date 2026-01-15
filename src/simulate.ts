import type { KeyObject } from 'node:crypto';
import { Ledger } from './ledger.js';
import type { AlarmSeverity, EventInput, PpeItem } from './schema.js';

export const INCIDENTS = ['burst', 'jump', 'bypass', 'mass-ack', 'brute-force', 'self-approve'] as const;
export type Incident = (typeof INCIDENTS)[number];

export interface SimulationOptions {
  /** Routine events to generate; incidents add their own on top. */
  events?: number;
  seed?: number;
  start?: Date;
  incidents?: readonly Incident[];
}

export interface TimedEvent {
  at: Date;
  event: EventInput;
}

/** mulberry32: tiny seeded generator, so a seed always gives the same shift. */
function randomFrom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4_294_967_296;
  };
}

interface Loop {
  plc: string;
  tag: string;
  unit: string;
  value: number;
  step: number;
  low: number;
  high: number;
  hmi: string;
}

const plantLoops = (): Loop[] => [
  { plc: 'PLC-07', tag: 'TIC-101.SP', unit: '°C', value: 72.5, step: 0.5, low: 40, high: 95, hmi: 'HMI-02' },
  { plc: 'PLC-07', tag: 'PIC-204.SP', unit: 'bar', value: 4.2, step: 0.1, low: 1, high: 8, hmi: 'HMI-02' },
  { plc: 'PLC-11', tag: 'FIC-310.SP', unit: 'm3/h', value: 118, step: 2, low: 20, high: 180, hmi: 'HMI-05' },
  { plc: 'PLC-11', tag: 'LIC-318.SP', unit: '%', value: 61, step: 1, low: 15, high: 90, hmi: 'HMI-05' },
  { plc: 'PLC-14', tag: 'SIC-402.SP', unit: 'rpm', value: 1450, step: 10, low: 600, high: 1800, hmi: 'HMI-05' },
];

const OPERATORS = ['op.reyes', 'op.lindqvist', 'op.adeyemi'] as const;
const REASONS = ['recipe step change', 'compensating ambient temperature', 'line speed change', 'supervisor request'];
const ALARMS: readonly { tag: string; message: string; severity: AlarmSeverity }[] = [
  { tag: 'PT-204.HI', message: 'Discharge pressure high', severity: 'high' },
  { tag: 'LT-318.LO', message: 'Buffer tank level low', severity: 'medium' },
  { tag: 'TT-101.DEV', message: 'Temperature deviation from setpoint', severity: 'low' },
  { tag: 'VT-402.HI', message: 'Pump vibration high', severity: 'high' },
  { tag: 'ES-001.TRIP', message: 'Emergency stop circuit open', severity: 'critical' },
];
const CAMERAS = [
  { camera: 'CAM-14', zone: 'Press line 2' },
  { camera: 'CAM-15', zone: 'Loading dock' },
  { camera: 'CAM-21', zone: 'Chemical store' },
] as const;
const PPE: readonly PpeItem[] = ['hard_hat', 'hi_vis_vest', 'eye_protection', 'gloves'];

/** Generate one shift of believable plant activity, in time order. */
export function simulateShift(options: SimulationOptions = {}): TimedEvent[] {
  const { events = 40, seed = 1, start = new Date('2025-12-22T06:00:00.000Z'), incidents = [] } = options;
  if (!Number.isSafeInteger(events) || events < 0) throw new RangeError('events must be a whole number');

  const random = randomFrom(seed);
  const pick = <T>(items: readonly T[]): T => items[Math.floor(random() * items.length)]!;
  const between = (low: number, high: number): number => low + Math.floor(random() * (high - low + 1));
  const hex = (length: number): string => Array.from({ length }, () => between(0, 15).toString(16)).join('');

  const loops = plantLoops();
  const out: TimedEvent[] = [];
  let now = start.getTime();
  let alarmNumber = between(2_000, 2_400);
  const emit = (secondsLater: number, event: EventInput): void => {
    now += secondsLater * 1_000;
    out.push({ at: new Date(now), event });
  };

  const login = (actor: string, workstation: string, success: boolean): EventInput => ({
    type: 'operator.login',
    actor,
    source: workstation,
    payload: { workstation, method: success ? 'badge' : 'password', success, role: 'operator' },
  });
  const override = (loop: Loop, newValue: number, actor: string, reason: string): EventInput => {
    const oldValue = loop.value;
    loop.value = Number(newValue.toFixed(2));
    return {
      type: 'plc.setpoint_override',
      actor,
      source: loop.hmi,
      payload: {
        plc: loop.plc,
        tag: loop.tag,
        unit: loop.unit,
        oldValue,
        newValue: loop.value,
        lowLimit: loop.low,
        highLimit: loop.high,
        reason,
      },
    };
  };
  const acknowledge = (actor: string): EventInput => {
    const alarm = pick(ALARMS);
    return {
      type: 'alarm.acknowledged',
      actor,
      source: 'SCADA-A',
      payload: {
        alarmId: `ALM-${alarmNumber++}`,
        ...alarm,
        raisedAt: new Date(now - between(5, 90) * 1_000).toISOString(),
      },
    };
  };
  const deployment = (actor: string, approvedBy: string): EventInput => ({
    type: 'ci.deployment',
    actor,
    source: 'ci-ot-gateway',
    payload: {
      pipeline: pick(['plc-logic', 'hmi-screens', 'historian-config']),
      commit: hex(40),
      environment: pick(['line-2', 'utilities']),
      status: 'succeeded',
      artifactSha256: hex(64),
      approvedBy,
    },
  });

  const routine = (): EventInput => {
    const roll = random();
    if (roll < 0.36) {
      const loop = pick(loops);
      const direction = loop.value + loop.step * 3 > loop.high ? -1 : loop.value - loop.step * 3 < loop.low ? 1 : pick([-1, 1]);
      return override(loop, loop.value + direction * loop.step * between(1, 3), pick(OPERATORS), pick(REASONS));
    }
    if (roll < 0.6) return acknowledge(pick(OPERATORS));
    if (roll < 0.86) {
      const compliant = random() < 0.85;
      return {
        type: 'safety.ppe',
        actor: 'ppe-detector',
        source: 'camera-gateway',
        payload: { ...pick(CAMERAS), item: pick(PPE), compliant, confidence: between(81, 99) / 100, frameSha256: hex(64) },
      };
    }
    if (roll < 0.95) return login(pick(OPERATORS), pick(['HMI-02', 'HMI-05']), true);
    return deployment('ci-runner', 'eng.okafor');
  };

  const incident: Record<Incident, () => void> = {
    burst: () => {
      for (let i = 0; i < 7; i++) {
        emit(i === 0 ? 240 : between(6, 12), override(loops[1]!, loops[1]!.value + 0.2, 'op.adeyemi', 'manual adjustment'));
      }
    },
    jump: () => {
      const loop = loops[0]!;
      emit(300, override(loop, loop.high + 13, 'op.lindqvist', 'manual adjustment'));
      emit(150, override(loop, 72.5, 'op.reyes', 'restored after review'));
    },
    bypass: () => {
      const loop = loops[2]!;
      emit(200, override(loop, loop.value + loop.step, 'op.reyes', 'line speed change'));
      loop.value += loop.step * 4; // changed at the panel, never recorded
      emit(420, override(loop, loop.value + loop.step, 'op.reyes', 'line speed change'));
    },
    'mass-ack': () => {
      for (let i = 0; i < 9; i++) emit(i === 0 ? 180 : between(1, 3), acknowledge('op.adeyemi'));
    },
    'brute-force': () => {
      for (let i = 0; i < 6; i++) emit(i === 0 ? 360 : between(4, 9), login('eng.admin', 'HMI-05', false));
      emit(20, login('eng.admin', 'HMI-05', true));
    },
    'self-approve': () => emit(500, deployment('eng.novak', 'eng.novak')),
  };

  for (const operator of OPERATORS) emit(between(20, 90), login(operator, 'HMI-02', true));
  // Spread the incidents over the shift, in the order they were asked for.
  const queue = [...incidents];
  for (let i = 0; i < events; i++) {
    emit(between(120, 900), routine());
    while (queue.length > 0 && (i + 1) * (incidents.length + 1) >= events * (incidents.length - queue.length + 1)) {
      incident[queue.shift()!]();
    }
  }
  for (const name of queue) incident[name]();
  return out;
}

/** Write a simulated shift to a new ledger. Entries carry the simulated time. */
export function createSimulatedLedger(
  path: string,
  privateKey: KeyObject,
  options: SimulationOptions & { site?: string; ledgerId?: string } = {},
): Ledger {
  const shift = simulateShift(options);
  const times = [options.start ?? new Date('2025-12-22T06:00:00.000Z'), ...shift.map((item) => item.at)];
  let next = 0;
  const ledger = Ledger.create(path, {
    privateKey,
    site: options.site ?? 'Demo plant',
    ...(options.ledgerId === undefined ? {} : { ledgerId: options.ledgerId }),
    clock: () => times[next++]!,
  });
  ledger.appendMany(shift.map((item) => item.event));
  return ledger;
}
