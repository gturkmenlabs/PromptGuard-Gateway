import { AuditLog } from '../types';

/** Median measured scan time, or undefined when no log has a measurement (demo records do not). */
export function medianLatency(logs: AuditLog[]): number | undefined {
  const times = logs
    .flatMap(log => (log.latencyMs === undefined ? [] : [log.latencyMs]))
    .sort((a, b) => a - b);
  if (times.length === 0) return undefined;
  const middle = Math.floor(times.length / 2);
  return times.length % 2 ? times[middle] : (times[middle - 1] + times[middle]) / 2;
}

/** Browsers round their clock to about 0.1 ms, so shorter times are shown as a bound. */
export function formatLatency(ms: number | undefined): string {
  if (ms === undefined) return '—';
  return ms < 0.1 ? '<0.1 ms' : `${ms.toFixed(1)} ms`;
}
