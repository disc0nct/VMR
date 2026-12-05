/**
 * Small, dependency-free Prometheus text registry.
 *
 * Label names are declared when a metric is created and every metric has a
 * hard series cap. Values are aggregate counters/gauges/buckets only: no task,
 * device, tenant, request or error strings become labels, and observations do
 * not grow an unbounded sample array.
 */
export type MetricLabels = Readonly<Record<string, string>>;

type MetricKind = 'counter' | 'gauge' | 'histogram';
interface Series {
  value: number;
  count: number;
  sum: number;
  buckets: number[];
}
interface Definition {
  name: string;
  help: string;
  kind: MetricKind;
  labelNames: string[];
  buckets: number[];
  series: Map<string, Series>;
}

export interface RegistryOptions {
  maxSeriesPerMetric?: number;
  maxLabelValueLength?: number;
}

const METRIC_NAME = /^[a-zA-Z_:][a-zA-Z0-9_:]*$/;
const LABEL_NAME = /^[a-zA-Z_][a-zA-Z0-9_]*$/;
const DEFAULT_BUCKETS = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600];

function escapeHelp(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/\n/g, '\\n');
}
function escapeLabel(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
}
function formatNumber(value: number): string {
  if (Object.is(value, -0)) return '0';
  return String(value);
}
function finite(value: number, name: string, nonNegative = false): number {
  if (!Number.isFinite(value)) throw new Error(`${name} must be finite`);
  if (nonNegative && value < 0) throw new Error(`${name} must be non-negative`);
  return value;
}

class CounterMetric {
  constructor(private readonly registry: MetricsRegistry, private readonly definition: Definition) {}
  inc(value = 1, labels: MetricLabels = {}): void {
    finite(value, 'counter increment', true);
    this.registry.increment(this.definition, value, labels);
  }
  value(labels: MetricLabels = {}): number {
    return this.registry.seriesFor(this.definition, labels, false)?.value ?? 0;
  }
}

class GaugeMetric {
  constructor(private readonly registry: MetricsRegistry, private readonly definition: Definition) {}
  set(value: number, labels: MetricLabels = {}): void {
    finite(value, 'gauge value');
    this.registry.setValue(this.definition, value, labels);
  }
}

class HistogramMetric {
  constructor(private readonly registry: MetricsRegistry, private readonly definition: Definition) {}
  observe(value: number, labels: MetricLabels = {}): void {
    finite(value, 'histogram observation', true);
    this.registry.observe(this.definition, value, labels);
  }
  count(labels: MetricLabels = {}): number {
    return this.registry.seriesFor(this.definition, labels, false)?.count ?? 0;
  }
  /** Prometheus-style linear interpolation inside the first qualifying bucket. */
  quantile(q: number, labels: MetricLabels = {}): number | null {
    if (!Number.isFinite(q) || q < 0 || q > 1) throw new Error('quantile must be between 0 and 1');
    const series = this.registry.seriesFor(this.definition, labels, false);
    if (!series || series.count === 0) return null;
    if (q === 0) return 0;
    const rank = q * series.count;
    let previousCount = 0;
    for (let i = 0; i < this.definition.buckets.length; i++) {
      const upper = this.definition.buckets[i];
      const cumulative = series.buckets[i];
      if (cumulative >= rank) {
        const lower = i === 0 ? 0 : this.definition.buckets[i - 1];
        const inBucket = cumulative - previousCount;
        return inBucket === 0 ? upper : lower + ((rank - previousCount) / inBucket) * (upper - lower);
      }
      previousCount = cumulative;
    }
    return this.definition.buckets[this.definition.buckets.length - 1] ?? series.sum;
  }
}

export class MetricsRegistry {
  private readonly definitions = new Map<string, Definition>();
  private readonly handles = new Map<string, CounterMetric | GaugeMetric | HistogramMetric>();
  private readonly maxSeriesPerMetric: number;
  private readonly maxLabelValueLength: number;

  constructor(options: RegistryOptions = {}) {
    this.maxSeriesPerMetric = Math.max(1, Math.floor(options.maxSeriesPerMetric ?? 256));
    this.maxLabelValueLength = Math.max(1, Math.floor(options.maxLabelValueLength ?? 128));
  }

  counter(name: string, help: string, labelNames: readonly string[] = []): CounterMetric {
    const definition = this.define(name, help, 'counter', labelNames, []);
    return this.handle('counter', definition) as CounterMetric;
  }

  gauge(name: string, help: string, labelNames: readonly string[] = []): GaugeMetric {
    const definition = this.define(name, help, 'gauge', labelNames, []);
    return this.handle('gauge', definition) as GaugeMetric;
  }

  histogram(name: string, help: string, labelNames: readonly string[] = [], buckets: readonly number[] = DEFAULT_BUCKETS): HistogramMetric {
    const normalized = buckets.map((bucket) => finite(bucket, 'histogram bucket', true));
    if (!normalized.length || normalized.some((bucket, index) => index > 0 && bucket <= normalized[index - 1])) {
      throw new Error('histogram buckets must be non-empty, positive and strictly increasing');
    }
    const definition = this.define(name, help, 'histogram', labelNames, normalized);
    return this.handle('histogram', definition) as HistogramMetric;
  }

  /** Deterministic Prometheus text; no timestamps or process-random ordering. */
  render(): string {
    const lines: string[] = [];
    for (const definition of [...this.definitions.values()].sort((a, b) => a.name.localeCompare(b.name))) {
      lines.push(`# HELP ${definition.name} ${escapeHelp(definition.help)}`);
      lines.push(`# TYPE ${definition.name} ${definition.kind}`);
      const series = [...definition.series.entries()].sort(([a], [b]) => a.localeCompare(b));
      for (const [key, values] of series) {
        const labels = this.renderLabels(key);
        if (definition.kind === 'histogram') {
          for (let i = 0; i < definition.buckets.length; i++) {
            lines.push(`${definition.name}_bucket{le="${formatNumber(definition.buckets[i])}"${labels ? `,${labels}` : ''}} ${values.buckets[i]}`);
          }
          lines.push(`${definition.name}_bucket{le="+Inf"${labels ? `,${labels}` : ''}} ${values.count}`);
          lines.push(`${definition.name}_count${this.withLabels(labels)} ${values.count}`);
          lines.push(`${definition.name}_sum${this.withLabels(labels)} ${formatNumber(values.sum)}`);
        } else {
          lines.push(`${definition.name}${this.withLabels(labels)} ${formatNumber(values.value)}`);
        }
      }
    }
    return lines.length ? lines.join('\n') + '\n' : '';
  }

  private define(name: string, help: string, kind: MetricKind, labelNames: readonly string[], buckets: number[]): Definition {
    if (!METRIC_NAME.test(name)) throw new Error(`invalid metric name: ${name}`);
    const normalizedLabels = [...new Set(labelNames)];
    for (const label of normalizedLabels) {
      if (!LABEL_NAME.test(label) || label.startsWith('__')) throw new Error(`invalid label name: ${label}`);
    }
    const existing = this.definitions.get(name);
    if (existing) {
      if (existing.kind !== kind || existing.help !== help || existing.labelNames.join(',') !== normalizedLabels.join(',') ||
          existing.buckets.join(',') !== buckets.join(',')) {
        throw new Error(`metric "${name}" is already registered with a different definition`);
      }
      return existing;
    }
    const definition: Definition = {
      name, help, kind, labelNames: normalizedLabels, buckets: [...buckets], series: new Map(),
    };
    this.definitions.set(name, definition);
    if (!normalizedLabels.length) this.seriesFor(definition, {}, true);
    return definition;
  }

  private handle(kind: MetricKind, definition: Definition): CounterMetric | GaugeMetric | HistogramMetric {
    const existing = this.handles.get(definition.name);
    if (existing) return existing;
    const handle = kind === 'counter' ? new CounterMetric(this, definition)
      : kind === 'gauge' ? new GaugeMetric(this, definition)
      : new HistogramMetric(this, definition);
    this.handles.set(definition.name, handle);
    return handle;
  }

  private key(labels: MetricLabels, labelNames: readonly string[]): string {
    const allowed = new Set(labelNames);
    for (const key of Object.keys(labels)) {
      if (!allowed.has(key)) throw new Error(`unknown label "${key}" for metric`);
    }
    return JSON.stringify(labelNames.map((name) => {
      const raw = labels[name] ?? '';
      const value = String(raw);
      if (value.length > this.maxLabelValueLength) throw new Error(`label "${name}" exceeds the value length limit`);
      return [name, value];
    }));
  }

  private renderLabels(key: string): string {
    if (!key || key === '[]') return '';
    return (JSON.parse(key) as Array<[string, string]>)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, value]) => `${name}="${escapeLabel(value)}"`)
      .join(',');
  }

  private withLabels(labels: string): string {
    return labels ? `{${labels}}` : '';
  }

  /** @internal Shared by the metric handles; callers use counter/gauge/histogram methods. */
  seriesFor(definition: Definition, labels: MetricLabels, create: boolean): Series | undefined {
    const key = this.key(labels, definition.labelNames);
    const existing = definition.series.get(key);
    if (existing || !create) return existing;
    if (definition.series.size >= this.maxSeriesPerMetric) throw new Error(`metric "${definition.name}" reached its series limit`);
    const series: Series = { value: 0, count: 0, sum: 0, buckets: definition.buckets.map(() => 0) };
    definition.series.set(key, series);
    return series;
  }

  /** @internal */
  increment(definition: Definition, value: number, labels: MetricLabels): void {
    const series = this.seriesFor(definition, labels, true)!;
    series.value += value;
  }

  /** @internal */
  setValue(definition: Definition, value: number, labels: MetricLabels): void {
    const series = this.seriesFor(definition, labels, true)!;
    series.value = value;
  }

  /** @internal */
  observe(definition: Definition, value: number, labels: MetricLabels): void {
    const series = this.seriesFor(definition, labels, true)!;
    series.count++;
    series.sum += value;
    for (let i = 0; i < definition.buckets.length; i++) {
      if (value <= definition.buckets[i]) series.buckets[i]++;
    }
  }
}

export const metrics = new MetricsRegistry();

export const workerRunsTotal = metrics.counter('vmr_worker_runs_total', 'Background worker tick executions', ['worker']);
export const workerFailuresTotal = metrics.counter('vmr_worker_failures_total', 'Background worker tick failures', ['worker']);
export const workerTickDurationSeconds = metrics.histogram('vmr_worker_tick_duration_seconds', 'Background worker tick duration in seconds', ['worker']);
export const workerLastSuccessTimestamp = metrics.gauge('vmr_worker_last_success_timestamp_seconds', 'Unix timestamp of the last successful worker tick', ['worker']);
export const workerLastTickTimestamp = metrics.gauge('vmr_worker_last_tick_timestamp_seconds', 'Unix timestamp of the last worker tick start', ['worker']);
export const workerLagSeconds = metrics.gauge('vmr_worker_lag_seconds', 'Seconds since the last worker tick', ['worker']);
export const ingestFailuresTotal = metrics.counter('vmr_ingest_failures_total', 'Inventory ingest processing failures');
export const scanDurationSeconds = metrics.histogram('vmr_scan_duration_seconds', 'Scan lifecycle duration in seconds', ['outcome']);
export const dispatchLatencySeconds = metrics.histogram('vmr_dispatch_latency_seconds', 'Task creation to first signed dispatch in seconds');
export const processUptimeSeconds = metrics.gauge('vmr_process_uptime_seconds', 'Process uptime in seconds');
export const processResidentMemoryBytes = metrics.gauge('vmr_process_resident_memory_bytes', 'Resident memory size in bytes');
export const processHeapUsedBytes = metrics.gauge('vmr_process_heap_used_bytes', 'Heap memory used in bytes');
export const databaseUp = metrics.gauge('vmr_database_up', 'Whether the database probe succeeded');
export const ingestQueueDepth = metrics.gauge('vmr_ingest_queue_depth', 'Pending or processing inventory ingest jobs', ['state']);
export const ingestOldestPendingAgeSeconds = metrics.gauge('vmr_ingest_oldest_pending_age_seconds', 'Age of the oldest pending inventory ingest job in seconds');
export const ingestOldestLeaseAgeSeconds = metrics.gauge('vmr_ingest_oldest_lease_age_seconds', 'Age of the oldest inspected inventory lease in seconds');
export const commandQueueDepth = metrics.gauge('vmr_command_queue_depth', 'Ready unconsumed command deliveries');
export const commandOldestAgeSeconds = metrics.gauge('vmr_command_oldest_age_seconds', 'Age of the oldest ready unconsumed command in seconds');
export const scanLastCompletedTimestamp = metrics.gauge('vmr_scan_last_completed_timestamp_seconds', 'Unix timestamp of the last completed scan');
export const scanLastFailedTimestamp = metrics.gauge('vmr_scan_last_failed_timestamp_seconds', 'Unix timestamp of the last failed scan');

export function recordWorkerTick(name: string, durationMs: number, ok: boolean, at: number = Date.now()): void {
  const labels = { worker: name };
  workerRunsTotal.inc(1, labels);
  if (!ok) workerFailuresTotal.inc(1, labels);
  workerTickDurationSeconds.observe(Math.max(0, durationMs / 1000), labels);
  workerLastTickTimestamp.set(at / 1000, labels);
  workerLagSeconds.set(0, labels);
  if (ok) workerLastSuccessTimestamp.set(at / 1000, labels);
}

export function refreshProcessMetrics(): void {
  processUptimeSeconds.set(process.uptime());
  processResidentMemoryBytes.set(process.memoryUsage().rss);
  processHeapUsedBytes.set(process.memoryUsage().heapUsed);
}

export function renderMetrics(): string {
  refreshProcessMetrics();
  return metrics.render();
}
