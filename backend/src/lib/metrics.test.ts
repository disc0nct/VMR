import { describe, expect, it } from 'vitest';
import { MetricsRegistry } from './metrics.js';

describe('MetricsRegistry', () => {
  it('renders counters and gauges deterministically with escaped, sorted labels', () => {
    const registry = new MetricsRegistry();
    const requests = registry.counter('vmr_test_requests_total', 'Test requests', ['method', 'route']);
    const depth = registry.gauge('vmr_test_depth', 'Test depth', ['queue']);
    requests.inc(2, { route: '/a"b', method: 'GET' });
    requests.inc(3, { method: 'GET', route: '/a"b' });
    depth.set(4, { queue: 'ingest' });

    const first = registry.render();
    const second = registry.render();

    expect(first).toBe(second);
    expect(first).toContain('# HELP vmr_test_requests_total Test requests\n');
    expect(first).toContain('# TYPE vmr_test_requests_total counter\n');
    expect(first).toContain('vmr_test_requests_total{method="GET",route="/a\\"b"} 5\n');
    expect(requests.value({ route: '/a"b', method: 'GET' })).toBe(5);
    expect(first).toContain('vmr_test_depth{queue="ingest"} 4\n');
    expect(first.indexOf('vmr_test_depth')).toBeLessThan(first.indexOf('vmr_test_requests_total'));
  });

  it('renders cumulative histogram buckets, count and sum, and derives quantiles', () => {
    const registry = new MetricsRegistry();
    const duration = registry.histogram('vmr_test_duration_seconds', 'Test duration', ['outcome'], [1, 2, 5]);
    for (const value of [1, 2, 3, 4]) duration.observe(value, { outcome: 'completed' });

    const text = registry.render();
    expect(text).toContain('vmr_test_duration_seconds_bucket{le="1",outcome="completed"} 1\n');
    expect(text).toContain('vmr_test_duration_seconds_bucket{le="2",outcome="completed"} 2\n');
    expect(text).toContain('vmr_test_duration_seconds_bucket{le="5",outcome="completed"} 4\n');
    expect(text).toContain('vmr_test_duration_seconds_bucket{le="+Inf",outcome="completed"} 4\n');
    expect(text).toContain('vmr_test_duration_seconds_count{outcome="completed"} 4\n');
    expect(text).toContain('vmr_test_duration_seconds_sum{outcome="completed"} 10\n');
    expect(duration.count({ outcome: 'completed' })).toBe(4);
    expect(duration.quantile(0.5, { outcome: 'completed' })).toBe(2);
    expect(duration.quantile(0.95, { outcome: 'completed' })).toBeCloseTo(4.7, 10);
  });

  it('refuses unbounded label names, excess series, and invalid observations', () => {
    const registry = new MetricsRegistry({ maxSeriesPerMetric: 1 });
    const counter = registry.counter('vmr_test_bounded_total', 'Bounded', ['worker']);

    expect(() => counter.inc(1, { worker: 'one', deviceId: 'raw-id' })).toThrow(/unknown label/);
    counter.inc(1, { worker: 'one' });
    expect(() => counter.inc(1, { worker: 'two' })).toThrow(/series limit/);
    expect(() => counter.inc(-1, { worker: 'one' })).toThrow(/non-negative/);
    expect(() => counter.inc(Number.NaN, { worker: 'one' })).toThrow(/finite/);

    const gauge = registry.gauge('vmr_test_invalid_gauge', 'Invalid gauge');
    expect(() => gauge.set(Number.POSITIVE_INFINITY)).toThrow(/finite/);
    const histogram = registry.histogram('vmr_test_invalid_histogram', 'Invalid histogram');
    expect(() => histogram.observe(-0.1)).toThrow(/non-negative/);
    expect(() => registry.counter('bad name', 'Bad')).toThrow(/metric name/);
    expect(() => registry.counter('vmr_bad_label', 'Bad', ['device.id'])).toThrow(/label name/);
  });

  it('keeps an empty histogram valid and returns no quantile before observations', () => {
    const registry = new MetricsRegistry();
    const histogram = registry.histogram('vmr_test_empty_seconds', 'Empty', [], [0.1, 1]);

    expect(histogram.count()).toBe(0);
    expect(histogram.quantile(0.5)).toBeNull();
    expect(registry.render()).toContain('vmr_test_empty_seconds_count 0\n');
    expect(registry.render()).toContain('vmr_test_empty_seconds_sum 0\n');
  });
});
