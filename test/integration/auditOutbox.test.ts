import { randomUUID } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createAuditOutbox, type AuditNotice } from '../../src/audit/outbox.ts';
import { completionSchema, type AuditEvent, type AuditWriter } from '../../src/audit/logger.ts';
import { connectKeyValue, type KeyValueConnection } from '../../src/upstream/client.ts';
import { sha256 } from '../../src/consent/confirmation.ts';

const url = process.env.MCP_CONFIRMATION_TEST_REDIS_URL;
const startEvent = (): AuditEvent => ({
  schema_version: 1,
  event_id: randomUUID(),
  correlation_id: randomUUID(),
  grant_id: randomUUID(),
  client_id: 'test-client',
  user_id: '42',
  tool: 'nutrition_lookup',
  scope: 'nutrition:read',
  argument_hash: 'a'.repeat(64),
  timestamp: new Date().toISOString(),
  introspection: 'active',
  confirmation: 'not_required',
  phase: 'started',
});

describe.skipIf(!url)('shared Redis final audit outbox', () => {
  let first: KeyValueConnection;
  let second: KeyValueConnection;
  let destination: string;
  let keys: string[];
  let stop: (() => void) | undefined;
  beforeEach(async () => {
    if (!url || !['127.0.0.1', 'localhost', '[::1]'].includes(new URL(url).hostname)) {
      throw new Error('Use isolated local Redis for audit tests');
    }
    destination = randomUUID();
    keys = ['due', 'events', 'attempts'].map((k) => 'mcp:audit:{' + sha256(destination) + '}:' + k);
    first = await connectKeyValue(url, 1000);
    second = await connectKeyValue(url, 1000);
  });
  afterEach(async () => {
    stop?.();
    stop = undefined;
    try {
      await second.eval("return redis.call('DEL', unpack(KEYS))", keys, [], 1000);
    } finally {
      first.close();
      second.close();
    }
  });

  it.each(['success', 'failure'] as const)(
    'recovers a saved %s after a sender restart and an ambiguous acknowledgement',
    async (outcome) => {
      const start = startEvent();
      const completion: AuditEvent = {
        ...start,
        phase: 'completion',
        outcome,
        exchange: 'not_required',
        latency_ms: 12,
        upstream_status_class: outcome === 'success' ? '2xx' : '5xx',
      };
      const notices: AuditNotice[] = [];
      const stored = new Map<string, string>();
      let attempts = 0;
      const backend: AuditWriter = (event) => {
        const key = event.event_id + '/' + event.phase;
        const bytes = JSON.stringify(event);
        if (stored.has(key)) expect(stored.get(key)).toBe(bytes);
        stored.set(key, bytes);
        if (event.phase === 'completion' && ++attempts === 1)
          return Promise.reject(new Error('ack lost after commit'));
        return Promise.resolve();
      };
      const sender = createAuditOutbox(first, destination, backend, (notice) =>
        notices.push(notice)
      );
      await sender.write(start, () => 1000);
      await sender.write(completion, () => 0);
      expect(attempts).toBe(0);
      expect(
        await second.eval(
          "return redis.call('HGET', KEYS[2], ARGV[1])",
          keys,
          [start.event_id],
          1000
        )
      ).toBe(JSON.stringify(completionSchema.parse(completion)));
      const replica = createAuditOutbox(second, destination, backend, (notice) =>
        notices.push(notice)
      );
      expect((await Promise.all([sender.deliverNext(), replica.deliverNext()])).sort()).toEqual([
        false,
        true,
      ]);
      expect(notices.at(-1)?.code).toBe('audit_completion_retry_pending');
      await sender.write(completion, () => 0);
      first.close();
      expect(await replica.deliverNext()).toBe(false);
      stop = replica.start();
      await vi.waitFor(
        () => {
          expect(notices.at(-1)?.code).toBe('audit_completion_acknowledged');
        },
        {
          timeout: 8000,
          interval: 100,
        }
      );
      expect(attempts).toBe(2);
      expect(stored.size).toBe(2); // A start and exactly one logical completion.
      expect(await second.eval("return redis.call('EXISTS', unpack(KEYS))", keys, [], 1000)).toBe(
        0
      );
    },
    12000
  );

  it('keeps a failed delivery pending with increasing gaps and never sends an unsaved completion', async () => {
    const start = startEvent();
    const done: AuditEvent = {
      ...start,
      phase: 'completion',
      outcome: 'failure',
      exchange: 'failed',
      latency_ms: 1,
      upstream_status_class: null,
    };
    const backend = vi.fn<AuditWriter>().mockRejectedValue(new Error('backend offline'));
    const queue = createAuditOutbox(first, destination, backend, vi.fn());
    const unexpected = { ...done, assertion: 'must-not-be-queued' };
    await expect(queue.write(unexpected, () => 100)).rejects.toThrow();
    expect(await second.eval("return redis.call('EXISTS', unpack(KEYS))", keys, [], 1000)).toBe(0);
    await expect(queue.write(start, () => 100)).rejects.toThrow('backend offline');
    await queue.write(done, () => 100);
    for (const wait of [5000, 10000, 20000]) {
      // Advance just this test event to due rather than sleeping between retries.
      await second.eval(
        "return redis.call('ZADD', KEYS[1], 0, ARGV[1])",
        keys,
        [done.event_id],
        1000
      );
      await queue.deliverNext();
      const gap = await second.eval(
        "local t=redis.call('TIME'); return redis.call('ZSCORE',KEYS[1],ARGV[1]) - t[1]*1000 - math.floor(t[2]/1000)",
        keys,
        [done.event_id],
        1000
      );
      expect(Number(gap)).toBeGreaterThan(wait - 2000);
      expect(Number(gap)).toBeLessThanOrEqual(wait);
    }
    first.close();
    const calls = backend.mock.calls.length;
    await expect(queue.write({ ...done, event_id: randomUUID() }, () => 100)).rejects.toThrow();
    expect(backend).toHaveBeenCalledTimes(calls);
  });
});
