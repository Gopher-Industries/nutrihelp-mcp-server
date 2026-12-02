import { completionSchema, type AuditEvent, type AuditWriter } from './logger.ts';
import { sha256 } from '../consent/confirmation.ts';

type Completion = Extract<AuditEvent, { phase: 'completion' }>;

// A Redis command may succeed even when its reply is lost. Re-enqueuing the same
// pending record must preserve its lease and backoff.
const enqueue = `
  local previous = redis.call('HGET', KEYS[2], ARGV[1])
  if previous and previous ~= ARGV[2] then return redis.error_reply('audit event conflict') end
  redis.call('HSETNX', KEYS[2], ARGV[1], ARGV[2])
  local t = redis.call('TIME')
  redis.call('ZADD', KEYS[1], 'NX', t[1] * 1000 + math.floor(t[2] / 1000), ARGV[1])
  return 1`;

// Reserve one delivery atomically across replicas. A crashed worker leaves the
// record scheduled for another attempt. No key expires while delivery is pending.
const claim = `
  local t = redis.call('TIME')
  local now = t[1] * 1000 + math.floor(t[2] / 1000)
  local id = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', now, 'LIMIT', 0, 1)[1]
  if not id then return nil end
  local attempt = redis.call('HINCRBY', KEYS[3], id, 1)
  local delay = math.min(300000, 5000 * 2 ^ math.min(attempt - 1, 6))
  redis.call('ZADD', KEYS[1], now + delay, id)
  return redis.call('HGET', KEYS[2], id)`;

const acknowledge = `
  redis.call('ZREM', KEYS[1], ARGV[1])
  redis.call('HDEL', KEYS[2], ARGV[1])
  redis.call('HDEL', KEYS[3], ARGV[1])
  return 1`;

export interface AuditNotice {
  code:
    | 'audit_completion_acknowledged'
    | 'audit_completion_retry_pending'
    | 'audit_outbox_unavailable';
  event_id?: string;
  correlation_id?: string;
  outcome?: Completion['outcome'];
  exchange?: Completion['exchange'];
}

export function createAuditOutbox(
  storage: {
    eval(script: string, keys: string[], args: string[], timeoutMs: number): Promise<unknown>;
  },
  destination: string,
  deliver: AuditWriter,
  notify: (notice: AuditNotice) => void
) {
  const prefix = 'mcp:audit:{' + sha256(destination) + '}:';
  const keys = ['due', 'events', 'attempts'].map((suffix) => prefix + suffix);
  const run = (script: string, args: string[]) => storage.eval(script, keys, args, 1000);
  const write: AuditWriter = async (event, remaining) => {
    if (event.phase === 'started') return deliver(event, remaining);
    // Persist the final outcome even if the business request used its entire budget.
    await run(enqueue, [event.event_id, JSON.stringify(completionSchema.parse(event))]);
  };

  async function deliverNext(): Promise<boolean> {
    const raw = await run(claim, []);
    if (raw === null) return false;
    if (typeof raw !== 'string') throw new Error('Invalid audit outbox record');
    const event = completionSchema.parse(JSON.parse(raw));
    const { event_id, correlation_id, outcome, exchange } = event;
    const notice = { event_id, correlation_id, outcome, exchange };
    const deadline = Date.now() + 3000;
    try {
      await deliver(event, () => deadline - Date.now());
    } catch {
      notify({ code: 'audit_completion_retry_pending', ...notice });
      return true;
    }
    await run(acknowledge, [event_id]);
    notify({ code: 'audit_completion_acknowledged', ...notice });
    return true;
  }

  function start() {
    let stopped = false;
    let timer: ReturnType<typeof setTimeout>;
    async function tick() {
      let delay = 500;
      try {
        if (await deliverNext()) delay = 0;
      } catch {
        notify({ code: 'audit_outbox_unavailable' });
        delay = 5000;
      }
      if (!stopped) timer = setTimeout(() => void tick(), delay).unref();
    }
    void tick();
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }
  return { write, deliverNext, start };
}
