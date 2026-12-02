import type { KeyObject } from 'node:crypto';
import { clientAssertion } from '../auth/upstreamToken.ts';
import { McpError } from '../errors.ts';
import { canonicalJson, sha256 } from '../consent/confirmation.ts';
import { postAuditEnvelope } from '../upstream/client.ts';
import { z } from 'zod';

const common = z.strictObject({
  schema_version: z.literal(1),
  event_id: z.uuid(),
  timestamp: z.string(),
  correlation_id: z.string(),
  grant_id: z.string(),
  user_id: z.string(),
  client_id: z.string(),
  tool: z.string(),
  scope: z.string(),
  argument_hash: z.string().regex(/^[a-f0-9]{64}$/),
  introspection: z.literal('active'),
  confirmation: z.enum(['required', 'confirmed', 'not_required']),
});
export const completionSchema = common.extend({
  phase: z.literal('completion'),
  outcome: z.enum(['success', 'failure']),
  exchange: z.enum(['succeeded', 'failed', 'not_attempted', 'not_required']),
  upstream_status_class: z.enum(['2xx', '3xx', '4xx', '5xx']).nullable(),
  latency_ms: z.number().nonnegative(),
});
export type AuditEvent =
  | (z.infer<typeof common> & { phase: 'started' })
  | z.infer<typeof completionSchema>;
export type AuditWriter = (event: AuditEvent, remaining: () => number) => Promise<void>;

export function argumentHash(args: unknown): string {
  try {
    return sha256(canonicalJson(args));
  } catch {
    throw new McpError({
      class: 'invalid_input',
      field: 'arguments',
      constraint: 'Provide valid JSON arguments.',
    });
  }
}

const ackSchema = z.object({
  success: z.literal(true),
  data: z.object({
    acknowledged: z.tuple([
      z.object({ event_id: z.string(), phase: z.enum(['started', 'completion']) }),
    ]),
  }),
});

export function createAuditWriter(url: string, clientId: string, key: KeyObject): AuditWriter {
  const endpoint = new URL(url);
  const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(endpoint.hostname);
  if (
    endpoint.username ||
    endpoint.password ||
    endpoint.search ||
    endpoint.hash ||
    !(endpoint.protocol === 'https:' || (loopback && endpoint.protocol === 'http:'))
  ) {
    throw new Error('Invalid audit endpoint');
  }
  return async (event, remaining) => {
    const body = JSON.stringify({ events: [event] });
    const bodySha256 = sha256(body);
    if (remaining() > 0) {
      const assertion = await clientAssertion({
        key,
        clientId,
        audience: endpoint.href,
        bodySha256,
      });
      const budget = remaining();
      if (budget < 1) throw new Error('Audit delivery unacknowledged');
      const reply = await postAuditEnvelope(endpoint.href, body, assertion, budget);
      const ack = ackSchema.safeParse(reply);
      const record = ack.success ? ack.data.data.acknowledged[0] : undefined;
      if (record?.event_id === event.event_id && record.phase === event.phase) return;
    }
    throw new Error('Audit delivery unacknowledged');
  };
}
