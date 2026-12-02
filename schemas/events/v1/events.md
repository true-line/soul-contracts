# events/v1: MCP Events served by Harbor

Contract for the `events-v1` seam (platform PDR-0137, [Decisions discussion #137](https://github.com/true-line/agent-bot-platform/discussions/137)). Harbor serves the MCP Events extension (`io.modelcontextprotocol/events`, [ext-events](https://github.com/modelcontextprotocol/ext-events), Beta) on its MCP endpoint. Delivery, resume positions, errors and the wire messages follow that specification; this directory pins only what the platform adds: the occurrence envelope Harbor emits and one payload schema per event type.

| Event type | Payload schema | Delivery | Subscription arguments | Authoritative read |
| --- | --- | --- | --- | --- |
| `notice.received` | `notice-received.schema.json` | poll, push | `harness` (required, in the caller's scope) | `peek_notices` / `take_notices` by `id` |
| `relay.message` | `relay-message.schema.json` | poll, push | `harness` (required, in the caller's scope) | the event log itself; no tool copy |
| `relay.receipt` | `relay-receipt.schema.json` | poll, push | none | the event log itself; `send_message` returns the same status synchronously |
| `debug.heartbeat` | `debug-heartbeat.schema.json` | poll, push | `interval_seconds` (1 to 60, default 5) | none; test event |

Every delivered occurrence validates against `event-occurrence.schema.json`, and its `data` validates against the payload schema for its `name`.

## Rules

1. **Wake hints.** An event identifies what changed. It never leases, acknowledges or consumes anything, and receiving it authorizes nothing. Follow-up goes through the named tool with normal authorization.
2. **Untrusted.** Fields that originate outside the owner's control are omitted (notice titles and text) or the occurrence carries `_meta["ai.true-line/untrusted"] = true` (`relay.message`).
3. **Additive evolution.** Payload schemas tolerate unknown members. A new optional field is a compatible change. Removing, renaming or retyping a field, or narrowing an enum, ships under a new event name.
4. **Fallback.** A client that does not speak the extension uses the authoritative read column. A gap (`truncated: true`) is recovered the same way.
