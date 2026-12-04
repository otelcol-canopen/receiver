# canopenreceiver emitted telemetry

This documents the telemetry this receiver produces automatically, in
addition to whatever user-configured fields (`pdo[].fields[]`,
`sdo.sniff.objects[].fields[]`, `raw.sniff.messages[].fields[]`) are
emitted under their configured names.

All metrics and logs share a resource with attribute `network.interface.name`
(the configured SocketCAN interface name), plus `canopen.node_id` when the
event is attributable to a specific node. The interface belongs to the
observing host and helps identify the bus; a node ID is only unique within a
CAN network. Add deployment-specific resource identity when correlating
multiple collectors or buses.

SDO index/subindex and raw COB-ID identify the measurement or event, not the
resource. They appear on SDO and raw metric data points and log records.
For SDOs, index and subindex are integers; raw COB-IDs are hexadecimal strings.
The receiver-generated `canopen.name`, SDO index/subindex, and raw COB-ID
take precedence over configured field attributes with the same keys.

This changes the previous telemetry schema: `canopen.interface` is replaced
by `network.interface.name`, and `canopen.pdo.name`, `canopen.raw.message`
and `canopen.raw.transaction` are replaced by `canopen.name`.
`canopen.node_id` is no longer
duplicated on heartbeat, EMCY, and SDO log records; SDO index/subindex and raw
COB-ID are no longer resource attributes. Update downstream queries and
dashboards to use the resource node ID and the record/data point attributes.

## Attribute conventions

`network.interface.name` is an OpenTelemetry semantic convention (release
candidate). The remaining receiver-generated attributes are custom CANopen
attributes; there is no equivalent CANopen convention in the OpenTelemetry
attribute registry:

| Attribute | Meaning |
|---|---|
| `canopen.node_id` | Node address within the CAN network. |
| `canopen.name` | Configured object/message/transaction name, or its generated fallback; for built-in logs, the event kind. |
| `canopen.sdo.index`, `canopen.sdo.subindex` | Object dictionary address, as integers. |
| `canopen.sdo.direction`, `canopen.sdo.operation` | Transfer direction and operation. |
| `canopen.cob_id` | CAN arbitration identifier, as a hexadecimal string. |
| `canopen.nmt_state` | Node state in a heartbeat change log. |
| `canopen.emcy.error_code`, `canopen.emcy.register` | Emergency code and error register. |
| `canopen.raw.data` | Hexadecimal frame payload; on raw metrics this may have high cardinality. |

`canopen.name` is an application-specific attribute, not the OpenTelemetry
EventName field. The latter identifies a fixed event class, not an individual
configured message or object. See the [attribute registry](https://opentelemetry.io/docs/specs/semconv/registry/attributes/)
and [event naming rules](https://opentelemetry.io/docs/specs/semconv/general/events/#event-name).
Deployment-provided attributes are outside the receiver's schema.

Names are optional for configured SDO objects, PDOs, raw messages,
transactions, and fields. Unnamed objects use `0xINDEX:0xSUBINDEX`; PDOs
use their COB-ID; raw messages use their COB-ID and sorted match conditions;
transactions use the request COB-ID and payload. Unnamed fields use a
source-specific metric/body key containing their bit offset and zero-based
field position. Raw metric/body keys also include match conditions or request
payload to distinguish sources sharing a COB-ID. Reordering unnamed fields
changes their generated names. Configured names must still be unique where
required, including against generated fallbacks.

## Metrics

### `canopen.node.nmt_state`

- **Type**: gauge (unitless integer NMT state code)
- **Enabled by**: `heartbeat.metrics: true`
- **Attributes (resource)**: `network.interface.name`, `canopen.node_id`
- **Value**: raw NMT state byte from the heartbeat frame (`0x00` bootup,
  `0x04` stopped, `0x05` operational, `0x7F` pre-operational).
- Emitted on every heartbeat frame, not just on state changes.

### `canopen.node.emcy_error_register`

- **Type**: gauge (unitless)
- **Enabled by**: `emcy.metrics: true`
- **Attributes (resource)**: `network.interface.name`, `canopen.node_id`
- **Value**: the CiA 301 error register byte from the EMCY frame.
- Emitted on every EMCY frame.

### `canopen.raw.frames`

- **Type**: non-monotonic cumulative sum; one point with value `1` per
  captured raw frame.
- **Enabled by**: `raw.sniff.metrics: true`, for a COB-ID listed in
  `raw.sniff.cob_ids`.
- **Attributes (resource)**: `network.interface.name`.
- **Attributes (point)**: `canopen.cob_id` (hex string), `canopen.raw.data`
  (uppercase hexadecimal payload).
- No protocol decoding is performed. This exists to capture non-CANopen or
  vendor-proprietary traffic sharing the bus (e.g. a service-tool protocol)
  so it can be decoded by a separate, downstream component.

### User-configured metrics (`sdo.sniff.objects[]`, `sdo.poll.objects[]`, `pdo[].fields[]`, `raw.sniff.messages[].fields[]`)

- **Type**: gauge or sum (per field's `metric_type`), named by the field's
  `name`.
- **Enabled by**: the individual field's `metrics: true`. Not supported for
  `bytes`/`visible_string` fields.
- **Attributes (point)**: SDO fields include `canopen.sdo.index` and
  `canopen.sdo.subindex`; raw message and raw transaction fields include
  `canopen.cob_id`. Configured field attributes are also included.
- Multiple SDO channels can be configured on the same CAN interface. Each
  channel specifies its node ID and client/server COB-ID pair. Configured
  COB-IDs may use nonstandard assignments; they are only required to be
  valid standard 11-bit CAN IDs and unique across the configured channels.
- There is no generic undecoded fallback for SDO transfers - only
  explicitly declared `sdo.sniff.objects[]`/`sdo.poll.objects[]` are ever
  emitted; any object's structure (including a multi-field struct) can
  always be declared precisely.

### Declarative raw message decoding (`raw.sniff.messages[]`)

- For fixed-layout vendor frames, `raw.sniff.messages[]` decodes named
  fields directly (same semantics as `pdo[].fields[]`: type, bit offset,
  scale/offset, unit, `metrics`, `logs`, `metric_type`, `attributes`)
  instead of emitting opaque raw hex, so a bespoke downstream processor is
  often unnecessary.
- Each message may declare `match[]` byte-equality conditions (ANDed) to
  discriminate its shape from other messages sharing the same COB-ID, such
  as a vendor command word echoed at the start of the payload. A message
  with no `match[]` matches every frame on its `cob_id`.
- Decoded fields are emitted as metrics/logs under their own configured
  name, following the same emission rules as PDO fields — not as
  `canopen.raw.frames` / raw hex.
- If a frame's COB-ID has declared messages but none of them match, the
  frame falls back to the generic raw-hex capture (`canopen.raw.frames` /
  raw-frame log) described above, when `raw.sniff.metrics`/`raw.sniff.logs`
  is set.
- Declaring a message automatically enables raw capture on its `cob_id`;
  it does not need to also appear in `raw.sniff.cob_ids[]`.

## Logs

### Heartbeat / NMT state changes

- **Enabled by**: `heartbeat.logs: true`
- **Emitted**: only when a node's NMT state changes (not on every
  heartbeat), to avoid flooding logs on a node that stays in one state.
- **Severity**: Info
- **Attributes**: `canopen.name`, `canopen.nmt_state` (string, e.g. `"operational"`).

### EMCY (emergency) messages

- **Enabled by**: `emcy.logs: true`
- **Emitted**: on every EMCY frame.
- **Severity**: Warn (Info if the error code is `0x0000`, i.e. "error
  reset/no error").
- **Attributes**: `canopen.name`, `canopen.emcy.error_code` (int),
  `canopen.emcy.register` (int). The log body includes a human-readable
  description of the CiA 301 error code category.

### User-configured field logs (PDO/SDO object/raw message/raw transaction)

- **Enabled by**: at least one field in the group having `logs: true`.
- **Emitted**: once per matched frame/completed SDO transfer, combining
  every field in that group with `logs: true` into a **single** structured
  log record - not one record per field. Aborted SDO transfers produce no
  emission (there's no data to decode).
- **Severity**: Info
- **Body**: the decoded field value directly when exactly one field is logged;
  when multiple fields are logged, a structured map keyed by each field's
  `name` (the same identifier used for its metric, if any) is used. Values are
  a hex string for `bytes`, the string itself for `visible_string`, or the
  scaled numeric value otherwise.
- **Attributes**: context metadata only, never the decoded values -
  `canopen.name` for every record, `canopen.sdo.index`/
  `canopen.sdo.subindex`/`canopen.sdo.direction`/`canopen.sdo.operation`
  (SDO object), or `canopen.cob_id` (raw message) - plus every field's
  static `attributes:`, merged in.
  Active SDO poll responses use the same object fields and structured body
  format as passively observed transfers.

### Raw frame capture

- **Enabled by**: `raw.sniff.metrics` / `raw.sniff.logs`, for a COB-ID listed
  in `raw.sniff.cob_ids`.
- **Emitted**: once per matched frame, with no protocol interpretation.
- **Severity**: Info
- **Attributes**: `canopen.name`, `canopen.cob_id` (hex string) and `canopen.raw.data`
  (uppercase hexadecimal payload).

### Raw transactions

Raw transactions use `raw.transactions[]` to send a configured request,
wait for a matching response COB-ID, decode its configured fields, and emit
metrics/logs. This is protocol-agnostic request/response support; vendor
payloads and field names belong in deployment configuration.
- **Attributes**: `canopen.cob_id` (hex string),
  `canopen.name` (transaction name), and each logged
  field's static `attributes:`. Decoded field values are in the log body,
  as a scalar for one field or a structured map for multiple fields.
