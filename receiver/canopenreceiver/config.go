// Package canopenreceiver implements an OpenTelemetry Collector receiver for
// CANopen traffic over Linux SocketCAN. This version supports passive
// sniffing of standard SDO (including segmented transfers), PDO/EMCY/heartbeat
// traffic, active SDO uploads, and declarative raw frames. Configuration
// controls which signals are decoded and whether each is emitted as a metric,
// a log, or both.
package canopenreceiver

import (
	"errors"
	"fmt"
	"math"
	"reflect"
	"sort"
	"strings"
	"time"

	"go.opentelemetry.io/collector/component"

	"github.com/otelcol-canopen/receiver/receiver/canopenreceiver/internal/codec"
)

// MetricType selects the OTel metric data point type for a signal emitted as
// a metric.
type MetricType string

const (
	MetricGauge MetricType = "gauge"
	MetricSum   MetricType = "sum"
)

func (t MetricType) validate() error {
	switch t {
	case "", MetricGauge, MetricSum:
		return nil
	default:
		return fmt.Errorf("invalid metric_type %q: must be one of gauge, sum", t)
	}
}

// FieldConfig describes how to decode and emit a single named value
// extracted from a CAN frame or completed SDO payload. Declaring several
// FieldConfig entries against one payload (a PDO, a raw message, a
// completed SDO transfer, or a raw transaction's response) decodes a
// struct - e.g. a multi-field CANopen record - one FieldConfig per member.
type FieldConfig struct {
	// Name is the metric name (metric emission), and the key this field's
	// value is stored under in the structured log body map (log
	// emission). Must be unique within its containing scope (e.g. one
	// PDO's field list).
	Name string `mapstructure:"name"`

	// BitOffset is the 0-based, LSB-first bit offset into the frame payload
	// where this field starts.
	BitOffset int `mapstructure:"bit_offset"`

	// Type is the CANopen data type used to interpret the bits/bytes at
	// BitOffset. One of the codec.DataType constants.
	Type codec.DataType `mapstructure:"type"`

	// ByteLen is the number of bytes to read for Type == bytes or
	// visible_string. Zero reads the remaining payload. Ignored for
	// fixed-width numeric types.
	ByteLen int `mapstructure:"byte_len"`

	// Scale and Offset apply a linear transform (value*Scale + Offset) to
	// numeric fields before emission. Scale defaults to 1 when zero.
	Scale  float64 `mapstructure:"scale"`
	Offset float64 `mapstructure:"offset"`

	// Unit is an optional UCUM-ish unit string attached to metrics/logs.
	Unit string `mapstructure:"unit"`

	Metrics bool `mapstructure:"metrics"`
	Logs    bool `mapstructure:"logs"`

	// MetricType selects gauge vs. sum when Metrics is enabled. Defaults
	// to gauge.
	MetricType MetricType `mapstructure:"metric_type"`

	// Attributes are additional static datapoint/log record attributes
	// attached to every emitted metric data point / log record for this
	// field. Values may be strings, bools, or numbers; numeric YAML
	// scalars are preserved as numeric OTLP attributes (see
	// validateStaticAttributes and emit.putAttribute).
	Attributes map[string]any `mapstructure:"attributes"`
}

func fieldName(field FieldConfig, prefix string) string {
	if field.Name != "" {
		return field.Name
	}
	return fmt.Sprintf("%s.bit_%d", prefix, field.BitOffset)
}

func pdoName(p PDOConfig) string {
	if p.Name != "" {
		return p.Name
	}
	return fmt.Sprintf("0x%03X", p.CobID)
}

func pdoFieldPrefix(cobID uint32) string {
	return fmt.Sprintf("canopen.pdo.cob_%03x", cobID)
}

func sdoName(s SDOObjectConfig) string {
	if s.Name != "" {
		return s.Name
	}
	return fmt.Sprintf("0x%04X:0x%02X", s.Index, s.SubIndex)
}

func sdoFieldPrefix(index uint16, subindex uint8) string {
	return fmt.Sprintf("canopen.sdo.index_%04x.subindex_%02x", index, subindex)
}

func rawMessageSelector(r RawMessageConfig) string {
	matches := make([]string, 0, len(r.Match))
	for _, match := range r.Match {
		matches = append(matches, fmt.Sprintf("%d_%02x", match.ByteOffset, match.Value))
	}
	sort.Strings(matches)
	return strings.Join(matches, ".")
}

func rawMessageName(r RawMessageConfig) string {
	if r.Name != "" {
		return r.Name
	}
	name := fmt.Sprintf("0x%03X", r.CobID)
	if selector := rawMessageSelector(r); selector != "" {
		name += ".match." + selector
	}
	return name
}

func rawMessageFieldPrefix(r RawMessageConfig) string {
	prefix := fmt.Sprintf("canopen.raw.cob_%03x", r.CobID)
	if selector := rawMessageSelector(r); selector != "" {
		prefix += ".match." + selector
	}
	return prefix
}

func rawTransactionName(r RawTransactionConfig) string {
	if r.Name != "" {
		return r.Name
	}
	return fmt.Sprintf("0x%03X.%X", r.CobID, r.Payload)
}

func rawTransactionFieldPrefix(r RawTransactionConfig) string {
	return fmt.Sprintf("canopen.raw.transaction.cob_%03x.request_%x", r.CobID, r.Payload)
}

func (s *FieldConfig) validate(scope, name string) error {
	if s.BitOffset < 0 {
		return fmt.Errorf("%s %q: bit_offset must be >= 0", scope, name)
	}
	if !s.Type.Valid() {
		return fmt.Errorf("%s %q: unsupported type %q", scope, name, s.Type)
	}
	if s.Type == codec.UintAuto {
		if s.BitOffset%8 != 0 {
			return fmt.Errorf("%s %q: bit_offset must be byte-aligned for uint_auto", scope, name)
		}
		if s.ByteLen != 0 {
			return fmt.Errorf("%s %q: byte_len must be omitted for uint_auto", scope, name)
		}
	}
	if s.Type == codec.Bytes || s.Type == codec.VisibleString {
		if s.ByteLen < 0 {
			return fmt.Errorf("%s %q: byte_len must be >= 0 for type %q", scope, name, s.Type)
		}
		if s.BitOffset%8 != 0 {
			return fmt.Errorf("%s %q: bit_offset must be byte-aligned for type %q", scope, name, s.Type)
		}
		if s.Metrics {
			return fmt.Errorf("%s %q: metrics is not supported for type %q; use logs instead", scope, name, s.Type)
		}
	}
	if err := s.MetricType.validate(); err != nil {
		return fmt.Errorf("%s %q: %w", scope, name, err)
	}
	if err := validateStaticAttributes(scope+" "+name, s.Attributes); err != nil {
		return err
	}
	return nil
}

func validateFields(fields []FieldConfig, scope, prefix string) error {
	seen := make(map[string]struct{}, len(fields))
	offsets := make(map[int]int, len(fields))
	for _, field := range fields {
		name := fieldName(field, prefix)
		if err := field.validate(scope+" field", name); err != nil {
			return err
		}
		offsets[field.BitOffset]++
	}
	for _, field := range fields {
		if field.Name == "" && offsets[field.BitOffset] > 1 {
			return fmt.Errorf("%s: fields sharing bit_offset %d must have explicit names", scope, field.BitOffset)
		}
		name := fieldName(field, prefix)
		if _, dup := seen[name]; dup {
			return fmt.Errorf("%s: duplicate field name %q", scope, name)
		}
		seen[name] = struct{}{}
	}
	return nil
}

var receiverAttributeKeys = map[string]struct{}{
	"network.interface.name":  {},
	"canopen.node_id":         {},
	"canopen.name":            {},
	"canopen.sdo.index":       {},
	"canopen.sdo.subindex":    {},
	"canopen.sdo.direction":   {},
	"canopen.sdo.operation":   {},
	"canopen.cob_id":          {},
	"canopen.nmt_state":       {},
	"canopen.emcy.error_code": {},
	"canopen.emcy.register":   {},
	"canopen.raw.data":        {},
}

// validateStaticAttributes checks reserved keys and that each attribute value has a
// type the confmap YAML decoder can actually produce: string, bool, int
// (the platform word size; only used for values that fit in it), int64
// (larger signed values, notably on 32-bit builds), uint64 (positive values
// too large for int64), or float64 (values with a decimal point, or ones
// too large for int64/uint64). No other types are reachable from config, so
// none of Go's narrower numeric types (int8/16/32, uint/8/16/32, float32)
// are accepted here.
func validateStaticAttributes(scope string, attrs map[string]any) error {
	for key, value := range attrs {
		if _, reserved := receiverAttributeKeys[key]; reserved {
			return fmt.Errorf("%s attribute %q: key is reserved by the canopen receiver", scope, key)
		}
		switch value := value.(type) {
		case string, bool, int, int64, float64:
		case uint64:
			if value > math.MaxInt64 {
				return fmt.Errorf("%s attribute %q: uint64 value %d exceeds supported int64 range", scope, key, value)
			}
		default:
			return fmt.Errorf("%s attribute %q: unsupported static attribute type %T", scope, key, value)
		}
	}
	return nil
}

// PDOConfig describes a single PDO (or any other frame identified by a fixed
// COB-ID) to decode.
type PDOConfig struct {
	// Name identifies this PDO definition in logs/errors.
	Name string `mapstructure:"name"`
	// CobID is the CAN arbitration ID (COB-ID) this PDO is transmitted on.
	CobID uint32 `mapstructure:"cob_id"`
	// Fields are the values to decode from this PDO's payload. Multiple
	// entries decode a struct from one frame.
	Fields []FieldConfig `mapstructure:"fields"`
}

func (p *PDOConfig) validate() error {
	name := pdoName(*p)
	if p.CobID == 0 || p.CobID > 0x1FFFFFFF {
		return fmt.Errorf("pdo %q: cob_id 0x%X out of range", name, p.CobID)
	}
	if len(p.Fields) == 0 {
		return fmt.Errorf("pdo %q: must declare at least one field", name)
	}
	return validateFields(p.Fields, fmt.Sprintf("pdo %q", name), pdoFieldPrefix(p.CobID))
}

// SimpleEventConfig configures emission for a built-in sniffed event class
// (heartbeat/NMT state changes and EMCY emergency messages) that doesn't need
// a user-declared signal table.
type SimpleEventConfig struct {
	Metrics bool `mapstructure:"metrics"`
	Logs    bool `mapstructure:"logs"`
}

func (s *SimpleEventConfig) validate(name string) error {
	return nil
}

// SDOObjectConfig identifies one SDO object (node/index/sub-index) and
// decodes one or more named values from its completed transfer payload.
// Multiple Fields entries decode a struct - e.g. a multi-field CANopen
// record - from one object; a single entry decodes a plain scalar object.
type SDOObjectConfig struct {
	Name     string        `mapstructure:"name"`
	NodeID   uint8         `mapstructure:"node_id"`
	Index    uint16        `mapstructure:"index"`
	SubIndex uint8         `mapstructure:"sub_index"`
	Fields   []FieldConfig `mapstructure:"fields"`
}

func (s *SDOObjectConfig) validate(scope string) error {
	if s.NodeID < 1 || s.NodeID > 127 {
		return fmt.Errorf("%s: node_id %d out of range 1..127", scope, s.NodeID)
	}
	if len(s.Fields) == 0 {
		return fmt.Errorf("%s: must declare at least one field", scope)
	}
	return validateFields(s.Fields, scope, sdoFieldPrefix(s.Index, s.SubIndex))
}

// SDOSniffConfig configures passive observation of SDO frames exchanged by
// other nodes. It never initiates an SDO transfer.
type SDOSniffConfig struct {
	Channels []SDOChannelConfig `mapstructure:"channels"`
	Objects  []SDOObjectConfig  `mapstructure:"objects"`
}

// SDOPollConfig configures active SDO upload requests for the declared objects.
type SDOPollConfig struct {
	Mode       string            `mapstructure:"mode"`
	Interval   time.Duration     `mapstructure:"interval"`
	Timeout    time.Duration     `mapstructure:"timeout"`
	Retry      bool              `mapstructure:"retry"`
	Backoff    time.Duration     `mapstructure:"backoff"`
	MaxBackoff time.Duration     `mapstructure:"max_backoff"`
	MaxRetries *int              `mapstructure:"max_retries"`
	Objects    []SDOObjectConfig `mapstructure:"objects"`
}

func (p *SDOPollConfig) validate() error {
	if p.Mode == "" {
		p.Mode = "once"
	}
	if p.Mode != "once" && p.Mode != "interval" {
		return errors.New("sdo.poll: mode must be one of once, interval")
	}
	if p.Mode == "interval" && p.Interval <= 0 {
		return errors.New("sdo.poll: interval must be > 0 in interval mode")
	}
	if p.Timeout < 0 {
		return errors.New("sdo.poll: timeout must be >= 0")
	}
	if p.Backoff < 0 || p.MaxBackoff < 0 {
		return errors.New("sdo.poll: backoff values must be >= 0")
	}
	if p.MaxBackoff > 0 && p.Backoff > p.MaxBackoff {
		return errors.New("sdo.poll: max_backoff must be >= backoff")
	}
	if p.MaxRetries != nil && *p.MaxRetries < 0 {
		return errors.New("sdo.poll: max_retries must be >= 0")
	}
	if p.Mode == "once" && p.Retry && p.MaxRetries == nil {
		return errors.New("sdo.poll: max_retries is required when retry is enabled in once mode")
	}
	seen := make(map[string]struct{}, len(p.Objects))
	for i := range p.Objects {
		if err := p.Objects[i].validate(fmt.Sprintf("sdo.poll.objects[%d]", i)); err != nil {
			return err
		}
		key := fmt.Sprintf("%d:%04X:%02X", p.Objects[i].NodeID, p.Objects[i].Index, p.Objects[i].SubIndex)
		if _, duplicate := seen[key]; duplicate {
			return fmt.Errorf("sdo.poll.objects: duplicate object %s", key)
		}
		seen[key] = struct{}{}
	}
	return nil
}

// validatePDOs checks a list of PDOConfig for internal validity and
// duplicate names/COB-IDs.
func validatePDOs(pdos []PDOConfig) error {
	seen := make(map[string]struct{}, len(pdos))
	cobIDs := make(map[uint32]struct{}, len(pdos))
	for i := range pdos {
		if err := pdos[i].validate(); err != nil {
			return err
		}
		name := pdoName(pdos[i])
		if _, dup := seen[name]; dup {
			return fmt.Errorf("pdo: duplicate pdo name %q", name)
		}
		seen[name] = struct{}{}
		if _, dup := cobIDs[pdos[i].CobID]; dup {
			return fmt.Errorf("pdo: duplicate cob_id 0x%X", pdos[i].CobID)
		}
		cobIDs[pdos[i].CobID] = struct{}{}
	}
	return nil
}

// SDOChannelConfig identifies one standard CANopen SDO client/server COB-ID
// pair. Multiple channels may use the same node ID.
type SDOChannelConfig struct {
	NodeID              uint8  `mapstructure:"node_id"`
	ClientToServerCobID uint32 `mapstructure:"client_to_server_cob_id"`
	ServerToClientCobID uint32 `mapstructure:"server_to_client_cob_id"`
}

func (c *SDOChannelConfig) validate(index int) error {
	if c.NodeID == 0 || c.NodeID > 127 {
		return fmt.Errorf("sdo.sniff.channels[%d]: node_id must be in range 1..127", index)
	}
	if c.ClientToServerCobID > 0x7FF {
		return fmt.Errorf("sdo.sniff.channels[%d]: client_to_server_cob_id must be a standard CAN ID in range 0x000..0x7FF", index)
	}
	if c.ServerToClientCobID > 0x7FF {
		return fmt.Errorf("sdo.sniff.channels[%d]: server_to_client_cob_id must be a standard CAN ID in range 0x000..0x7FF", index)
	}
	return nil
}

func (s *SDOSniffConfig) validate() error {
	seen := make(map[uint32]struct{}, len(s.Channels)*2)
	for i := range s.Channels {
		if err := s.Channels[i].validate(i); err != nil {
			return err
		}
		for _, cobID := range []uint32{s.Channels[i].ClientToServerCobID, s.Channels[i].ServerToClientCobID} {
			if _, duplicate := seen[cobID]; duplicate {
				return fmt.Errorf("sdo.sniff.channels: duplicate cob_id 0x%03X", cobID)
			}
			seen[cobID] = struct{}{}
		}
	}
	objectSeen := make(map[string]struct{}, len(s.Objects))
	for i := range s.Objects {
		if err := s.Objects[i].validate(fmt.Sprintf("sdo.sniff.objects[%d]", i)); err != nil {
			return err
		}
		key := fmt.Sprintf("%d:%04X:%02X", s.Objects[i].NodeID, s.Objects[i].Index, s.Objects[i].SubIndex)
		if _, duplicate := objectSeen[key]; duplicate {
			return fmt.Errorf("sdo.sniff.objects: duplicate object %s", key)
		}
		objectSeen[key] = struct{}{}
	}
	return nil
}

// SDOConfig groups passive SDO sniffing and active object polling.
type SDOConfig struct {
	Sniff SDOSniffConfig `mapstructure:"sniff"`
	Poll  SDOPollConfig  `mapstructure:"poll"`
}

func (s *SDOConfig) validate() error {
	if err := s.Sniff.validate(); err != nil {
		return err
	}
	if err := s.Poll.validate(); err != nil {
		return err
	}
	if len(s.Poll.Objects) > 0 {
		polledNodes := make(map[uint8]struct{}, len(s.Poll.Objects))
		for _, object := range s.Poll.Objects {
			polledNodes[object.NodeID] = struct{}{}
		}
		channelCounts := make(map[uint8]int, len(s.Sniff.Channels))
		for _, channel := range s.Sniff.Channels {
			channelCounts[channel.NodeID]++
		}
		for nodeID := range polledNodes {
			if channelCounts[nodeID] > 1 {
				return fmt.Errorf("sdo.sniff.channels: node_id %d has multiple channels and cannot be polled unambiguously", nodeID)
			}
		}
	}
	passiveObjects := make(map[string]SDOObjectConfig, len(s.Sniff.Objects))
	for _, object := range s.Sniff.Objects {
		passiveObjects[sdoObjectKey(object)] = object
	}
	for i, object := range s.Poll.Objects {
		if passive, exists := passiveObjects[sdoObjectKey(object)]; exists && (!reflect.DeepEqual(passive.Fields, object.Fields) || sdoName(passive) != sdoName(object)) {
			return fmt.Errorf("sdo.poll.objects[%d]: configuration conflicts with passive object %s", i, sdoObjectKey(object))
		}
	}
	return nil
}

func sdoObjectKey(object SDOObjectConfig) string {
	return fmt.Sprintf("%d:%04X:%02X", object.NodeID, object.Index, object.SubIndex)
}

// RawMatchByte is a byte-equality condition used to discriminate between
// multiple raw message shapes that share the same COB-ID (e.g. several
// vendor commands multiplexed onto one CAN ID, distinguished by an echoed
// command word at a fixed offset).
type RawMatchByte struct {
	ByteOffset int   `mapstructure:"byte_offset"`
	Value      uint8 `mapstructure:"value"`
}

func (m *RawMatchByte) validate(scope string) error {
	if m.ByteOffset < 0 || m.ByteOffset > 7 {
		return fmt.Errorf("%s: byte_offset must be 0..7", scope)
	}
	return nil
}

// RawMessageConfig declares a decodable shape for frames on a given COB-ID
// that are not standard CANopen SDO/PDO framing (e.g. a vendor
// application-layer command/response). Match narrows which frames on
// CobID this definition applies to (useful when one COB-ID multiplexes
// several command types); an empty Match matches every frame on CobID.
// Fields decode values from the payload exactly like a PDO's fields,
// using the same types/bit offsets/scale, so no bespoke processor is
// needed for fixed-layout vendor protocols; multiple entries decode a
// struct from one frame.
type RawMessageConfig struct {
	Name   string         `mapstructure:"name"`
	CobID  uint32         `mapstructure:"cob_id"`
	Match  []RawMatchByte `mapstructure:"match"`
	Fields []FieldConfig  `mapstructure:"fields"`
}

func (t RawTransactionConfig) effectiveMode() string {
	if t.Mode != "" {
		return t.Mode
	}
	if t.Interval > 0 {
		return "interval"
	}
	return "once"
}

func (r *RawMessageConfig) validate() error {
	name := rawMessageName(*r)
	if r.CobID == 0 || r.CobID > 0x7FF {
		return fmt.Errorf("raw message %q: cob_id 0x%X out of range for an 11-bit standard COB-ID", name, r.CobID)
	}
	for i := range r.Match {
		if err := r.Match[i].validate(fmt.Sprintf("raw message %q match[%d]", name, i)); err != nil {
			return err
		}
	}
	if len(r.Fields) == 0 {
		return fmt.Errorf("raw message %q: must declare at least one field", name)
	}
	return validateFields(r.Fields, fmt.Sprintf("raw message %q", name), rawMessageFieldPrefix(*r))
}

// RawFrameConfig configures passive capture and generic request/response
// transactions for arbitrary CAN frames that are not decoded by another
// sniffing feature. By default (no Messages
// declared for a CobID) it performs no protocol interpretation and matching
// frames are emitted as their raw hex payload; when a Messages entry
// declares field layout for a CobID, matching frames are decoded into named
// signals instead. This is intended for vendor/proprietary traffic riding on
// the bus (e.g. diagnostic or service-tool protocols) without teaching this
// receiver protocol-specific semantics beyond a declarative field layout.
type RawFrameConfig struct {
	Metrics bool `mapstructure:"metrics"`
	Logs    bool `mapstructure:"logs"`
	// CobIDs lists the exact 11-bit standard COB-IDs to capture as raw
	// frames. Frames on IDs already handled by another sniffing feature
	// (a configured PDO, heartbeat, EMCY, or standard SDO) are not
	// affected by this list unless explicitly included here, in which
	// case the raw capture takes precedence for that COB-ID.
	CobIDs []uint32 `mapstructure:"cob_ids"`
	// Messages declare a decodable field layout for frames on a CobID,
	// optionally narrowed by Match. When a frame's CobID has one or more
	// Messages and matches one of them, its signals are decoded and
	// emitted under their configured names instead of a raw hex dump.
	Messages []RawMessageConfig `mapstructure:"messages"`
}

func (r *RawFrameConfig) validate() error {
	seen := make(map[uint32]struct{}, len(r.CobIDs))
	for _, id := range r.CobIDs {
		if id > 0x7FF {
			return fmt.Errorf("raw.sniff.cob_ids: 0x%X out of range for an 11-bit standard COB-ID", id)
		}
		if _, dup := seen[id]; dup {
			return fmt.Errorf("raw.sniff.cob_ids: duplicate cob_id 0x%X", id)
		}
		seen[id] = struct{}{}
	}
	seenNames := make(map[string]struct{}, len(r.Messages))
	for i := range r.Messages {
		if err := r.Messages[i].validate(); err != nil {
			return fmt.Errorf("raw.sniff.messages[%d]: %w", i, err)
		}
		name := rawMessageName(r.Messages[i])
		if _, dup := seenNames[name]; dup {
			return fmt.Errorf("raw.sniff.messages: duplicate name %q", name)
		}
		seenNames[name] = struct{}{}
	}
	return nil
}

// RawResponseConfig declares how a correlated raw transaction response is
// matched and decoded.
type RawResponseConfig struct {
	CobID  uint32         `mapstructure:"cob_id"`
	Match  []RawMatchByte `mapstructure:"match"`
	Fields []FieldConfig  `mapstructure:"fields"`
}

func (r *RawResponseConfig) validate(scope, fieldPrefix string) error {
	if r.CobID == 0 || r.CobID > 0x7FF {
		return fmt.Errorf("%s.response: cob_id 0x%X out of range for an 11-bit standard COB-ID", scope, r.CobID)
	}
	if len(r.Match) == 0 {
		return fmt.Errorf("%s.response: match must identify the expected reply", scope)
	}
	for i := range r.Match {
		if err := r.Match[i].validate(fmt.Sprintf("%s.response match[%d]", scope, i)); err != nil {
			return err
		}
	}
	if len(r.Fields) == 0 {
		return fmt.Errorf("%s.response: must declare at least one field", scope)
	}
	return validateFields(r.Fields, scope+".response", fieldPrefix)
}

// RawTransactionConfig declares a generic CAN request/response transaction.
type RawTransactionConfig struct {
	Name       string            `mapstructure:"name"`
	CobID      uint32            `mapstructure:"cob_id"`
	Payload    []uint8           `mapstructure:"payload"`
	Timeout    time.Duration     `mapstructure:"timeout"`
	Mode       string            `mapstructure:"mode"`
	Interval   time.Duration     `mapstructure:"interval"`
	Retry      bool              `mapstructure:"retry"`
	Backoff    time.Duration     `mapstructure:"backoff"`
	MaxBackoff time.Duration     `mapstructure:"max_backoff"`
	MaxRetries *int              `mapstructure:"max_retries"`
	Response   RawResponseConfig `mapstructure:"response"`
}

func (r *RawTransactionConfig) validate() error {
	name := rawTransactionName(*r)
	if r.CobID == 0 || r.CobID > 0x7FF {
		return fmt.Errorf("raw transaction %q: cob_id 0x%X out of range", name, r.CobID)
	}
	if len(r.Payload) == 0 || len(r.Payload) > 8 {
		return fmt.Errorf("raw transaction %q: payload must be 1..8 bytes", name)
	}
	if r.Timeout <= 0 {
		return fmt.Errorf("raw transaction %q: timeout must be > 0", name)
	}
	if r.Interval < 0 {
		return fmt.Errorf("raw transaction %q: interval must be >= 0", name)
	}
	switch r.effectiveMode() {
	case "once":
		if r.Interval != 0 {
			return fmt.Errorf("raw transaction %q: interval is only valid in interval mode", name)
		}
	case "interval":
		if r.Interval <= 0 {
			return fmt.Errorf("raw transaction %q: interval must be > 0 in interval mode", name)
		}
	default:
		return fmt.Errorf("raw transaction %q: mode must be once or interval", name)
	}
	if r.Backoff < 0 || r.MaxBackoff < 0 {
		return fmt.Errorf("raw transaction %q: backoff values must be >= 0", name)
	}
	if r.MaxBackoff > 0 && r.Backoff > r.MaxBackoff {
		return fmt.Errorf("raw transaction %q: max_backoff must be >= backoff", name)
	}
	if r.MaxRetries != nil && *r.MaxRetries < 0 {
		return fmt.Errorf("raw transaction %q: max_retries must be >= 0", name)
	}
	if r.effectiveMode() == "once" && r.Retry && r.MaxRetries == nil {
		return fmt.Errorf("raw transaction %q: max_retries is required when retry is enabled in once mode", name)
	}
	return r.Response.validate(fmt.Sprintf("raw transaction %q", name), rawTransactionFieldPrefix(*r))
}

// RawConfig groups non-CANopen (vendor/proprietary) CAN traffic config.
type RawConfig struct {
	Sniff        RawFrameConfig         `mapstructure:"sniff"`
	Transactions []RawTransactionConfig `mapstructure:"transactions"`
}

func (r *RawConfig) validate() error {
	if err := r.Sniff.validate(); err != nil {
		return err
	}
	seenNames := make(map[string]struct{}, len(r.Transactions))
	seenRequests := make(map[string]struct{}, len(r.Transactions))
	for i := range r.Transactions {
		if err := r.Transactions[i].validate(); err != nil {
			return fmt.Errorf("raw.transactions[%d]: %w", i, err)
		}
		name := rawTransactionName(r.Transactions[i])
		if _, dup := seenNames[name]; dup {
			return fmt.Errorf("raw.transactions: duplicate name %q", name)
		}
		seenNames[name] = struct{}{}
		// Multiple transactions can legitimately share one request cob_id
		// (cob_id, payload) pair identifies a genuine duplicate.
		requestKey := fmt.Sprintf("0x%X:%X", r.Transactions[i].CobID, r.Transactions[i].Payload)
		if _, dup := seenRequests[requestKey]; dup {
			return fmt.Errorf("raw.transactions: duplicate request cob_id 0x%X payload %X", r.Transactions[i].CobID, r.Transactions[i].Payload)
		}
		seenRequests[requestKey] = struct{}{}
		for previousIndex := 0; previousIndex < i; previousIndex++ {
			previous := r.Transactions[previousIndex]
			current := r.Transactions[i]
			if previous.Response.CobID == current.Response.CobID && rawMatchesCanOverlap(previous.Response.Match, current.Response.Match) {
				return fmt.Errorf("raw.transactions[%d]: response.match overlaps transaction %q on cob_id 0x%03X", i, rawTransactionName(previous), current.Response.CobID)
			}
		}
	}
	return nil
}

func rawMatchesCanOverlap(left, right []RawMatchByte) bool {
	for _, leftMatch := range left {
		for _, rightMatch := range right {
			if leftMatch.ByteOffset == rightMatch.ByteOffset && leftMatch.Value != rightMatch.Value {
				return false
			}
		}
	}
	return true
}

// MetricsConfig configures the metrics signal of this receiver.
type MetricsConfig struct {
	Enabled bool `mapstructure:"enabled"`
}

// LogsConfig configures the logs signal of this receiver.
type LogsConfig struct {
	Enabled bool `mapstructure:"enabled"`
}

// Config is the configuration for the CANopen receiver. sdo, pdo, and raw
// are independent top-level sections - each is optional on its own, with
// no blanket "sniffing enabled" toggle; an unset section simply emits
// nothing. heartbeat/emcy are always passive (like pdo), so they don't
// have a sniff/poll split; sdo and raw do (see SDOConfig, RawConfig).
type Config struct {
	// Interface is the SocketCAN interface name (e.g. "can0", "vcan0").
	Interface string `mapstructure:"interface"`

	// ReadTimeout bounds how long a single frame receive may block; it also
	// governs how quickly Shutdown can interrupt the read loop. Defaults
	// applied in CreateDefaultConfig.
	ReadTimeout time.Duration `mapstructure:"read_timeout"`

	Metrics MetricsConfig `mapstructure:"metrics"`
	Logs    LogsConfig    `mapstructure:"logs"`

	Heartbeat SimpleEventConfig `mapstructure:"heartbeat"`
	EMCY      SimpleEventConfig `mapstructure:"emcy"`

	SDO SDOConfig   `mapstructure:"sdo"`
	PDO []PDOConfig `mapstructure:"pdo"`
	Raw RawConfig   `mapstructure:"raw"`
}

var _ component.Config = (*Config)(nil)

// Validate checks the configuration for consistency.
func (cfg *Config) Validate() error {
	if cfg.Interface == "" {
		return errors.New("interface must not be empty")
	}
	if cfg.ReadTimeout <= 0 {
		return errors.New("read_timeout must be > 0")
	}
	if !cfg.Metrics.Enabled && !cfg.Logs.Enabled {
		return errors.New("at least one of metrics or logs must be enabled")
	}
	if err := cfg.Heartbeat.validate("heartbeat"); err != nil {
		return err
	}
	if err := cfg.EMCY.validate("emcy"); err != nil {
		return err
	}
	if err := cfg.SDO.validate(); err != nil {
		return err
	}
	if err := cfg.Raw.validate(); err != nil {
		return err
	}
	if err := validatePDOs(cfg.PDO); err != nil {
		return err
	}

	// Cross-check output settings so misconfiguration fails fast instead of
	// silently dropping data.
	var checkOutputs func(scope string, metrics, logs bool) error
	checkOutputs = func(scope string, metrics, logs bool) error {
		if metrics && !cfg.Metrics.Enabled {
			return fmt.Errorf("%s: metrics output requires metrics.enabled=true", scope)
		}
		if logs && !cfg.Logs.Enabled {
			return fmt.Errorf("%s: logs output requires logs.enabled=true", scope)
		}
		return nil
	}
	if err := checkOutputs("heartbeat", cfg.Heartbeat.Metrics, cfg.Heartbeat.Logs); err != nil {
		return err
	}
	if err := checkOutputs("emcy", cfg.EMCY.Metrics, cfg.EMCY.Logs); err != nil {
		return err
	}
	if err := checkOutputs("raw.sniff", cfg.Raw.Sniff.Metrics, cfg.Raw.Sniff.Logs); err != nil {
		return err
	}
	for _, pdo := range cfg.PDO {
		for _, field := range pdo.Fields {
			if err := checkOutputs(fmt.Sprintf("pdo %q field %q", pdoName(pdo), fieldName(field, pdoFieldPrefix(pdo.CobID))), field.Metrics, field.Logs); err != nil {
				return err
			}
		}
	}
	for _, object := range cfg.SDO.Sniff.Objects {
		for _, field := range object.Fields {
			if err := checkOutputs(fmt.Sprintf("sdo.sniff object %d:%04X:%02X field %q", object.NodeID, object.Index, object.SubIndex, fieldName(field, sdoFieldPrefix(object.Index, object.SubIndex))), field.Metrics, field.Logs); err != nil {
				return err
			}
		}
	}
	for _, object := range cfg.SDO.Poll.Objects {
		for _, field := range object.Fields {
			if err := checkOutputs(fmt.Sprintf("sdo.poll object %d:%04X:%02X field %q", object.NodeID, object.Index, object.SubIndex, fieldName(field, sdoFieldPrefix(object.Index, object.SubIndex))), field.Metrics, field.Logs); err != nil {
				return err
			}
		}
	}
	for _, msg := range cfg.Raw.Sniff.Messages {
		for _, field := range msg.Fields {
			if err := checkOutputs(fmt.Sprintf("raw.sniff message %q field %q", rawMessageName(msg), fieldName(field, rawMessageFieldPrefix(msg))), field.Metrics, field.Logs); err != nil {
				return err
			}
		}
	}
	for _, txn := range cfg.Raw.Transactions {
		for _, field := range txn.Response.Fields {
			if err := checkOutputs(fmt.Sprintf("raw transaction %q field %q", rawTransactionName(txn), fieldName(field, rawTransactionFieldPrefix(txn))), field.Metrics, field.Logs); err != nil {
				return err
			}
		}
	}
	return nil
}

func createDefaultConfig() component.Config {
	return &Config{
		ReadTimeout: 2 * time.Second,
		Metrics: MetricsConfig{
			Enabled: true,
		},
		Logs: LogsConfig{
			Enabled: true,
		},
	}
}
