package canopenreceiver

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/confmap/confmaptest"

	"github.com/otelcol-canopen/receiver/receiver/canopenreceiver/internal/codec"
)

func TestLoadConfig(t *testing.T) {
	cm, err := confmaptest.LoadConf(filepath.Join("testdata", "config.yaml"))
	require.NoError(t, err)

	cfg := createDefaultConfig().(*Config)
	require.NoError(t, cm.Unmarshal(cfg))

	assert.Equal(t, "can0", cfg.Interface)
	assert.Equal(t, time.Second, cfg.ReadTimeout)
	assert.True(t, cfg.Metrics.Enabled)
	assert.True(t, cfg.Logs.Enabled)

	assert.True(t, cfg.Heartbeat.Logs)
	assert.True(t, cfg.EMCY.Metrics)
	assert.True(t, cfg.EMCY.Logs)
	require.Len(t, cfg.SDO.Sniff.Channels, 2)
	assert.EqualValues(t, 0x611, cfg.SDO.Sniff.Channels[1].ClientToServerCobID)
	require.Len(t, cfg.SDO.Sniff.Objects, 1)
	assert.Equal(t, "canopen.mcu", cfg.SDO.Sniff.Objects[0].Name)
	assert.Equal(t, "canopen.mcu", cfg.SDO.Poll.Objects[0].Name)
	assert.EqualValues(t, 30, cfg.SDO.Sniff.Objects[0].NodeID)
	assert.EqualValues(t, 0x20F0, cfg.SDO.Sniff.Objects[0].Index)
	assert.EqualValues(t, 0x11, cfg.SDO.Sniff.Objects[0].SubIndex)
	require.Len(t, cfg.SDO.Sniff.Objects[0].Fields, 1)
	assert.Equal(t, codec.Uint32, cfg.SDO.Sniff.Objects[0].Fields[0].Type)
	require.Len(t, cfg.PDO, 1)
	pdo := cfg.PDO[0]
	assert.Equal(t, "motor_tpdo1", pdo.Name)
	assert.EqualValues(t, 0x181, pdo.CobID)
	require.Len(t, pdo.Fields, 1)
	field := pdo.Fields[0]
	assert.Equal(t, "canopen.motor.speed", field.Name)
	assert.Equal(t, codec.Int16, field.Type)
	assert.Equal(t, 0.1, field.Scale)
	assert.Equal(t, "rpm", field.Unit)
	assert.True(t, field.Metrics)
	assert.Equal(t, "x", field.Attributes["axis"])
	assert.Equal(t, 200, field.Attributes["priority"])

	require.NoError(t, cfg.Validate())
}

func validBaseConfig() *Config {
	cfg := createDefaultConfig().(*Config)
	cfg.Interface = "can0"
	cfg.PDO = []PDOConfig{
		{
			Name:  "pdo1",
			CobID: 0x181,
			Fields: []FieldConfig{
				{Name: "field1", Type: codec.Uint8, Metrics: true},
			},
		},
	}
	return cfg
}

func TestConfig_Validate_OK(t *testing.T) {
	cfg := validBaseConfig()
	require.NoError(t, cfg.Validate())
}

func TestConfig_RejectsReceiverOwnedFieldAttributes(t *testing.T) {
	keys := []string{
		"network.interface.name", "canopen.node_id", "canopen.name",
		"canopen.sdo.index", "canopen.sdo.subindex", "canopen.sdo.direction",
		"canopen.sdo.operation", "canopen.cob_id", "canopen.nmt_state",
		"canopen.emcy.error_code", "canopen.emcy.register", "canopen.raw.data",
	}
	sources := map[string]func(*Config, FieldConfig){
		"pdo": func(cfg *Config, field FieldConfig) {
			cfg.PDO[0].Fields = []FieldConfig{field}
		},
		"sdo sniff": func(cfg *Config, field FieldConfig) {
			cfg.SDO.Sniff.Objects = []SDOObjectConfig{{NodeID: 1, Fields: []FieldConfig{field}}}
		},
		"sdo poll": func(cfg *Config, field FieldConfig) {
			cfg.SDO.Poll.Objects = []SDOObjectConfig{{NodeID: 1, Fields: []FieldConfig{field}}}
		},
		"raw sniff": func(cfg *Config, field FieldConfig) {
			cfg.Raw.Sniff.Messages = []RawMessageConfig{{CobID: 0x501, Fields: []FieldConfig{field}}}
		},
		"raw transaction": func(cfg *Config, field FieldConfig) {
			cfg.Raw.Transactions = []RawTransactionConfig{{
				CobID: 0x502, Payload: []byte{1}, Timeout: time.Second,
				Response: RawResponseConfig{CobID: 0x503, Match: []RawMatchByte{{Value: 1}}, Fields: []FieldConfig{field}},
			}}
		},
	}
	for name, configure := range sources {
		t.Run(name, func(t *testing.T) {
			for _, key := range keys {
				t.Run(key, func(t *testing.T) {
					cfg := validBaseConfig()
					configure(cfg, FieldConfig{Name: "signal", Type: codec.Uint8, Attributes: map[string]any{key: "x"}})
					require.ErrorContains(t, cfg.Validate(), `attribute "`+key+`": key is reserved by the canopen receiver`)
				})
			}
			cfg := validBaseConfig()
			configure(cfg, FieldConfig{Name: "signal", Type: codec.Uint8, Attributes: map[string]any{"canopen.custom": "x", "intervention.type": 1}})
			require.NoError(t, cfg.Validate())
		})
	}
}

func TestConfig_ValidateOptionalNamesAndFallbacks(t *testing.T) {
	cfg := validBaseConfig()
	cfg.PDO = []PDOConfig{{
		CobID: 0x181, Fields: []FieldConfig{{Type: codec.Uint8}, {BitOffset: 8, Type: codec.Uint8}},
	}}
	cfg.SDO.Sniff.Objects = []SDOObjectConfig{{
		NodeID: 1, Index: 0x2001, SubIndex: 2, Fields: []FieldConfig{{Type: codec.Uint8}},
	}}
	cfg.SDO.Poll.Objects = []SDOObjectConfig{cfg.SDO.Sniff.Objects[0]}
	cfg.Raw.Sniff.Messages = []RawMessageConfig{
		{CobID: 0x501, Match: []RawMatchByte{{ByteOffset: 0, Value: 1}}, Fields: []FieldConfig{{Type: codec.Uint8}}},
		{CobID: 0x501, Match: []RawMatchByte{{ByteOffset: 0, Value: 2}}, Fields: []FieldConfig{{Type: codec.Uint8}}},
	}
	cfg.Raw.Transactions = []RawTransactionConfig{
		{CobID: 0x502, Payload: []byte{1}, Timeout: time.Second, Response: RawResponseConfig{CobID: 0x503, Match: []RawMatchByte{{Value: 1}}, Fields: []FieldConfig{{Type: codec.Uint8}}}},
		{CobID: 0x502, Payload: []byte{2}, Timeout: time.Second, Response: RawResponseConfig{CobID: 0x503, Match: []RawMatchByte{{Value: 2}}, Fields: []FieldConfig{{Type: codec.Uint8}}}},
	}
	require.NoError(t, cfg.Validate())
	require.NoError(t, cfg.Validate())
	assert.NotEqual(t, rawMessageName(cfg.Raw.Sniff.Messages[0]), rawMessageName(cfg.Raw.Sniff.Messages[1]))
	assert.NotEqual(t, rawTransactionName(cfg.Raw.Transactions[0]), rawTransactionName(cfg.Raw.Transactions[1]))
	assert.NotEqual(t, fieldName(cfg.PDO[0].Fields[0], pdoFieldPrefix(0x181)), fieldName(cfg.PDO[0].Fields[1], pdoFieldPrefix(0x181)))

	cfg.SDO.Poll.Objects[0].Name = "different"
	require.ErrorContains(t, cfg.Validate(), "configuration conflicts with passive object")
}

func TestConfig_ValidateRejectsExplicitNameMatchingFallback(t *testing.T) {
	cfg := validBaseConfig()
	cfg.PDO[0].Fields = []FieldConfig{
		{Type: codec.Uint8},
		{Name: "canopen.pdo.cob_181.bit_0", BitOffset: 8, Type: codec.Uint8},
	}
	require.ErrorContains(t, cfg.Validate(), "duplicate field name")
}

func TestConfig_ValidateOverlappingUnnamedFields(t *testing.T) {
	tests := []struct {
		name   string
		fields []FieldConfig
		valid  bool
	}{
		{"both unnamed", []FieldConfig{{Type: codec.Uint8}, {Type: codec.Uint16}}, false},
		{"one unnamed", []FieldConfig{{Name: "first", Type: codec.Uint8}, {Type: codec.Uint16}}, false},
		{"both named", []FieldConfig{{Name: "first", Type: codec.Uint8}, {Name: "second", Type: codec.Uint16}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validBaseConfig()
			cfg.PDO[0].Fields = tt.fields
			if tt.valid {
				require.NoError(t, cfg.Validate())
			} else {
				require.ErrorContains(t, cfg.Validate(), "fields sharing bit_offset 0 must have explicit names")
			}
		})
	}
}

func TestConfig_UnnamedValidationErrorsUseFallbackNames(t *testing.T) {
	t.Run("pdo", func(t *testing.T) {
		cfg := validBaseConfig()
		cfg.PDO[0].Name = ""
		cfg.PDO[0].Fields[0] = FieldConfig{Type: codec.Uint8, Logs: true}
		cfg.Logs.Enabled = false
		require.ErrorContains(t, cfg.Validate(), `pdo "0x181" field "canopen.pdo.cob_181.bit_0"`)
	})
	t.Run("raw message", func(t *testing.T) {
		cfg := validBaseConfig()
		cfg.Raw.Sniff.Messages = []RawMessageConfig{{CobID: 0x501}}
		require.ErrorContains(t, cfg.Validate(), `raw message "0x501": must declare`)
	})
	t.Run("raw transaction", func(t *testing.T) {
		cfg := validBaseConfig()
		cfg.Raw.Transactions = []RawTransactionConfig{{CobID: 0x502, Payload: []byte{1}}}
		require.ErrorContains(t, cfg.Validate(), `raw transaction "0x502.01": timeout`)
	})
}

func TestConfig_Validate_EmptyInterface(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Interface = ""
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_NoSignalEnabled(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Metrics.Enabled = false
	cfg.Logs.Enabled = false
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_LogsOnlyDoesNotRequireMetrics(t *testing.T) {
	cfg := validBaseConfig()
	cfg.PDO = nil
	cfg.Metrics.Enabled = false
	cfg.Logs.Enabled = true
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_BadCobID(t *testing.T) {
	cfg := validBaseConfig()
	cfg.PDO[0].CobID = 0
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_DuplicatePDOName(t *testing.T) {
	cfg := validBaseConfig()
	dup := cfg.PDO[0]
	dup.CobID = 0x182
	cfg.PDO = append(cfg.PDO, dup)
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_DuplicateCobID(t *testing.T) {
	cfg := validBaseConfig()
	dup := cfg.PDO[0]
	dup.Name = "pdo2"
	cfg.PDO = append(cfg.PDO, dup)
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_EmitRequiresSignalEnabled(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Logs.Enabled = false
	cfg.PDO[0].Fields[0].Logs = true
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_OutputSelectorsRequireConfiguredSignal(t *testing.T) {
	cfg := validBaseConfig()
	cfg.PDO[0].Fields[0].Metrics = false
	cfg.PDO[0].Fields[0].Logs = false
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_SDOChannels(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Sniff.Channels = []SDOChannelConfig{
		{NodeID: 1, ClientToServerCobID: 0x601, ServerToClientCobID: 0x581},
		{NodeID: 1, ClientToServerCobID: 0x611, ServerToClientCobID: 0x591},
	}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_SDOChannelAllowsNonstandardCOBIDs(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Sniff.Channels = []SDOChannelConfig{{
		NodeID: 1, ClientToServerCobID: 0x501, ServerToClientCobID: 0x581,
	}}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_SDOChannelRejectsExtendedCOBIDs(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Sniff.Channels = []SDOChannelConfig{{
		NodeID: 1, ClientToServerCobID: 0x800, ServerToClientCobID: 0x581,
	}}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_SDOPollRejectsMultipleChannelsForPolledNode(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Sniff.Channels = []SDOChannelConfig{
		{NodeID: 1, ClientToServerCobID: 0x601, ServerToClientCobID: 0x581},
		{NodeID: 1, ClientToServerCobID: 0x611, ServerToClientCobID: 0x591},
	}
	cfg.SDO.Poll.Objects = []SDOObjectConfig{{
		NodeID: 1, Index: 0x20F0, SubIndex: 0x11,
		Fields: []FieldConfig{{Name: "firmware", Type: codec.Uint32}},
	}}
	require.ErrorContains(t, cfg.Validate(), "sdo.sniff.channels: node_id 1 has multiple channels")
}

func TestConfig_Validate_SDOObjectRequiresMetricsEnabled(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Metrics.Enabled = false
	cfg.SDO.Sniff.Objects = []SDOObjectConfig{{
		NodeID: 1, Index: 0x20F0, SubIndex: 0x11,
		Fields: []FieldConfig{{Name: "firmware", Type: codec.Uint32, Metrics: true}},
	}}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_SDOObjectRequiresAtLeastOneField(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Sniff.Objects = []SDOObjectConfig{{NodeID: 1, Index: 0x20F0, SubIndex: 0x11}}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_SDOObjectStructOK(t *testing.T) {
	// Multiple fields on one object decode a struct from one completed
	// SDO transfer (e.g. an IMPACT_INFO-shaped record).
	cfg := validBaseConfig()
	cfg.SDO.Sniff.Objects = []SDOObjectConfig{{
		NodeID: 1, Index: 0x2160, SubIndex: 0x01,
		Fields: []FieldConfig{
			{Name: "impact.x", BitOffset: 0, Type: codec.Uint8, Logs: true},
			{Name: "impact.y", BitOffset: 8, Type: codec.Uint8, Logs: true},
			{Name: "impact.pin_code", BitOffset: 16, Type: codec.Uint32, Metrics: true},
		},
	}}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_SDOObjectDuplicateFieldName(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Sniff.Objects = []SDOObjectConfig{{
		NodeID: 1, Index: 0x2160, SubIndex: 0x01,
		Fields: []FieldConfig{
			{Name: "x", Type: codec.Uint8, Logs: true},
			{Name: "x", BitOffset: 8, Type: codec.Uint8, Logs: true},
		},
	}}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_FieldMetricsNotSupportedForVisibleString(t *testing.T) {
	cfg := validBaseConfig()
	cfg.PDO[0].Fields = []FieldConfig{{Name: "f", Type: codec.VisibleString, ByteLen: 4, Metrics: true}}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_FieldMetricsNotSupportedForBytes(t *testing.T) {
	cfg := validBaseConfig()
	cfg.PDO[0].Fields = []FieldConfig{{Name: "f", Type: codec.Bytes, ByteLen: 4, Metrics: true}}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_FieldLogsOnlyOKForVisibleString(t *testing.T) {
	cfg := validBaseConfig()
	cfg.PDO[0].Fields = []FieldConfig{{Name: "f", Type: codec.VisibleString, ByteLen: 4, Logs: true}}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_VariableLengthFields(t *testing.T) {
	cfg := validBaseConfig()
	object := SDOObjectConfig{
		NodeID: 1, Index: 0x100A,
		Fields: []FieldConfig{{Name: "version", Type: codec.VisibleString, Logs: true}},
	}
	cfg.SDO.Sniff.Objects = []SDOObjectConfig{object}
	cfg.SDO.Poll.Objects = []SDOObjectConfig{object}
	cfg.SDO.Sniff.Objects = append(cfg.SDO.Sniff.Objects, SDOObjectConfig{
		NodeID: 1, Index: 0x100B,
		Fields: []FieldConfig{{Name: "payload", Type: codec.Bytes, Logs: true}},
	})
	cfg.PDO[0].Fields = []FieldConfig{{Name: "version", Type: codec.VisibleString, Logs: true}}
	cfg.Raw.Sniff.Messages = []RawMessageConfig{{
		Name: "version", CobID: 0x500,
		Fields: []FieldConfig{{Name: "version", Type: codec.VisibleString, Logs: true}},
	}}
	cfg.Raw.Transactions = []RawTransactionConfig{{
		Name: "version", CobID: 0x510, Payload: []byte{1}, Timeout: time.Second,
		Response: RawResponseConfig{
			CobID: 0x590, Match: []RawMatchByte{{ByteOffset: 0, Value: 1}},
			Fields: []FieldConfig{{Name: "version", Type: codec.VisibleString, Logs: true}},
		},
	}}
	require.NoError(t, cfg.Validate())

	cfg.SDO.Sniff.Objects[0].Fields[0].ByteLen = -1
	require.ErrorContains(t, cfg.Validate(), "byte_len must be >= 0")

	cfg = validBaseConfig()
	cfg.PDO[0].Fields = []FieldConfig{{Name: "version", Type: codec.Bytes, Logs: true}}
	require.NoError(t, cfg.Validate())
	cfg.PDO[0].Fields[0].ByteLen = -1
	require.ErrorContains(t, cfg.Validate(), "byte_len must be >= 0")
}

func TestConfig_Validate_UintAuto(t *testing.T) {
	cfg := validBaseConfig()
	field := &cfg.PDO[0].Fields[0]
	*field = FieldConfig{Name: "extension", Type: codec.UintAuto, Logs: true}
	require.NoError(t, cfg.Validate())
	field.BitOffset = 1
	require.ErrorContains(t, cfg.Validate(), "byte-aligned")
	field.BitOffset = 0
	field.ByteLen = 1
	require.ErrorContains(t, cfg.Validate(), "byte_len")
}

func TestConfig_Validate_SDOPollRejectsUnknownMode(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Poll = SDOPollConfig{
		Mode: "invalid",
		Objects: []SDOObjectConfig{{
			NodeID: 1, Index: 0x20F0, SubIndex: 0x11,
			Fields: []FieldConfig{{Name: "firmware", Type: codec.Uint32}},
		}},
	}
	require.ErrorContains(t, cfg.Validate(), "mode must be one of once, interval")
}

func TestConfig_Validate_SDOPollRequiresPositiveInterval(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Poll = SDOPollConfig{
		Mode:     "interval",
		Interval: 0,
		Objects: []SDOObjectConfig{{
			NodeID: 1, Index: 0x20F0, SubIndex: 0x11,
			Fields: []FieldConfig{{Name: "firmware", Type: codec.Uint32}},
		}},
	}
	require.ErrorContains(t, cfg.Validate(), "interval must be > 0")
}

func TestConfig_Validate_SDOPollOnceRetryRequiresMaxRetries(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Poll = SDOPollConfig{
		Mode:  "once",
		Retry: true,
		Objects: []SDOObjectConfig{{
			NodeID: 1, Index: 0x20F0, SubIndex: 0x11,
			Fields: []FieldConfig{{Name: "firmware", Type: codec.Uint32}},
		}},
	}
	require.ErrorContains(t, cfg.Validate(), "max_retries is required")
}

func TestConfig_Validate_SDOPollIntervalAllowsUnlimitedRetry(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Poll = SDOPollConfig{
		Mode:     "interval",
		Interval: time.Hour,
		Retry:    true,
		Objects: []SDOObjectConfig{{
			NodeID: 1, Index: 0x20F0, SubIndex: 0x11,
			Fields: []FieldConfig{{Name: "firmware", Type: codec.Uint32}},
		}},
	}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_SDOPollRejectsConflictingSniffMapping(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Sniff.Objects = []SDOObjectConfig{{
		NodeID: 1, Index: 0x20F0, SubIndex: 0x11,
		Fields: []FieldConfig{{Name: "sniff.firmware", Type: codec.Uint32, Logs: true}},
	}}
	cfg.SDO.Poll.Objects = []SDOObjectConfig{{
		NodeID: 1, Index: 0x20F0, SubIndex: 0x11,
		Fields: []FieldConfig{{Name: "poll.firmware", Type: codec.Uint32, Logs: true}},
	}}
	require.ErrorContains(t, cfg.Validate(), "sdo.poll.objects[0]: configuration conflicts with passive object")
}

func TestConfig_Validate_SDOPollAllowsIdenticalSniffMapping(t *testing.T) {
	cfg := validBaseConfig()
	object := SDOObjectConfig{
		NodeID: 1, Index: 0x20F0, SubIndex: 0x11,
		Fields: []FieldConfig{{Name: "firmware", Type: codec.Uint32, Logs: true}},
	}
	cfg.SDO.Sniff.Objects = []SDOObjectConfig{object}
	cfg.SDO.Poll.Objects = []SDOObjectConfig{object}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_RawEmitRequiresLogsEnabled(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Logs.Enabled = false
	cfg.Raw.Sniff.Logs = true
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_RawCobIDOutOfRange(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Sniff.CobIDs = []uint32{0x800}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_RawCobIDDuplicate(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Sniff.CobIDs = []uint32{0x50E, 0x50E}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_RawCobIDOK(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Sniff.Metrics = true
	cfg.Raw.Sniff.Logs = true
	cfg.Raw.Sniff.CobIDs = []uint32{0x50E, 0x48E}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_RawTransactionRequiresResponseMatch(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Transactions = []RawTransactionConfig{{
		Name: "transaction.one", CobID: 0x501, Payload: []byte{1}, Timeout: time.Second, Interval: time.Hour,
		Response: RawResponseConfig{
			CobID:  0x481,
			Fields: []FieldConfig{{Name: "value", Type: codec.Uint8}},
		},
	}}
	require.ErrorContains(t, cfg.Validate(), "match must identify the expected reply")
}

func TestConfig_Validate_RawTransactionOnceNeedsNoInterval(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Transactions = []RawTransactionConfig{{
		Name: "transaction.once", CobID: 0x501, Payload: []byte{1}, Timeout: time.Second, Mode: "once",
		Response: RawResponseConfig{
			CobID:  0x481,
			Match:  []RawMatchByte{{ByteOffset: 0, Value: 0x08}},
			Fields: []FieldConfig{{Name: "value", Type: codec.Uint8}},
		},
	}}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_RawTransactionIntervalModeRequiresInterval(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Transactions = []RawTransactionConfig{{
		Name: "transaction.interval", CobID: 0x501, Payload: []byte{1}, Timeout: time.Second, Mode: "interval",
		Response: RawResponseConfig{
			CobID:  0x481,
			Match:  []RawMatchByte{{ByteOffset: 0, Value: 0x08}},
			Fields: []FieldConfig{{Name: "value", Type: codec.Uint8}},
		},
	}}
	require.ErrorContains(t, cfg.Validate(), "interval must be > 0 in interval mode")
}

func TestConfig_Validate_RawTransactionInfersIntervalModeForExistingConfig(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Transactions = []RawTransactionConfig{{
		Name: "transaction.legacy", CobID: 0x501, Payload: []byte{1}, Timeout: time.Second, Interval: time.Hour,
		Response: RawResponseConfig{
			CobID:  0x481,
			Match:  []RawMatchByte{{ByteOffset: 0, Value: 0x08}},
			Fields: []FieldConfig{{Name: "value", Type: codec.Uint8}},
		},
	}}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_RawTransactionsRejectOverlappingResponseMatches(t *testing.T) {
	cfg := validBaseConfig()
	makeTransaction := func(name string) RawTransactionConfig {
		return RawTransactionConfig{
			Name: name, CobID: 0x501, Payload: []byte{1}, Timeout: time.Second, Interval: time.Hour,
			Response: RawResponseConfig{
				CobID:  0x481,
				Match:  []RawMatchByte{{ByteOffset: 0, Value: 0x08}},
				Fields: []FieldConfig{{Name: name, Type: codec.Uint8}},
			},
		}
	}
	first := makeTransaction("transaction.one")
	second := makeTransaction("transaction.two")
	second.Payload = []byte{2}
	cfg.Raw.Transactions = []RawTransactionConfig{first, second}
	require.ErrorContains(t, cfg.Validate(), "response.match overlaps transaction")
}

func TestConfig_Validate_RawTransactionsAllowDisjointResponseMatches(t *testing.T) {
	makeTransaction := func(name string, match RawMatchByte) RawTransactionConfig {
		return RawTransactionConfig{
			Name: name, CobID: 0x501, Payload: []byte{match.Value}, Timeout: time.Second, Interval: time.Hour,
			Response: RawResponseConfig{
				CobID:  0x481,
				Match:  []RawMatchByte{match},
				Fields: []FieldConfig{{Name: name, Type: codec.Uint8}},
			},
		}
	}
	cfg := validBaseConfig()
	cfg.Raw.Transactions = []RawTransactionConfig{
		makeTransaction("transaction.one", RawMatchByte{ByteOffset: 0, Value: 0x08}),
		makeTransaction("transaction.two", RawMatchByte{ByteOffset: 0, Value: 0x37}),
	}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_RawTransactionRejectsInvalidRetrySettings(t *testing.T) {
	makeTransaction := func() RawTransactionConfig {
		return RawTransactionConfig{
			Name: "transaction.one", CobID: 0x501, Payload: []byte{1}, Timeout: time.Second, Interval: time.Hour,
			Response: RawResponseConfig{
				CobID:  0x481,
				Match:  []RawMatchByte{{ByteOffset: 0, Value: 0x08}},
				Fields: []FieldConfig{{Name: "value", Type: codec.Uint8}},
			},
		}
	}

	cfg := validBaseConfig()
	negativeRetries := -1
	transaction := makeTransaction()
	transaction.Retry = true
	transaction.MaxRetries = &negativeRetries
	cfg.Raw.Transactions = []RawTransactionConfig{transaction}
	require.ErrorContains(t, cfg.Validate(), "max_retries must be >= 0")

	cfg = validBaseConfig()
	transaction = makeTransaction()
	transaction.Retry = true
	transaction.Backoff = -time.Second
	cfg.Raw.Transactions = []RawTransactionConfig{transaction}
	require.ErrorContains(t, cfg.Validate(), "backoff values must be >= 0")
}

func TestConfig_Validate_RawTransactionOnceRetryRequiresMaxRetries(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Transactions = []RawTransactionConfig{{
		Name: "transaction.once", CobID: 0x501, Payload: []byte{1}, Timeout: time.Second, Mode: "once", Retry: true,
		Response: RawResponseConfig{
			CobID: 0x481, Match: []RawMatchByte{{ByteOffset: 0, Value: 0x08}},
			Fields: []FieldConfig{{Name: "value", Type: codec.Uint8}},
		},
	}}
	require.ErrorContains(t, cfg.Validate(), "max_retries is required")
}

func TestConfig_Validate_RawTransactionIntervalAllowsUnlimitedRetry(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Transactions = []RawTransactionConfig{{
		Name: "transaction.interval", CobID: 0x501, Payload: []byte{1}, Timeout: time.Second, Mode: "interval", Interval: time.Hour, Retry: true,
		Response: RawResponseConfig{
			CobID: 0x481, Match: []RawMatchByte{{ByteOffset: 0, Value: 0x08}},
			Fields: []FieldConfig{{Name: "value", Type: codec.Uint8}},
		},
	}}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_RawMessageOK(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Sniff.Metrics = true
	cfg.Raw.Sniff.Logs = true
	cfg.Raw.Sniff.Messages = []RawMessageConfig{
		{
			Name:  "raw.read_part_no",
			CobID: 0x50E,
			Match: []RawMatchByte{{ByteOffset: 0, Value: 0x08}, {ByteOffset: 1, Value: 0x80}},
			Fields: []FieldConfig{
				{Name: "raw.fw_part_no", BitOffset: 16, Type: codec.Uint32, Metrics: true},
			},
		},
	}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_RawMessageEmptyName(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Sniff.Messages = []RawMessageConfig{
		{CobID: 0x50E, Fields: []FieldConfig{{Name: "f", Type: codec.Uint8, Metrics: true}}},
	}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_RawMessageBadCobID(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Sniff.Messages = []RawMessageConfig{
		{Name: "m1", CobID: 0x800, Fields: []FieldConfig{{Name: "f", Type: codec.Uint8, Metrics: true}}},
	}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_RawMessageNoFields(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Sniff.Messages = []RawMessageConfig{{Name: "m1", CobID: 0x50E}}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_RawMessageBadMatchByteOffset(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Sniff.Messages = []RawMessageConfig{
		{
			Name:   "m1",
			CobID:  0x50E,
			Match:  []RawMatchByte{{ByteOffset: 8, Value: 0}},
			Fields: []FieldConfig{{Name: "f", Type: codec.Uint8, Metrics: true}},
		},
	}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_RawMessageDuplicateName(t *testing.T) {
	cfg := validBaseConfig()
	msg := RawMessageConfig{
		Name:   "m1",
		CobID:  0x50E,
		Fields: []FieldConfig{{Name: "f", Type: codec.Uint8, Metrics: true}},
	}
	cfg.Raw.Sniff.Messages = []RawMessageConfig{msg, msg}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_RawMessageDuplicateFieldName(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Sniff.Messages = []RawMessageConfig{
		{
			Name:  "m1",
			CobID: 0x50E,
			Fields: []FieldConfig{
				{Name: "f", Type: codec.Uint8, Metrics: true},
				{Name: "f", Type: codec.Uint8, Metrics: true},
			},
		},
	}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_SDOPollIntervalRequiresInterval(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Poll.Mode = "interval"
	cfg.SDO.Poll.Objects = []SDOObjectConfig{{
		NodeID: 1, Index: 0x20F0, SubIndex: 0x11,
		Fields: []FieldConfig{{Name: "firmware", Type: codec.Uint32, Logs: true}},
	}}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_SDOPollObjectOK(t *testing.T) {
	cfg := validBaseConfig()
	cfg.SDO.Poll.Interval = time.Hour
	cfg.SDO.Poll.Objects = []SDOObjectConfig{{
		NodeID: 1, Index: 0x20F0, SubIndex: 0x11,
		Fields: []FieldConfig{{Name: "firmware", Type: codec.Uint32, Logs: true}},
	}}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_RawTransactionOK(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Transactions = []RawTransactionConfig{{
		Name:     "mcu.firmware_part_no",
		CobID:    0x51E,
		Payload:  []uint8{0x08, 0x80},
		Timeout:  time.Second,
		Interval: time.Hour,
		Response: RawResponseConfig{
			CobID: 0x49E,
			Match: []RawMatchByte{{ByteOffset: 0, Value: 0x08}},
			Fields: []FieldConfig{
				{Name: "mcu.firmware_version", BitOffset: 16, Type: codec.Uint32, Logs: true},
			},
		},
	}}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_RawTransactionMissingResponseFields(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Transactions = []RawTransactionConfig{{
		Name:     "mcu.firmware_part_no",
		CobID:    0x51E,
		Payload:  []uint8{0x08, 0x80},
		Timeout:  time.Second,
		Interval: time.Hour,
		Response: RawResponseConfig{CobID: 0x49E},
	}}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_RawTransactionMissingTimeout(t *testing.T) {
	cfg := validBaseConfig()
	cfg.Raw.Transactions = []RawTransactionConfig{{
		Name:     "mcu.firmware_part_no",
		CobID:    0x51E,
		Payload:  []uint8{0x08, 0x80},
		Interval: time.Hour,
		Response: RawResponseConfig{
			CobID:  0x49E,
			Fields: []FieldConfig{{Name: "mcu.firmware_version", Type: codec.Uint32, Logs: true}},
		},
	}}
	require.Error(t, cfg.Validate())
}

func TestConfig_Validate_RawTransactionDuplicateName(t *testing.T) {
	cfg := validBaseConfig()
	txn := RawTransactionConfig{
		Name:     "mcu.firmware_part_no",
		CobID:    0x51E,
		Payload:  []uint8{0x08, 0x80},
		Timeout:  time.Second,
		Interval: time.Hour,
		Response: RawResponseConfig{
			CobID:  0x49E,
			Fields: []FieldConfig{{Name: "mcu.firmware_version", Type: codec.Uint32, Logs: true}},
		},
	}
	other := txn
	other.CobID = 0x51F
	cfg.Raw.Transactions = []RawTransactionConfig{txn, other}
	require.Error(t, cfg.Validate())
}

// Multiple transactions can legitimately share one request cob_id
func TestConfig_Validate_RawTransactionSameCobIDDifferentPayloadOK(t *testing.T) {
	cfg := validBaseConfig()
	txn := RawTransactionConfig{
		Name:     "mcu.firmware_part_no",
		CobID:    0x51E,
		Payload:  []uint8{0x08, 0x80},
		Timeout:  time.Second,
		Interval: time.Hour,
		Response: RawResponseConfig{
			CobID:  0x49E,
			Match:  []RawMatchByte{{ByteOffset: 0, Value: 0x08}},
			Fields: []FieldConfig{{Name: "mcu.firmware_version", Type: codec.Uint32, Logs: true}},
		},
	}
	other := txn
	other.Name = "mcu.backup_checksum.driver"
	other.Payload = []uint8{0x37, 0x80, 0x07, 0x04}
	other.Response.Match = []RawMatchByte{{ByteOffset: 0, Value: 0x37}}
	cfg.Raw.Transactions = []RawTransactionConfig{txn, other}
	require.NoError(t, cfg.Validate())
}

func TestConfig_Validate_RawTransactionDuplicateRequest(t *testing.T) {
	cfg := validBaseConfig()
	txn := RawTransactionConfig{
		Name:     "mcu.firmware_part_no",
		CobID:    0x51E,
		Payload:  []uint8{0x08, 0x80},
		Timeout:  time.Second,
		Interval: time.Hour,
		Response: RawResponseConfig{
			CobID:  0x49E,
			Match:  []RawMatchByte{{ByteOffset: 0, Value: 0x08}},
			Fields: []FieldConfig{{Name: "mcu.firmware_version", Type: codec.Uint32, Logs: true}},
		},
	}
	other := txn
	other.Name = "mcu.firmware_part_no_again"
	cfg.Raw.Transactions = []RawTransactionConfig{txn, other}
	require.Error(t, cfg.Validate())
}
