package emit

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildersGroupByAllResourceAttributes(t *testing.T) {
	metrics, logs := NewMetricsBuilder(), NewLogsBuilder()
	for _, attrs := range []map[string]string{
		{"network.interface.name": "can0", "extra": "first"},
		{"network.interface.name": "can0", "extra": "second"},
		{"extra": "first", "network.interface.name": "can0"},
	} {
		metrics.Add(MetricPoint{ResourceAttrs: attrs, Name: "value"})
		logs.Add(LogRecord{ResourceAttrs: attrs})
	}
	md, ld := metrics.Emit(), logs.Emit()
	require.Equal(t, 2, md.ResourceMetrics().Len())
	require.Equal(t, 2, ld.ResourceLogs().Len())
	assert.Equal(t, "first", md.ResourceMetrics().At(0).Resource().Attributes().AsRaw()["extra"])
	assert.Equal(t, "second", md.ResourceMetrics().At(1).Resource().Attributes().AsRaw()["extra"])
	assert.Equal(t, 2, md.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints().Len())
	assert.Equal(t, 2, ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().Len())
}

func TestResourceKeyDoesNotCollideOnDelimiters(t *testing.T) {
	assert.NotEqual(t, resourceKey(map[string]string{"a": "x; b=y", "b": "z"}), resourceKey(map[string]string{"a": "x", "b": "y; b=z"}))
}
