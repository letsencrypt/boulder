package mtpublisher

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"

	"github.com/letsencrypt/boulder/metrics"
)

// MTPubMetrics are the metrics for the publisher and its mirror clients. Create
// one per registry with NewMTPubMetrics and share it between `New` and
// `NewMirrorClient`.
type MTPubMetrics struct {
	lastCheckpointCosigned *prometheus.GaugeVec
	lastSubtreeSigned      *prometheus.GaugeVec
	mirrorSubmitTreeSize   *prometheus.GaugeVec
	mirrorServedTreeSize   *prometheus.GaugeVec
	unsignedSubtrees       prometheus.Gauge
	operationsTotal        *prometheus.CounterVec
	httpResponses          *prometheus.CounterVec
	requestDurations       *prometheus.HistogramVec
	submitDurations        *prometheus.HistogramVec
	entriesUploaded        *prometheus.CounterVec
}

// NewMTPubMetrics registers the publisher's metrics with prometheus register.
func NewMTPubMetrics(register prometheus.Registerer) *MTPubMetrics {
	lastCheckpointCosigned := promauto.With(register).NewGaugeVec(prometheus.GaugeOpts{
		Name: "mtpub_last_checkpoint_cosigned_timestamp_seconds",
		Help: "Timestamp of the last time the mirror was confirmed to hold the log's latest checkpoint",
	}, []string{"mirror"})
	lastSubtreeSigned := promauto.With(register).NewGaugeVec(prometheus.GaugeOpts{
		Name: "mtpub_last_subtree_signed_timestamp_seconds",
		Help: "Timestamp of the last subtree signature stored from the mirror",
	}, []string{"mirror"})
	mirrorSubmitTreeSize := promauto.With(register).NewGaugeVec(prometheus.GaugeOpts{
		Name: "mtpub_mirror_submit_tree_size",
		Help: "Tree size of the latest checkpoint submitted to a mirror",
	}, []string{"mirror"})
	mirrorServedTreeSize := promauto.With(register).NewGaugeVec(prometheus.GaugeOpts{
		Name: "mtpub_mirror_served_tree_size",
		Help: "Tree size of the checkpoint the mirror serves, as last fetched before signing subtrees",
	}, []string{"mirror"})
	unsignedSubtrees := promauto.With(register).NewGauge(prometheus.GaugeOpts{
		Name: "mtpub_unsigned_subtrees",
		Help: "Unsigned subtrees seen in the last pass, capped at the per-pass batch size",
	})
	operationsTotal := promauto.With(register).NewCounterVec(prometheus.CounterOpts{
		Name: "mtpub_operations_total",
		Help: "Count of publisher operations per mirror, operation, and result",
	}, []string{"mirror", "operation", "result"})
	httpResponses := promauto.With(register).NewCounterVec(prometheus.CounterOpts{
		Name: "mtpub_mirror_http_responses_total",
		Help: "Count of mirror HTTP responses by endpoint and status code, with code as failure text for transport errors",
	}, []string{"mirror", "endpoint", "code"})
	requestDurations := promauto.With(register).NewHistogramVec(prometheus.HistogramOpts{
		Name:    "mtpub_mirror_request_duration_seconds",
		Help:    "Duration of mirror HTTP requests, including reading the response body",
		Buckets: metrics.InternetFacingBuckets,
	}, []string{"mirror", "endpoint"})
	submitDurations := promauto.With(register).NewHistogramVec(prometheus.HistogramOpts{
		Name:    "mtpub_submit_checkpoint_duration_seconds",
		Help:    "Duration of the full checkpoint submission exchange with a mirror",
		Buckets: []float64{.1, .5, 1, 5, 10, 30, 60, 120, 300},
	}, []string{"mirror", "result"})
	entriesUploaded := promauto.With(register).NewCounterVec(prometheus.CounterOpts{
		Name: "mtpub_entries_uploaded_total",
		Help: "Count of log entries uploaded to the mirror via add-entries",
	}, []string{"mirror"})

	return &MTPubMetrics{
		lastCheckpointCosigned,
		lastSubtreeSigned,
		mirrorSubmitTreeSize,
		mirrorServedTreeSize,
		unsignedSubtrees,
		operationsTotal,
		httpResponses,
		requestDurations,
		submitDurations,
		entriesUploaded,
	}
}
