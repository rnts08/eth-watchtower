package metrics

import (
	"github.com/prometheus/client_golang/prometheus"
)

type WatcherMetrics struct {
	ContractsDiscovered        prometheus.Counter
	MintsDetected              prometheus.Counter
	LiquidityEvents            prometheus.Counter
	LiquidityRemovalsDetected  prometheus.Counter
	TradesDetected             prometheus.Counter
	FlashLoansDetected         prometheus.Counter
	FlashMintsDetected         prometheus.Counter
	ApprovalsDetected          prometheus.Counter
	OwnershipTransfersDetected prometheus.Counter
	RPCStalled                 prometheus.Gauge
	ActiveRPC                  *prometheus.GaugeVec
	RPCLatency                 prometheus.Histogram
	RPCCircuitBreakerTrips     *prometheus.CounterVec
	CodeAnalysisFlags          *prometheus.CounterVec
	ChainIDFetchFailures       *prometheus.CounterVec
	AnalyzerPoolAllocations    prometheus.Counter
	CodeAnalysisDuration       prometheus.Histogram
	ActiveSubscriptions        prometheus.Gauge
	GossipMessagesSent         *prometheus.CounterVec
	GossipMessagesReceived     *prometheus.CounterVec
	GossipPeersActive          prometheus.Gauge
	MempoolTxsSeen             prometheus.Counter
	MempoolContractsDetected   prometheus.Counter
	MempoolDeduplications      prometheus.Counter
}

func NewWatcherMetrics() WatcherMetrics {
	return WatcherMetrics{
		ContractsDiscovered: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_contracts_discovered_total",
			Help: "Total number of new contracts discovered",
		}),
		MintsDetected: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_mints_detected_total",
			Help: "Total number of mints detected",
		}),
		LiquidityEvents: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_liquidity_events_total",
			Help: "Total number of liquidity events detected",
		}),
		LiquidityRemovalsDetected: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_liquidity_removals_detected_total",
			Help: "Total number of liquidity removals / rug pulls detected",
		}),
		TradesDetected: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_trades_detected_total",
			Help: "Total number of trades detected",
		}),
		FlashLoansDetected: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_flashloans_detected_total",
			Help: "Total number of flashloans detected",
		}),
		FlashMintsDetected: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_flashmints_detected_total",
			Help: "Total number of flash-mint events detected (flash loan + mint in same tx)",
		}),
		ApprovalsDetected: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_approvals_detected_total",
			Help: "Total number of approval events detected",
		}),
		OwnershipTransfersDetected: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_ownership_transfers_detected_total",
			Help: "Total number of ownership transfer events detected",
		}),
		RPCStalled: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "evm_watcher_rpc_stalled",
			Help: "Indicates if the RPC connection is stalled (1=stalled, 0=healthy)",
		}),
		ActiveRPC: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "evm_watcher_active_rpc",
			Help: "Indicates which RPC endpoint is currently active (1=active, 0=inactive)",
		}, []string{"url"}),
		RPCLatency: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "evm_watcher_rpc_latency_seconds",
			Help:    "RPC connection latency in seconds",
			Buckets: prometheus.DefBuckets,
		}),
		RPCCircuitBreakerTrips: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "evm_watcher_rpc_circuit_breaker_trips_total",
			Help: "Total number of times the RPC circuit breaker has been tripped per endpoint",
		}, []string{"url"}),
		CodeAnalysisFlags: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "evm_watcher_code_analysis_flags_total",
			Help: "Total number of times a specific code analysis flag has been detected",
		}, []string{"flag"}),
		ChainIDFetchFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "evm_watcher_chain_id_fetch_failures_total",
			Help: "Total number of failed ChainID fetch attempts",
		}, []string{"url"}),
		AnalyzerPoolAllocations: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_analyzer_pool_allocations_total",
			Help: "Total number of analyzer objects created by the pool",
		}),
		CodeAnalysisDuration: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "evm_watcher_code_analysis_duration_seconds",
			Help:    "Time taken to analyze contract bytecode in seconds",
			Buckets: prometheus.DefBuckets,
		}),
		ActiveSubscriptions: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "evm_watcher_active_subscriptions",
			Help: "Current number of active WebSocket subscriptions",
		}),
		GossipMessagesSent: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "evm_watcher_gossip_messages_sent_total",
			Help: "Total number of gossip messages sent to peers",
		}, []string{"peer", "type"}),
		GossipMessagesReceived: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "evm_watcher_gossip_messages_received_total",
			Help: "Total number of gossip messages received from peers",
		}, []string{"peer", "type"}),
		GossipPeersActive: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "evm_watcher_gossip_peers_active",
			Help: "Current number of active gossip peers",
		}),
		MempoolTxsSeen: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_mempool_txs_seen_total",
			Help: "Total number of pending transactions observed in mempool",
		}),
		MempoolContractsDetected: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_mempool_contracts_detected_total",
			Help: "Total number of contracts detected from pending mempool transactions",
		}),
		MempoolDeduplications: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "evm_watcher_mempool_deduplications_total",
			Help: "Total number of mempool-detected contracts that were already tracked",
		}),
	}
}

func RegisterMetrics(w WatcherMetrics) {
	collectors := []prometheus.Collector{
		w.ContractsDiscovered, w.MintsDetected, w.LiquidityEvents, w.LiquidityRemovalsDetected, w.TradesDetected,
		w.FlashLoansDetected, w.FlashMintsDetected, w.ApprovalsDetected, w.OwnershipTransfersDetected,
		w.RPCStalled, w.ActiveRPC, w.RPCLatency, w.RPCCircuitBreakerTrips,
		w.CodeAnalysisFlags, w.ChainIDFetchFailures, w.AnalyzerPoolAllocations,
		w.CodeAnalysisDuration, w.ActiveSubscriptions,
		w.GossipMessagesSent, w.GossipMessagesReceived, w.GossipPeersActive,
		w.MempoolTxsSeen, w.MempoolContractsDetected, w.MempoolDeduplications,
	}
	for _, c := range collectors {
		if err := prometheus.Register(c); err != nil {
			if _, ok := err.(prometheus.AlreadyRegisteredError); !ok {
				panic(err)
			}
		}
	}
}
