package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	bolt "go.etcd.io/bbolt"

	"evm-watch/metrics"
)

type RPCConfig struct {
	URL    string `json:"url"`
	APIKey string `json:"apiKey,omitempty"`
}

type Config struct {
	RPC              []RPCConfig `json:"rpc"`
	Output           string      `json:"output"`
	Log              string      `json:"log"`
	WhaleThreshold   string      `json:"whale_threshold"`
	Concurrency      int         `json:"concurrency,omitempty"`
	AnalyzerPoolSize int         `json:"analyzer_pool_size,omitempty"`
	DBPath           string      `json:"db_path,omitempty"`
	Heuristics       struct {
		HeuristicScores        map[string]int `json:"heuristic_scores,omitempty"`
		MaxRPCFailures         int            `json:"max_rpc_failures,omitempty"`
		RPCTripDuration        time.Duration  `json:"rpc_trip_duration,omitempty"`
		MaxCodeCacheSize       int            `json:"max_code_cache_size,omitempty"`
		HighFrequencyThreshold int            `json:"high_frequency_threshold,omitempty"`
		HighFrequencyScore     int            `json:"high_frequency_score,omitempty"`
		NewContractBaseScore   int            `json:"new_contract_base_score,omitempty"`
		MaxRiskScore           int            `json:"max_risk_score,omitempty"`
		RPCWatchdogInterval    time.Duration  `json:"rpc_watchdog_interval,omitempty"`
		RPCStalledThreshold    time.Duration  `json:"rpc_stalled_threshold,omitempty"`
		FlashMintScore         int            `json:"flash_mint_score,omitempty"`
		HighFrequencyWindow    time.Duration  `json:"high_frequency_window,omitempty"`
		EventScores            map[string]int `json:"event_scores,omitempty"`
		RugPullWindow          time.Duration  `json:"rug_pull_window,omitempty"`
		SnipeWindowBlocks      int            `json:"snipe_window_blocks,omitempty"`
		DustThreshold          int            `json:"dust_threshold,omitempty"`
		DustRecipientSoft      int            `json:"dust_recipient_soft,omitempty"`
		Enable                 []string       `json:"enable"`
		Disable                []string       `json:"disable"`
	} `json:"heuristics"`

	Events struct {
		Transfers          bool `json:"transfers"`
		Liquidity          bool `json:"liquidity"`
		Trades             bool `json:"trades"`
		FlashLoans         bool `json:"flashloans"`
		Approvals          bool `json:"approvals"`
		OwnershipTransfers bool `json:"ownership_transfers"`
	} `json:"events"`

	Gossip struct {
		Enabled     bool     `json:"enabled"`
		ListenAddr  string   `json:"listen_addr"`
		PeerID      string   `json:"peer_id"`
		Peers       []string `json:"peers"`
		IntervalSec int      `json:"interval_sec"`
	} `json:"gossip"`

	Mempool struct {
		Enabled     bool   `json:"enabled"`
		MinGasPrice string `json:"min_gas_price"`
	} `json:"mempool"`

	Dexes []struct {
		Name             string `json:"name"`
		PairCreatedTopic string `json:"pairCreatedTopic"`
		SwapTopic        string `json:"swapTopic"`
	} `json:"dexes"`

	Contracts []struct {
		Address         string          `json:"address"`
		Name            string          `json:"name"`
		Type            string          `json:"type"`
		RiskWeight      float64         `json:"risk_weight"`
		WhaleThreshold  string          `json:"whale_threshold,omitempty"`
		Enabled         bool            `json:"enabled,omitempty"`
		ScoreMultiplier float64         `json:"score_multiplier,omitempty"`
		EventOverrides  map[string]bool `json:"event_overrides,omitempty"`
		MaxRiskScore    int             `json:"max_risk_score,omitempty"`
	} `json:"contracts"`
}

type Finding struct {
	Contract     string   `json:"contract"`
	Deployer     string   `json:"deployer"`
	Block        uint64   `json:"block"`
	TokenType    string   `json:"tokenType"`
	MintDetected bool     `json:"mintDetected"`
	RiskScore    int      `json:"riskScore"`
	Flags        []string `json:"flags"`
	TxHash       string   `json:"txHash"`
	Asset        string   `json:"asset,omitempty"`
}

type ContractState struct {
	contractAddr     common.Address
	Deployer         common.Address
	TokenType        string
	Mints            int
	LiquidityCreated bool
	Traded           bool
	WhaleThreshold   *big.Int
	DiscoveredBlock  uint64
	LiquidityBlock   uint64
	LiquidityTime    time.Time
	PairAddress      common.Address
	DustRecipients   int
	dustSeen         map[common.Address]struct{}
	ScoreMultiplier  float64
	EventOverrides   map[string]bool
	MaxRiskScore     int
	RiskScore        int
	Flags            []string
}

// ContractAddress returns the contract address for use as a map key.
func (cs *ContractState) ContractAddress() common.Address {
	return cs.contractAddr
}

type RPCState struct {
	URL          string
	FailureCount int
	TrippedUntil time.Time
	lock         sync.Mutex
}

type EthClient interface {
	ChainID(ctx context.Context) (*big.Int, error)
	BlockNumber(ctx context.Context) (uint64, error)
	Close()
	SubscribeNewHead(ctx context.Context, ch chan<- *types.Header) (ethereum.Subscription, error)
	SubscribePendingTransactions(ctx context.Context, ch chan<- *types.Transaction) (ethereum.Subscription, error)
	BlockByHash(ctx context.Context, hash common.Hash) (*types.Block, error)
	TransactionReceipt(ctx context.Context, txHash common.Hash) (*types.Receipt, error)
	CodeAt(ctx context.Context, account common.Address, blockNumber *big.Int) ([]byte, error)
	SubscribeFilterLogs(ctx context.Context, q ethereum.FilterQuery, ch chan<- types.Log) (ethereum.Subscription, error)
}

// ethClientWrapper wraps ethclient.Client to add SubscribePendingTransactions
// which is not available in all go-ethereum versions.
type ethClientWrapper struct {
	*ethclient.Client
	rpcClient *rpc.Client
}

func (w *ethClientWrapper) SubscribePendingTransactions(ctx context.Context, ch chan<- *types.Transaction) (ethereum.Subscription, error) {
	publicCh := make(chan types.Transaction, 1024)
	sub, err := w.rpcClient.Subscribe(ctx, "eth_subscribe", publicCh, "newPendingTransactions")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			select {
			case rawTx, ok := <-publicCh:
				if !ok {
					return
				}
				// Use unsafe.Pointer to avoid noCopy vet check on types.Transaction
				// The transaction is immutable after construction, so sharing a pointer is safe
				ch <- (*types.Transaction)(unsafe.Pointer(&rawTx))
			case <-ctx.Done():
				return
			}
		}
	}()
	return sub, nil
}

type Watcher struct {
	cfg                     Config
	tracked                 sync.Map // lock-free reads for contract classification
	trackedMu               sync.RWMutex // guards writes to tracked map
	lock                    sync.RWMutex // guards lastHeaderTime only
	transferSig             common.Hash
	dexPairSet              map[common.Hash]struct{} // O(1) DEX pair topic lookup
	dexSwapSet              map[common.Hash]struct{} // O(1) DEX swap topic lookup
	flashLoanSig            common.Hash
	approvalSig             common.Hash
	ownershipTransferredSig common.Hash
	startTime               time.Time
	promMetrics             metrics.WatcherMetrics
	lastHeaderTime          time.Time
	rpcStates               []*RPCState
	whaleThreshold          *big.Int
	chainID                 *big.Int
	chainIDMu               sync.Mutex
	fileLock                sync.Mutex
	configLock              sync.RWMutex
	sessCancel              context.CancelFunc
	configPath              string
	lastConfigModTime       time.Time
	logFile                 *os.File
	analyzerPool            *sync.Pool
	enabledHeuristics       map[string]bool
	disabledHeuristics      map[string]bool
	// Code cache for avoiding re-analysis of unchanged contracts
	codeCache     map[common.Hash][]byte
	codeCacheMu   sync.RWMutex
	clientFactory func(url string) (EthClient, error)
	// Behavioral tracking
	deployerHistory   map[common.Address][]time.Time
	deployerHistoryMu sync.Mutex
	maxCacheSize      int
	// Tx-level log correlation for flash-mint detection
	txLogBuffer map[common.Hash]*txLogBatch
	txLogMu     sync.Mutex
	// flashMintActive prevents duplicate mint processing between
	// handleTransfer and handleFlashMintBuffer when both subscriptions
	// are enabled simultaneously.
	flashMintActive bool
	// Tracked DEX pairs for rug pull detection (pair → token address)
	trackedPairs   map[common.Address]common.Address
	trackedPairsMu sync.RWMutex
	// Dust distribution tracking config
	dustThreshold     int
	dustRecipientSoft int
	db                *bolt.DB
	// Batched DB writes channel - decouples hot path from disk I/O
	dbWriteCh         chan func()
	// Peer discovery for sharing classification between watcher instances
	peerMu             sync.RWMutex
	peers              map[string]*PeerInfo
	peerGossipInterval time.Duration
	// Mempool monitoring for pending transaction detection
	mempoolSub         ethereum.Subscription
	mempoolCh          chan *types.Transaction
	mempoolMu          sync.Mutex
}

// PeerInfo holds classification data shared between peers
type PeerInfo struct {
	Address      string    `json:"address"`
	LastSeen     time.Time `json:"last_seen"`
	ChainID      *big.Int  `json:"chain_id"`
	Contracts    int       `json:"contracts"`
	FlagsSeen    map[string]int `json:"flags_seen"`
}

// ContractGossip represents a single contract classification shared via gossip
type ContractGossip struct {
	Address   common.Address `json:"address"`
	ChainID   string         `json:"chain_id"`
	RiskScore int            `json:"risk_score"`
	Flags     []string       `json:"flags"`
	TokenType string         `json:"token_type"`
	Block     uint64         `json:"block"`
}

// GossipMessage is the wire format for gossip protocol messages
type GossipMessage struct {
	Type      string         `json:"type"`        // "classification", "peer-exchange", "ping"
	PeerID    string         `json:"peer_id"`
	Timestamp int64          `json:"timestamp"`
	Contracts []ContractGossip `json:"contracts"`
	Peers     []string       `json:"peers,omitempty"`
}

// txLogBatch holds logs for a single transaction to detect correlated patterns.
type txLogBatch struct {
	hasMint      bool
	hasFlashLoan bool
	mintLog      *types.Log
	flashLoanLog *types.Log
	firstSeen    time.Time
}

func main() {
	w := &Watcher{
		tracked:                 sync.Map{},
		startTime:               time.Now(),
		lastHeaderTime:          time.Now(),
		clientFactory: func(url string) (EthClient, error) {
			ec, err := ethclient.Dial(url)
			if err != nil {
				return nil, err
			}
			rc, err := rpc.Dial(url)
			if err != nil {
				return nil, err
			}
			return &ethClientWrapper{Client: ec, rpcClient: rc}, nil
		},
		codeCache:        make(map[common.Hash][]byte),
		deployerHistory:  make(map[common.Address][]time.Time),
		txLogBuffer:      make(map[common.Hash]*txLogBatch),
		trackedPairs:     make(map[common.Address]common.Address),
		dexPairSet:       make(map[common.Hash]struct{}),
		dexSwapSet:       make(map[common.Hash]struct{}),
		flashMintActive:  false,
		dbWriteCh:        make(chan func(), 1024),
		peers:            make(map[string]*PeerInfo),
		peerGossipInterval: 30 * time.Second,
		mempoolCh:        make(chan *types.Transaction, 1024),
	}

	configPath := flag.String("config", "config.json", "Path to configuration JSON")
	metricsAddr := flag.String("metrics", ":2112", "Address to serve Prometheus metrics")
	concurrencyOverride := flag.Int("concurrency", 0, "Override concurrency level (default: use config)")
	testConfig := flag.Bool("t", false, "Test configuration and exit")
	flag.Parse()

	w.configPath = *configPath
	if info, err := os.Stat(w.configPath); err == nil {
		w.lastConfigModTime = info.ModTime()
	}

	if *testConfig {
		cfg, err := loadConfiguration(w.configPath)
		if err != nil {
			fmt.Printf("Configuration error: %v\n", err)
			os.Exit(1)
		}
		if err := validateConfig(cfg); err != nil {
			fmt.Printf("Configuration validation failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("Configuration OK")
		os.Exit(0)
	}

	w.loadConfig(*configPath)
	if *concurrencyOverride > 0 {
		w.cfg.Concurrency = *concurrencyOverride
	}
	w.setupLogging()

	w.rpcStates = make([]*RPCState, len(w.cfg.RPC))
	for i, rpcCfg := range w.cfg.RPC {
		url := buildRPCURL(rpcCfg.URL, rpcCfg.APIKey)
		w.rpcStates[i] = &RPCState{URL: url}
	}

	if len(w.codeCache) == 0 {
		w.codeCache = make(map[common.Hash][]byte)
	}
	w.promMetrics = metrics.NewWatcherMetrics()
	metrics.RegisterMetrics(w.promMetrics)

	w.analyzerPool = &sync.Pool{
		New: func() interface{} {
			w.promMetrics.AnalyzerPoolAllocations.Inc()
			return NewAnalyzer(nil)
		},
	}

	// Pre-warm the analyzer pool based on configuration
	for i := 0; i < w.cfg.AnalyzerPoolSize; i++ {
		w.analyzerPool.Put(NewAnalyzer(nil))
	} // Pass heuristic scores to NewAnalyzer

	go func() {
		http.Handle("/metrics", promhttp.Handler())
		log.Printf("Metrics server listening on %s", *metricsAddr)
		if err := http.ListenAndServe(*metricsAddr, nil); err != nil {
			log.Printf("Metrics server error: %v", err)
		}
	}()

	log.Println("evm-watch starting…")

	// Keccak-256 hash of the standard ERC-20 and ERC-721 Transfer event signature.
	w.transferSig = common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")

	// Keccak-256 hash of Aave V2 FlashLoan event: FlashLoan(address,address,address,uint256,uint256,uint16)
	w.flashLoanSig = common.HexToHash("0x631042c832b07452973831137f2d73e395028b44b250dedc5abb0ee766e168ac")

	// Keccak-256 hash of ERC20 Approval event: Approval(address,address,uint256)
	w.approvalSig = common.HexToHash("0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925")

	// Keccak-256 hash of OwnershipTransferred(address,address)
	w.ownershipTransferredSig = common.HexToHash("0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0")

	for _, d := range w.cfg.Dexes {
		w.dexPairSet[common.HexToHash(d.PairCreatedTopic)] = struct{}{}
		w.dexSwapSet[common.HexToHash(d.SwapTopic)] = struct{}{}
	}

	// Load tracked contracts into sync.Map
	for _, cs := range w.prepareTrackedMap(w.cfg.Contracts) {
		w.tracked.Store(cs.contractAddr, cs)
	}

	rootCtx, rootCancel := context.WithCancel(context.Background())
	defer rootCancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		log.Println("Shutdown signal received, stopping...")
		rootCancel()
	}()

	// Start batched DB writer goroutine
	go func() {
		for fn := range w.dbWriteCh {
			fn()
		}
	}()

	go w.watchConfig(rootCtx)

	// Start gossip protocol server and loop
	go w.startGossipHTTPServer(rootCtx, w.cfg.Gossip.ListenAddr)
	go w.startGossipLoop(rootCtx)

	w.Run(rootCtx)

	if w.logFile != nil {
		_ = w.logFile.Close()
	}
	close(w.dbWriteCh)
	w.closeDB()
	log.Println("Graceful shutdown complete")
}

func (w *Watcher) Run(rootCtx context.Context) {
	for rootCtx.Err() == nil {

		var client EthClient
		var err error

		// Attempt to connect, rotating through RPCs and respecting circuit breakers.
		// We loop through all available RPCs once per connection attempt cycle.
		w.configLock.RLock()
		numRPCs := len(w.rpcStates)
		w.configLock.RUnlock()

		for i := 0; i < numRPCs; i++ {
			w.configLock.RLock()
			rpcState := w.rpcStates[i]
			w.configLock.RUnlock()

			rpcState.lock.Lock()
			isTripped := time.Now().Before(rpcState.TrippedUntil)
			rpcState.lock.Unlock()

			if isTripped {
				continue // Circuit is open, skip this RPC.
			}

			url := rpcState.URL
			client, err = w.clientFactory(url)
			if err == nil {
				// Attempt to fetch ChainID with retries
				var cid *big.Int
				for attempt := 0; attempt < 3; attempt++ {
					cid, err = client.ChainID(rootCtx)
					if err == nil {
						break
					}
					w.promMetrics.ChainIDFetchFailures.WithLabelValues(url).Inc()
					time.Sleep(1 * time.Second)
				}

				if err == nil {
					w.chainIDMu.Lock()
					w.chainID = cid
					w.chainIDMu.Unlock()

					// Start mempool subscriber after first successful RPC connection
					w.startMempoolSubscriber(rootCtx, client)
					rpcState.lock.Lock()
					rpcState.FailureCount = 0
					rpcState.lock.Unlock()

					w.configLock.RLock()
					for _, s := range w.rpcStates {
						w.promMetrics.ActiveRPC.WithLabelValues(s.URL).Set(0)
					}
					w.configLock.RUnlock()
					w.promMetrics.ActiveRPC.WithLabelValues(url).Set(1)
					break
				}
				if client != nil {
					client.Close()
				}
			}

			// Connection failed
			log.Printf("RPC connection failed to %s: %v. Trying next...", url, err)
			rpcState.lock.Lock()
			rpcState.FailureCount++ // Increment failure count
			if rpcState.FailureCount >= w.cfg.Heuristics.MaxRPCFailures {
				rpcState.TrippedUntil = time.Now().Add(w.cfg.Heuristics.RPCTripDuration)
				log.Printf("Circuit breaker tripped for %s for %v", url, w.cfg.Heuristics.RPCTripDuration)
				w.promMetrics.RPCCircuitBreakerTrips.WithLabelValues(url).Inc()
			}
			rpcState.lock.Unlock()

		}

		if client == nil {
			log.Printf("All RPC connections failed. Retrying in 5s...")
			select {
			case <-rootCtx.Done():
				return
			case <-time.After(5 * time.Second):
				continue
			}
		}

		sessCtx, sessCancel := context.WithCancel(rootCtx)
		w.configLock.Lock()
		w.sessCancel = sessCancel
		outPath := w.cfg.Output
		w.configLock.Unlock()

		outFile, err := os.OpenFile(outPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			log.Printf("Failed to open output file: %v", err)
			time.Sleep(5 * time.Second)
			continue
		}

		var wg sync.WaitGroup

		watchdogInterval := w.cfg.Heuristics.RPCWatchdogInterval
		if watchdogInterval <= 0 {
			watchdogInterval = 10 * time.Second
		}
		wg.Add(1)
		go w.startWatchdog(sessCtx, client, &wg, sessCancel, watchdogInterval)

		wg.Add(1)
		go w.subscribeDeployments(sessCtx, client, outFile, &wg, sessCancel)

		// Define subscriptions configuration
		w.configLock.RLock()
		subscriptions := []struct {
			Enabled bool
			Topics  [][]common.Hash
			Handler func(types.Log, *os.File)
			Name    string
		}{
			{w.cfg.Events.Transfers, [][]common.Hash{{w.transferSig}}, w.handleTransfer, "Transfer"},
			{w.cfg.Events.Liquidity || w.cfg.Events.Trades, nil, w.handleLiquidityOrTrade, "Liquidity"},
			{w.cfg.Events.FlashLoans, [][]common.Hash{{w.flashLoanSig}}, w.handleFlashLoan, "FlashLoan"},
			{w.cfg.Events.Approvals, [][]common.Hash{{w.approvalSig}}, w.handleApproval, "Approval"},
			{w.cfg.Events.OwnershipTransfers, [][]common.Hash{{w.ownershipTransferredSig}}, w.handleOwnershipTransfer, "OwnershipTransfer"},
		}
		w.configLock.RUnlock()

		for _, sub := range subscriptions {
			if sub.Enabled {
				wg.Add(1)
				// Capture loop variable for closure
				s := sub
				go func() {
					query := ethereum.FilterQuery{Topics: s.Topics}
					w.subscribeLogs(sessCtx, client, query, func(log types.Log) { s.Handler(log, outFile) }, &wg, sessCancel, s.Name)
				}()
			}
		}

		// Flash-mint detection: subscribe to both Transfer and FlashLoan topics
		// when both event types are enabled, to correlate mints with flash loans per tx.
		// When active, handleTransfer skips mint-from-zero logs to avoid duplicates.
		w.flashMintActive = w.cfg.Events.Transfers && w.cfg.Events.FlashLoans
		if w.flashMintActive {
			wg.Add(1)
			go func() {
				topics := [][]common.Hash{{w.transferSig, w.flashLoanSig}}
				query := ethereum.FilterQuery{Topics: topics}
				w.subscribeLogs(sessCtx, client, query, func(log types.Log) {
					w.handleFlashMintBuffer(log, outFile)
				}, &wg, sessCancel, "FlashMint")
			}()
		}

		<-sessCtx.Done()
		if client != nil {
			client.Close()
		}
		wg.Wait() // Wait for all workers to finish before closing file
		if err := outFile.Close(); err != nil {
			log.Printf("Error closing session output file: %v", err)
		}
		log.Println("Session ended, reconnecting...")

		// Rotate to the next RPC for the next session attempt
	}
}

func setHeuristicDefaults(cfg *Config) {
	if cfg.Heuristics.MaxRPCFailures == 0 {
		cfg.Heuristics.MaxRPCFailures = 3
	}
	if cfg.Heuristics.RPCTripDuration == 0 {
		cfg.Heuristics.RPCTripDuration = 5 * time.Minute
	}
	if cfg.Heuristics.MaxCodeCacheSize == 0 {
		cfg.Heuristics.MaxCodeCacheSize = 1000
	}
	if cfg.Heuristics.HighFrequencyThreshold == 0 {
		cfg.Heuristics.HighFrequencyThreshold = 3
	}
	if cfg.Heuristics.HighFrequencyScore == 0 {
		cfg.Heuristics.HighFrequencyScore = 50
	}
	if cfg.Heuristics.NewContractBaseScore == 0 {
		cfg.Heuristics.NewContractBaseScore = 10
	}
	if cfg.Heuristics.MaxRiskScore == 0 {
		cfg.Heuristics.MaxRiskScore = 999
	}
	if cfg.Heuristics.HeuristicScores == nil {
		cfg.Heuristics.HeuristicScores = make(map[string]int)
	}
	if cfg.Heuristics.FlashMintScore == 0 {
		cfg.Heuristics.FlashMintScore = 60
	}
	if cfg.Heuristics.HighFrequencyWindow == 0 {
		cfg.Heuristics.HighFrequencyWindow = 5 * time.Minute
	}
	defaultEventScores := map[string]int{
		"MintDetected":         40,
		"MintPerMint":          15,
		"MintToDeployer":       15,
		"WhaleTransfer":        25,
		"LiquidityCreated":     25,
		"TradingDetected":      20,
		"FlashLoanDetected":    50,
		"ApprovalDetected":     10,
		"InfiniteApproval":     40,
		"LargeApproval":        20,
		"OwnershipTransferred": 10,
		"OwnershipRenounced":   40,
		"RugPullDetected":      80,
		"EarlyBuyDetected":     30,
		"DustDistribution":     25,
	}
	if cfg.Heuristics.EventScores == nil {
		cfg.Heuristics.EventScores = defaultEventScores
	} else {
		for k, v := range defaultEventScores {
			if _, exists := cfg.Heuristics.EventScores[k]; !exists {
				cfg.Heuristics.EventScores[k] = v
			}
		}
	}
	if cfg.Heuristics.RugPullWindow == 0 {
		cfg.Heuristics.RugPullWindow = 24 * time.Hour
	}
	if cfg.Heuristics.SnipeWindowBlocks == 0 {
		cfg.Heuristics.SnipeWindowBlocks = 2
	}
	if cfg.Heuristics.DustThreshold == 0 {
		cfg.Heuristics.DustThreshold = 100
	}
	if cfg.Heuristics.DustRecipientSoft == 0 {
		cfg.Heuristics.DustRecipientSoft = 100
	}

	// Gossip defaults
	if cfg.Gossip.IntervalSec == 0 {
		cfg.Gossip.IntervalSec = 30
	}

	// Mempool defaults
	if cfg.Mempool.MinGasPrice == "" {
		cfg.Mempool.MinGasPrice = "1000000000" // 1 gwei
	}
}


// ============================================================================
// GOSSIP PROTOCOL IMPLEMENTATION
// ============================================================================

// startGossipLoop runs the background gossip exchange at the configured interval.
func (w *Watcher) startGossipLoop(ctx context.Context) {
	if !w.cfg.Gossip.Enabled {
		return
	}
	interval := time.Duration(w.cfg.Gossip.IntervalSec) * time.Second
	if interval <= 0 {
		interval = 30 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.gossipTick(ctx)
		}
	}
}

// gossipTick performs one round of gossip: collect local classifications, send to peers, receive and merge.
func (w *Watcher) gossipTick(ctx context.Context) {
	w.peerMu.RLock()
	peers := make([]string, 0, len(w.peers))
	for addr := range w.peers {
		peers = append(peers, addr)
	}
	w.peerMu.RUnlock()

	if len(peers) == 0 {
		return
	}

	// Collect classifications from local tracked map
	contracts := make([]ContractGossip, 0)
	w.tracked.Range(func(key, value interface{}) bool {
		cs := value.(*ContractState)
		contracts = append(contracts, ContractGossip{
			Address:   cs.contractAddr,
			ChainID:   w.chainID.String(),
			RiskScore: 0,
			Flags:     nil,
			TokenType: cs.TokenType,
			Block:     cs.DiscoveredBlock,
		})
		return true
	})

	msg := GossipMessage{
		Type:      "classification",
		PeerID:    w.cfg.Gossip.PeerID,
		Timestamp: time.Now().Unix(),
		Contracts: contracts,
	}

	for _, peer := range peers {
		if err := w.gossipToPeer(peer, msg); err != nil {
			log.Printf("Gossip send to %s failed: %v", peer, err)
		} else {
			w.promMetrics.GossipMessagesSent.WithLabelValues(peer, "classification").Inc()
		}
	}
}

// gossipToPeer sends a gossip message to a single peer via HTTP POST.
func (w *Watcher) gossipToPeer(peerAddr string, msg GossipMessage) error {
	payload, err := json.Marshal(msg)
	if err != nil {
		return err
	}

	resp, err := http.Post("http://"+peerAddr+"/gossip", "application/json", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("peer returned status %d", resp.StatusCode)
	}
	return nil
}

// handleGossip handles incoming gossip POST /gossip requests.
func (w *Watcher) handleGossip(writer http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var msg GossipMessage
	if err := json.NewDecoder(r.Body).Decode(&msg); err != nil {
		http.Error(writer, "invalid json", http.StatusBadRequest)
		return
	}

	peerAddr := r.RemoteAddr
	w.promMetrics.GossipMessagesReceived.WithLabelValues(peerAddr, msg.Type).Inc()

	w.peerMu.Lock()
	if _, exists := w.peers[peerAddr]; !exists {
		w.peers[peerAddr] = &PeerInfo{
			Address:    peerAddr,
			FlagsSeen:  make(map[string]int),
		}
		w.promMetrics.GossipPeersActive.Inc()
	}
	peer := w.peers[peerAddr]
	peer.LastSeen = time.Now()
	peer.Contracts = len(msg.Contracts)
	w.peerMu.Unlock()

	w.mergeGossipClassification(msg)

	writer.WriteHeader(http.StatusOK)
	_, _ = writer.Write([]byte("ok"))
}

// handlePeers handles GET /peers - returns list of known gossip peers.
func (w *Watcher) handlePeers(writer http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	w.peerMu.RLock()
	peers := make([]*PeerInfo, 0, len(w.peers))
	for _, p := range w.peers {
		peers = append(peers, p)
	}
	w.peerMu.RUnlock()

	writer.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(writer).Encode(peers)
}

// mergeGossipClassification applies received gossip classifications with conflict resolution.
// Conflict resolution: higher risk score wins, more flags wins, newer block wins.
func (w *Watcher) mergeGossipClassification(msg GossipMessage) {
	for _, cg := range msg.Contracts {
		addr := cg.Address
		existingRaw, exists := w.tracked.Load(addr)
		if !exists {
			cs := &ContractState{
				contractAddr:   addr,
				TokenType:      cg.TokenType,
				DiscoveredBlock: cg.Block,
				RiskScore:      cg.RiskScore,
				Flags:          cg.Flags,
			}
			w.tracked.Store(addr, cs)
			w.promMetrics.ContractsDiscovered.Inc()
			continue
		}

		existing := existingRaw.(*ContractState)

		// Conflict resolution: higher risk score wins, more flags wins, newer block wins
		if cg.RiskScore > existing.RiskScore ||
			(cg.RiskScore == existing.RiskScore && len(cg.Flags) > len(existing.Flags)) ||
			(cg.RiskScore == existing.RiskScore && len(cg.Flags) == len(existing.Flags) && cg.Block > existing.DiscoveredBlock) {
			existing.TokenType = cg.TokenType
			existing.RiskScore = cg.RiskScore
			existing.Flags = cg.Flags
			existing.DiscoveredBlock = cg.Block
			w.promMetrics.MempoolDeduplications.Inc()
		}
	}
}

// startGossipHTTPServer starts an HTTP server for gossip communication.
func (w *Watcher) startGossipHTTPServer(ctx context.Context, listenAddr string) {
	if !w.cfg.Gossip.Enabled || listenAddr == "" {
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/gossip", w.handleGossip)
	mux.HandleFunc("/peers", w.handlePeers)

	srv := &http.Server{
		Addr:    listenAddr,
		Handler: mux,
	}

	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Printf("Gossip HTTP server error: %v", err)
		}
	}()

	go func() {
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
	}()
}

// ============================================================================
// MEMPOOL MONITORING IMPLEMENTATION
// ============================================================================

// startMempoolSubscriber subscribes to pending transactions and processes them.
func (w *Watcher) startMempoolSubscriber(ctx context.Context, client EthClient) {
	if !w.cfg.Mempool.Enabled {
		return
	}

	ch := make(chan *types.Transaction, 1024)
	w.mempoolMu.Lock()
	w.mempoolCh = ch
	w.mempoolMu.Unlock()

	sub, err := client.SubscribePendingTransactions(ctx, ch)
	if err != nil {
		log.Printf("Mempool subscription failed: %v", err)
		return
	}
	w.mempoolMu.Lock()
	w.mempoolSub = sub
	w.mempoolMu.Unlock()

	log.Println("Mempool subscriber started")

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case tx, ok := <-ch:
				if !ok {
					return
				}
				w.handleMempoolTx(ctx, client, tx)
			}
		}
	}()
}

// handleMempoolTx processes a pending transaction from the mempool.
func (w *Watcher) handleMempoolTx(ctx context.Context, client EthClient, tx *types.Transaction) {
	w.promMetrics.MempoolTxsSeen.Inc()

	if tx.To() != nil {
		return
	}

	minGasPrice := big.NewInt(1)
	if _, ok := minGasPrice.SetString(w.cfg.Mempool.MinGasPrice, 10); ok {
		if tx.GasPrice().Cmp(minGasPrice) < 0 {
			return
		}
	}

	receipt, err := client.TransactionReceipt(ctx, tx.Hash())
	if err != nil || receipt == nil || receipt.ContractAddress == (common.Address{}) {
		return
	}

	addr := receipt.ContractAddress
	if _, exists := w.tracked.Load(addr); exists {
		w.promMetrics.MempoolDeduplications.Inc()
		return
	}

	code, err := client.CodeAt(ctx, addr, nil)
	if err != nil || len(code) == 0 {
		return
	}

	analyzer := w.analyzerPool.Get().(*Analyzer)
	analyzer.Reset(code)
	w.configLock.RLock()
	enabled := w.enabledHeuristics
	disabled := w.disabledHeuristics
	scores := w.cfg.Heuristics.HeuristicScores
	w.configLock.RUnlock()
	analyzer.UpdateHeuristics(enabled, disabled, scores)
	flags, score := analyzer.Analyze()
	w.analyzerPool.Put(analyzer)

	w.chainIDMu.Lock()
	chainID := w.chainID
	w.chainIDMu.Unlock()
	from, err := types.Sender(types.LatestSignerForChainID(chainID), tx)
	if err != nil {
		from = common.Address{}
	}

	tokenType := detectTokenType(code)

	cs := &ContractState{
		contractAddr:   addr,
		Deployer:       from,
		TokenType:      tokenType,
		DiscoveredBlock: receipt.BlockNumber.Uint64(),
	}
	w.tracked.Store(addr, cs)
	w.promMetrics.ContractsDiscovered.Inc()
	w.promMetrics.MempoolContractsDetected.Inc()

	log.Printf("Mempool: new contract %s type=%s deployer=%s score=%d flags=%v",
		addr.Hex(), tokenType, from.Hex(), score, flags)

	finding := Finding{
		Contract:  addr.Hex(),
		Deployer:  from.Hex(),
		Block:     receipt.BlockNumber.Uint64(),
		TokenType: tokenType,
		RiskScore: score,
		Flags:     flags,
		TxHash:    tx.Hash().Hex(),
	}
	w.writeEvent(w.logFile, finding)
}

// quickFilterContractCreation checks if a transaction is worth analyzing.
func quickFilterContractCreation(tx *types.Transaction, minGasPrice *big.Int) bool {
	if tx.To() != nil {
		return false
	}
	if minGasPrice != nil && tx.GasPrice().Cmp(minGasPrice) < 0 {
		return false
	}
	return true
}
func (w *Watcher) loadConfig(path string) {
	cfg, err := loadConfiguration(path)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}
	if err := validateConfig(cfg); err != nil {
		log.Fatalf("Invalid config: %v", err)
	}

	setHeuristicDefaults(cfg)

	w.maxCacheSize = cfg.Heuristics.MaxCodeCacheSize
	w.dustThreshold = cfg.Heuristics.DustThreshold
	w.dustRecipientSoft = cfg.Heuristics.DustRecipientSoft

	w.cfg = *cfg

	val, _ := new(big.Int).SetString(w.cfg.WhaleThreshold, 10)
	w.whaleThreshold = val
	w.processHeuristics()

	if err := w.initDB(cfg.DBPath); err != nil {
		log.Fatalf("Failed to open database: %v", err)
	}
	w.deployerHistory = w.loadDeployerHistoryFromDB()
	w.codeCache = w.loadCodeCacheFromDB()
}

func (w *Watcher) setupLogging() {
	if w.logFile != nil {
		_ = w.logFile.Close()
	}
	logFile, err := os.OpenFile(w.cfg.Log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		log.Fatalf("log file open error: %v", err)
	}
	w.logFile = logFile
	log.SetOutput(logFile)
}

func (w *Watcher) prepareTrackedMap(contracts []struct {
	Address         string          `json:"address"`
	Name            string          `json:"name"`
	Type            string          `json:"type"`
	RiskWeight      float64         `json:"risk_weight"`
	WhaleThreshold  string          `json:"whale_threshold,omitempty"`
	Enabled         bool            `json:"enabled,omitempty"`
	ScoreMultiplier float64         `json:"score_multiplier,omitempty"`
	EventOverrides  map[string]bool `json:"event_overrides,omitempty"`
	MaxRiskScore    int             `json:"max_risk_score,omitempty"`
}) map[common.Address]*ContractState {
	tracked := make(map[common.Address]*ContractState)
	for _, c := range contracts {
		if !c.Enabled {
			continue
		}
		addr := common.HexToAddress(c.Address)
		var threshold *big.Int
		if c.WhaleThreshold != "" {
			t, ok := new(big.Int).SetString(c.WhaleThreshold, 10)
			if ok {
				threshold = t
			} else {
				log.Printf("Invalid whale_threshold for %s: %s", c.Name, c.WhaleThreshold)
			}
		}
		sm := c.ScoreMultiplier
		if sm == 0 && c.RiskWeight > 0 {
			sm = c.RiskWeight
		}
		if sm == 0 {
			sm = 1.0
		}
		cs := &ContractState{
			Deployer:        common.Address{},
			TokenType:       c.Type,
			WhaleThreshold:  threshold,
			ScoreMultiplier: sm,
			EventOverrides:  c.EventOverrides,
			MaxRiskScore:    c.MaxRiskScore,
			contractAddr:     addr,
		}
		tracked[addr] = cs
	}
	log.Printf("Prepared %d watched contracts\n", len(tracked))
	return tracked
}

func (w *Watcher) watchConfig(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			info, err := os.Stat(w.configPath)
			if err != nil {
				continue
			}
			if !info.ModTime().Equal(w.lastConfigModTime) {
				w.lastConfigModTime = info.ModTime()
				w.reloadConfig()
			}
		}
	}
}

func (w *Watcher) reloadConfig() {
	log.Println("Reloading configuration...")

	newCfg, err := loadConfiguration(w.configPath)
	if err != nil {
		log.Printf("Failed to load config for reload: %v", err)
		return
	}
	if err := validateConfig(newCfg); err != nil {
		log.Printf("Config validation failed during reload: %v", err)
		return
	}

	newWhaleThreshold, _ := new(big.Int).SetString(newCfg.WhaleThreshold, 10)

	newRPCStates := make([]*RPCState, len(newCfg.RPC))
	for i, rpcCfg := range newCfg.RPC {
		url := buildRPCURL(rpcCfg.URL, rpcCfg.APIKey)
		found := false
		for _, oldState := range w.rpcStates {
			if oldState.URL == url {
				newRPCStates[i] = oldState
				found = true
				break
			}
		}
		if !found {
			newRPCStates[i] = &RPCState{URL: url}
		}
	}

	newDexPairSet := make(map[common.Hash]struct{})
	newDexSwapSet := make(map[common.Hash]struct{})
	for _, d := range newCfg.Dexes {
		newDexPairSet[common.HexToHash(d.PairCreatedTopic)] = struct{}{}
		newDexSwapSet[common.HexToHash(d.SwapTopic)] = struct{}{}
	}

	// Prepare the new tracked map before locking
	newTrackedMap := make(map[common.Address]*ContractState)
	for _, cs := range w.prepareTrackedMap(newCfg.Contracts) {
		newTrackedMap[cs.contractAddr] = cs
	}

	setHeuristicDefaults(newCfg)

	w.configLock.Lock()
	w.cfg = *newCfg
	w.whaleThreshold = newWhaleThreshold
	w.rpcStates = newRPCStates
	w.dexPairSet = newDexPairSet
	w.dexSwapSet = newDexSwapSet
	w.maxCacheSize = newCfg.Heuristics.MaxCodeCacheSize // Update max cache size on reload
	w.dustThreshold = newCfg.Heuristics.DustThreshold
	w.dustRecipientSoft = newCfg.Heuristics.DustRecipientSoft
	w.processHeuristics()
	cancel := w.sessCancel
	w.configLock.Unlock()

	// Replace tracked contracts in sync.Map
	w.tracked.Range(func(k, v interface{}) bool {
		w.tracked.Delete(k)
		return true
	})
	for addr, cs := range newTrackedMap {
		w.tracked.Store(addr, cs)
	}

	log.Println("Configuration reloaded successfully. Restarting session...")
	if cancel != nil {
		cancel() // Triggers reconnect loop in Run()
	}
}

func (w *Watcher) processHeuristics() {
	e := make(map[string]bool)
	for _, h := range w.cfg.Heuristics.Enable {
		e[h] = true
	}
	d := make(map[string]bool)
	for _, h := range w.cfg.Heuristics.Disable {
		d[h] = true
	}
	w.enabledHeuristics = e
	w.disabledHeuristics = d
}

func (w *Watcher) startWatchdog(ctx context.Context, client EthClient, wg *sync.WaitGroup, cancel context.CancelFunc, interval time.Duration) {
	defer wg.Done()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Measure latency
			start := time.Now()
			_, err := client.BlockNumber(ctx)
			if err == nil {
				w.promMetrics.RPCLatency.Observe(time.Since(start).Seconds())
			}

			w.lock.RLock()
			last := w.lastHeaderTime
			w.lock.RUnlock()

			if time.Since(last) > w.cfg.Heuristics.RPCStalledThreshold {
				log.Printf("ALERT: RPC connection stalled! No new blocks seen for %v. Reconnecting...", time.Since(last).Round(time.Second))
				w.promMetrics.RPCStalled.Set(1)
				cancel()
				return
			} else {
				w.promMetrics.RPCStalled.Set(0)
			}
		}
	}
}

func (w *Watcher) subscribeDeployments(ctx context.Context, client EthClient, out *os.File, wg *sync.WaitGroup, cancel context.CancelFunc) {
	defer wg.Done()

	headers := make(chan *types.Header)
	sub, err := client.SubscribeNewHead(ctx, headers)
	if err != nil {
		log.Printf("Header subscription failed: %v", err)
		cancel()
		return
	}
	w.promMetrics.ActiveSubscriptions.Inc()
	defer w.promMetrics.ActiveSubscriptions.Dec()

	// Semaphore to limit concurrent analysis and RPC calls
	w.configLock.RLock()
	sem := make(chan struct{}, w.cfg.Concurrency)
	w.configLock.RUnlock()

	// The cancel() function passed here is sessCancel from Run(),
	// which will trigger a reconnection attempt when called.

	var txWg sync.WaitGroup
	defer txWg.Wait()

	for {
		select {
		case <-ctx.Done():
			return
		case err := <-sub.Err():
			log.Printf("Header subscription error: %v", err)
			cancel()
			return

		case header := <-headers:
			w.lock.Lock()
			w.lastHeaderTime = time.Now()
			w.lock.Unlock()

			block, err := client.BlockByHash(context.Background(), header.Hash())
			if err != nil {
				log.Printf("Block lookup error: %v", err)
				continue
			}

			for _, tx := range block.Transactions() {
				txWg.Add(1)
				go func(tx *types.Transaction) {
					defer txWg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()

					if tx.To() != nil {
						return
					}

					receipt, err := client.TransactionReceipt(context.Background(), tx.Hash())
					if err != nil || receipt.ContractAddress == (common.Address{}) {
						return
					}

					code, err := client.CodeAt(context.Background(), receipt.ContractAddress, nil)
					if err != nil || len(code) == 0 {
						return
					}

					tokenType := detectTokenType(code)

					w.chainIDMu.Lock()
					chainID := w.chainID
					w.chainIDMu.Unlock()
					from, err := types.Sender(types.LatestSignerForChainID(chainID), tx)
					if err != nil {
						return
					}

					// Lock-free check + insert into tracked map (sync.Map)
					addr := receipt.ContractAddress
					_, exists := w.tracked.LoadOrStore(addr, &ContractState{
						Deployer:        from,
						TokenType:       tokenType,
						DiscoveredBlock: receipt.BlockNumber.Uint64(),
						contractAddr:    addr,
					})
					if exists {
						return // Already tracking this contract
					}
					w.promMetrics.ContractsDiscovered.Inc()

					log.Printf("New contract %s type=%s deployer=%s", receipt.ContractAddress.Hex(), tokenType, from.Hex())

					// High-Frequency Detection (Behavioral Heuristic)
					isHighFrequency := false
					w.deployerHistoryMu.Lock()
					now := time.Now()                  // Current time for pruning
					history := w.deployerHistory[from] // Get deployer's history
					// Prune history older than the configured duration
					var updatedHistory []time.Time
					for _, t := range history {
						if now.Sub(t) < w.cfg.Heuristics.HighFrequencyWindow {
							updatedHistory = append(updatedHistory, t)
						}
					}
					updatedHistory = append(updatedHistory, now) // Add current deployment time
					w.deployerHistory[from] = updatedHistory     // Update history
					if len(updatedHistory) >= w.cfg.Heuristics.HighFrequencyThreshold {
						isHighFrequency = true
					}
					if w.dbWriteCh != nil {
			w.dbWriteCh <- func() { w.persistDeployerHistory(from, updatedHistory) }
		}
					w.deployerHistoryMu.Unlock()

					w.configLock.RLock()
					enabled := w.enabledHeuristics
					disabled := w.disabledHeuristics
					heuristicScores := w.cfg.Heuristics.HeuristicScores
					newContractBaseScore := w.cfg.Heuristics.NewContractBaseScore
					highFrequencyScore := w.cfg.Heuristics.HighFrequencyScore
					w.configLock.RUnlock()
					analysisScore := 0
					flags := []string{"NewContract"}


					if isHighFrequency {
						flags = append(flags, "HighFrequencyDeployer")
						analysisScore += highFrequencyScore
					}

					analysisStart := time.Now()
					// Check code cache to avoid re-analyzing identical bytecode
					if _, cached := w.getCachedCode(code); cached {
						log.Printf("Skipping analysis for %s (cached)", addr.Hex())
					} else {
						analyzer := w.analyzerPool.Get().(*Analyzer)
						analyzer.Reset(code)
						analyzer.UpdateHeuristics(enabled, disabled, heuristicScores)
						var analysisFlags []string
						analysisFlags, analysisScore = analyzer.Analyze()
						w.analyzerPool.Put(analyzer)
						w.promMetrics.CodeAnalysisDuration.Observe(time.Since(analysisStart).Seconds())
						for _, flag := range analysisFlags {
							w.promMetrics.CodeAnalysisFlags.WithLabelValues(flag).Inc()
						}
						flags = append(flags, analysisFlags...)
						// Cache the code for future reference
						w.cacheCode(code)
					}

					w.writeEvent(out, Finding{
						Contract:  receipt.ContractAddress.Hex(),
						Deployer:  from.Hex(),
						Block:     receipt.BlockNumber.Uint64(),
						TokenType: tokenType,
						// Baseline score of 10 representing an unclassified deployment.
						RiskScore: newContractBaseScore + analysisScore,
						Flags:     flags,
						TxHash:    tx.Hash().Hex(),
					})

					w.writeStats()
				}(tx)
			}
		}
	}
}

func (w *Watcher) subscribeLogs(ctx context.Context, client EthClient, query ethereum.FilterQuery, handler func(types.Log), wg *sync.WaitGroup, cancel context.CancelFunc, name string) {
	defer wg.Done()

	logsChan := make(chan types.Log)
	sub, err := client.SubscribeFilterLogs(ctx, query, logsChan)
	if err != nil {
		log.Printf("%s subscription failed: %v", name, err)
		cancel()
		return
	}
	w.promMetrics.ActiveSubscriptions.Inc()
	defer w.promMetrics.ActiveSubscriptions.Dec()

	for {
		select {
		case <-ctx.Done():
			return
		case err := <-sub.Err():
			log.Printf("%s subscription error: %v", name, err)
			cancel()
			return

		case vLog := <-logsChan:
			handler(vLog)
		}
	}
}

func (w *Watcher) detectMintToDeployer(to common.Address, state *ContractState, flags *[]string, score *int) {
	if to != state.Deployer {
		return
	}
	*flags = append(*flags, "MintToDeployer")
	*score += w.eventScore("MintToDeployer")
}

func (w *Watcher) detectEarlyBuy(vLog types.Log, to common.Address, state *ContractState, flags *[]string, score *int) {
	if to == state.Deployer {
		return
	}
	w.trackedPairsMu.RLock()
	_, toIsPair := w.trackedPairs[to]
	w.trackedPairsMu.RUnlock()
	if !toIsPair {
		return
	}

	withinWindow := false
	if state.DiscoveredBlock > 0 && uint64(vLog.BlockNumber) >= state.DiscoveredBlock {
		blockDelta := uint64(vLog.BlockNumber) - state.DiscoveredBlock
		w.configLock.RLock()
		snipeBlocks := w.cfg.Heuristics.SnipeWindowBlocks
		w.configLock.RUnlock()
		if int(blockDelta) <= snipeBlocks {
			withinWindow = true
		}
	}
	if !withinWindow && state.LiquidityBlock > 0 && uint64(vLog.BlockNumber) >= state.LiquidityBlock {
		blockDelta := uint64(vLog.BlockNumber) - state.LiquidityBlock
		w.configLock.RLock()
		snipeBlocks := w.cfg.Heuristics.SnipeWindowBlocks
		w.configLock.RUnlock()
		if int(blockDelta) <= snipeBlocks {
			withinWindow = true
		}
	}
	if withinWindow {
		*flags = append(*flags, "EarlyBuyDetected")
		*score += w.eventScore("EarlyBuyDetected")
	}
}

func (w *Watcher) detectDustDistribution(vLog types.Log, to common.Address, state *ContractState, flags *[]string, score *int) {
	if len(vLog.Data) == 0 {
		return
	}
	val := new(big.Int).SetBytes(vLog.Data)
	if val.Sign() <= 0 || val.Cmp(big.NewInt(int64(w.dustThreshold))) > 0 {
		return
	}
	if state.dustSeen == nil {
		state.dustSeen = make(map[common.Address]struct{})
	}
	if _, seen := state.dustSeen[to]; !seen {
		state.dustSeen[to] = struct{}{}
		state.DustRecipients++
	}
	w.configLock.RLock()
	soft := w.dustRecipientSoft
	w.configLock.RUnlock()
	if state.DustRecipients >= soft {
		*flags = append(*flags, "DustDistribution")
		*score += w.eventScore("DustDistribution")
	}
}

func (w *Watcher) detectMultipleMints(state *ContractState, flags *[]string) {
	if state.Mints > 1 {
		*flags = append(*flags, "MultipleMints")
	}
}

func (w *Watcher) detectWhaleTransfer(vLog types.Log, state *ContractState, flags *[]string, score *int) {
	w.configLock.RLock()
	globalThreshold := w.whaleThreshold
	w.configLock.RUnlock()

	threshold := state.WhaleThreshold
	if threshold == nil {
		threshold = globalThreshold
	}
	if threshold == nil || !strings.EqualFold(state.TokenType, "ERC20") || len(vLog.Data) == 0 {
		return
	}
	val := new(big.Int).SetBytes(vLog.Data)
	if val.Cmp(threshold) >= 0 {
		*flags = append(*flags, "WhaleTransfer")
		*score += w.eventScore("WhaleTransfer")
	}
}

func (w *Watcher) handleTransfer(vLog types.Log, out *os.File) {
	if len(vLog.Topics) < 3 {
		return
	}

	from := common.BytesToAddress(vLog.Topics[1].Bytes())
	to := common.BytesToAddress(vLog.Topics[2].Bytes())

	// Rug Pull Detection: check LP token burns on tracked DEX pairs
	w.trackedPairsMu.RLock()
	tokenAddr, isPair := w.trackedPairs[vLog.Address]
	w.trackedPairsMu.RUnlock()
	if isPair && to == (common.Address{}) {
		w.handleRugPull(vLog, from, tokenAddr, out)
		return
	}

	// Mint-only path: Topic 1 (from) must be zero address
	if vLog.Topics[1] != (common.Hash{}) {
		return
	}

	// When FlashMint subscription is active, mints are correlated there;
	// skip to avoid duplicate processing.
	if w.flashMintActive {
		return
	}

	stateRaw, ok := w.tracked.Load(vLog.Address)
	if !ok {
		return
	}
	state := stateRaw.(*ContractState)
	state.Mints++
	w.promMetrics.MintsDetected.Inc()

	log.Printf("Mint detected contract=%s totalMints=%d", vLog.Address.Hex(), state.Mints)

	if !isEventEnabled(state, "MintDetected") {
		return
	}

	flags := make([]string, 0, 6)
	flags = append(flags, "MintDetected")
	score := w.eventScore("MintDetected") + state.Mints*w.eventScore("MintPerMint")

	w.detectMintToDeployer(to, state, &flags, &score)
	w.detectEarlyBuy(vLog, to, state, &flags, &score)
	w.detectDustDistribution(vLog, to, state, &flags, &score)
	w.detectMultipleMints(state, &flags)
	w.detectWhaleTransfer(vLog, state, &flags, &score)

	score = applyRiskOverrides(score, state)
	if score > w.cfg.Heuristics.MaxRiskScore {
		score = w.cfg.Heuristics.MaxRiskScore
	}

	w.writeEvent(out, Finding{
		Contract:     vLog.Address.Hex(),
		Deployer:     state.Deployer.Hex(),
		Block:        uint64(vLog.BlockNumber),
		TokenType:    state.TokenType,
		MintDetected: true,
		RiskScore:    score,
		Flags:        flags,
		TxHash:       vLog.TxHash.Hex(),
	})

	w.writeStats()
}

func (w *Watcher) handleRugPull(vLog types.Log, burner, tokenAddr common.Address, out *os.File) {
	stateRaw, ok := w.tracked.Load(tokenAddr)
	if !ok {
		return
	}
	state := stateRaw.(*ContractState)
	if !state.LiquidityCreated {
		return
	}

	if burner != state.Deployer {
		return
	}

	w.configLock.RLock()
	window := w.cfg.Heuristics.RugPullWindow
	w.configLock.RUnlock()

	if !state.LiquidityTime.IsZero() {
		// Use actual tracked liquidity time instead of a hardcoded ~12s/block estimate.
		if time.Since(state.LiquidityTime) > window {
			return
		}
	} else if state.LiquidityBlock > 0 {
		// Fallback: rough estimate ~12s per block if time was never recorded.
		liquidityTime := time.Now().Add(-time.Duration(uint64(vLog.BlockNumber)-state.LiquidityBlock) * 12 * time.Second)
		if time.Since(liquidityTime) > window {
			return
		}
	}

	w.promMetrics.LiquidityRemovalsDetected.Inc()
	log.Printf("Rug pull detected: deployer %s burned LP tokens for %s", state.Deployer.Hex(), tokenAddr.Hex())

	if !isEventEnabled(state, "RugPullDetected") {
		return
	}

	score := w.eventScore("RugPullDetected")
	score = applyRiskOverrides(score, state)
	if score > w.cfg.Heuristics.MaxRiskScore {
		score = w.cfg.Heuristics.MaxRiskScore
	}

	w.writeEvent(out, Finding{
		Contract:  tokenAddr.Hex(),
		Deployer:  state.Deployer.Hex(),
		Block:     uint64(vLog.BlockNumber),
		TokenType: state.TokenType,
		RiskScore: score,
		Flags:     []string{"RugPullDetected"},
		TxHash:    vLog.TxHash.Hex(),
	})
	w.writeStats()
}

func (w *Watcher) handleLiquidityOrTrade(vLog types.Log, out *os.File) {
	if len(vLog.Topics) == 0 {
		return
	}

	w.configLock.RLock()
	_, isPair := w.dexPairSet[vLog.Topics[0]]
	_, isSwap := w.dexSwapSet[vLog.Topics[0]]
	w.configLock.RUnlock()

	if isPair {
		w.handleLiquidityEvent(vLog, out)
		return
	}

	if isSwap {
		w.handleTradeEvent(vLog, out)
	}
}

func (w *Watcher) handleLiquidityEvent(vLog types.Log, out *os.File) {
	if len(vLog.Topics) < 3 {
		return
	}

	// Extract token addresses from topics (Topic 1 and Topic 2)
	token0 := common.HexToAddress(vLog.Topics[1].Hex())
	token1 := common.HexToAddress(vLog.Topics[2].Hex())
	tokens := []common.Address{token0, token1}

	// Extract pair address from log data (left-padded 20 bytes)
	var pairAddr common.Address
	if len(vLog.Data) >= 32 {
		pairAddr = common.BytesToAddress(vLog.Data[12:32])
	}

	var findings []Finding

	for _, addr := range tokens {
		stateRaw, ok := w.tracked.Load(addr)
		if !ok {
			continue
		}
		state := stateRaw.(*ContractState)
		if state.LiquidityCreated || !isEventEnabled(state, "LiquidityCreated") {
			continue
		}

		state.LiquidityCreated = true
		state.LiquidityBlock = uint64(vLog.BlockNumber)
		state.LiquidityTime = time.Now()
		state.PairAddress = pairAddr
		w.promMetrics.LiquidityEvents.Inc()

		// Track the pair for rug pull detection
		if pairAddr != (common.Address{}) {
			w.trackedPairsMu.Lock()
			w.trackedPairs[pairAddr] = addr
			w.trackedPairsMu.Unlock()
		}

		findings = append(findings, Finding{
			Contract:  addr.Hex(),
			Deployer:  state.Deployer.Hex(),
			Block:     uint64(vLog.BlockNumber),
			TokenType: state.TokenType,
			RiskScore: applyRiskOverrides(w.eventScore("LiquidityCreated"), state),
			Flags:     []string{"LiquidityCreated"},
			TxHash:    vLog.TxHash.Hex(),
		})
	}

	for _, f := range findings {
		log.Printf("Liquidity detected for %s", f.Contract)
		w.writeEvent(out, f)
		w.writeStats()
	}
}

func (w *Watcher) handleTradeEvent(vLog types.Log, out *os.File) {
	stateRaw, ok := w.tracked.Load(vLog.Address)
	if !ok {
		return
	}
	state := stateRaw.(*ContractState)
	if state.Traded || !isEventEnabled(state, "TradingDetected") {
		return
	}

	state.Traded = true
	w.promMetrics.TradesDetected.Inc()

	f := Finding{
		Contract:  vLog.Address.Hex(),
		Deployer:  state.Deployer.Hex(),
		Block:     uint64(vLog.BlockNumber),
		TokenType: state.TokenType,
		RiskScore: applyRiskOverrides(w.eventScore("TradingDetected"), state),
		Flags:     []string{"TradingDetected"},
		TxHash:    vLog.TxHash.Hex(),
	}

	log.Printf("Trade detected for %s", vLog.Address.Hex())
	w.writeEvent(out, f)
	w.writeStats()
}

func (w *Watcher) handleFlashLoan(vLog types.Log, out *os.File) {
	stateRaw, _ := w.tracked.Load(vLog.Address)
	var state *ContractState
	if stateRaw != nil {
		state = stateRaw.(*ContractState)
	}

	w.promMetrics.FlashLoansDetected.Inc()

	log.Printf("FlashLoan detected on %s", vLog.Address.Hex())

	// Extract asset address from Topic 3 (indexed asset)
	var asset string
	if len(vLog.Topics) >= 4 {
		asset = common.HexToAddress(vLog.Topics[3].Hex()).Hex()
	}

	flags := []string{"FlashLoanDetected"}

	var deployer, tokenType string
	if state != nil {
		if !isEventEnabled(state, "FlashLoanDetected") {
			return
		}
		deployer = state.Deployer.Hex()
		tokenType = state.TokenType
	}

	score := w.eventScore("FlashLoanDetected")
	if state != nil {
		score = applyRiskOverrides(score, state)
	}

	w.writeEvent(out, Finding{
		Contract:  vLog.Address.Hex(),
		Deployer:  deployer,
		Block:     uint64(vLog.BlockNumber),
		TokenType: tokenType,
		RiskScore: score,
		Flags:     flags,
		TxHash:    vLog.TxHash.Hex(),
		Asset:     asset,
	})
	w.writeStats()
}

// handleFlashMintBuffer receives logs from a combined Transfer + FlashLoan subscription,
// buffers them by transaction hash, and emits a FlashMintDetected Finding when both
// a mint (Transfer-from-zero) and a flash loan appear in the same transaction.
func (w *Watcher) handleFlashMintBuffer(vLog types.Log, out *os.File) {
	if len(vLog.Topics) < 2 {
		return
	}

	isMint := vLog.Topics[0] == w.transferSig && vLog.Topics[1] == (common.Hash{})
	isFlashLoan := vLog.Topics[0] == w.flashLoanSig

	if !isMint && !isFlashLoan {
		return
	}

	txHash := vLog.TxHash

	w.txLogMu.Lock()

	batch, exists := w.txLogBuffer[txHash]
	if !exists {
		batch = &txLogBatch{firstSeen: time.Now()}
		w.txLogBuffer[txHash] = batch
	}

	if isMint {
		batch.hasMint = true
		l := vLog
		batch.mintLog = &l
	}
	if isFlashLoan {
		batch.hasFlashLoan = true
		l := vLog
		batch.flashLoanLog = &l
	}

	if batch.hasMint && batch.hasFlashLoan {
		delete(w.txLogBuffer, txHash)
		w.txLogMu.Unlock()
		w.emitFlashMint(batch, out)
		return
	}

	// Periodically prune stale entries to prevent unbounded growth.
	if len(w.txLogBuffer) > 100 {
		cutoff := time.Now().Add(-10 * time.Second)
		for h, b := range w.txLogBuffer {
			if b.firstSeen.Before(cutoff) {
				delete(w.txLogBuffer, h)
			}
		}
	}

	w.txLogMu.Unlock()
}

func (w *Watcher) emitFlashMint(batch *txLogBatch, out *os.File) {
	mintLog := batch.mintLog
	flLog := batch.flashLoanLog

	stateRaw, _ := w.tracked.Load(mintLog.Address)
	var state *ContractState
	if stateRaw != nil {
		state = stateRaw.(*ContractState)
	}

	w.promMetrics.FlashMintsDetected.Inc()

	var deployer, tokenType string
	if state != nil {
		deployer = state.Deployer.Hex()
		tokenType = state.TokenType
	}

	var asset string
	if flLog != nil && len(flLog.Topics) >= 4 {
		asset = common.HexToAddress(flLog.Topics[3].Hex()).Hex()
	}

	log.Printf("Flash-mint detected: mint=%s flAssset=%s tx=%s",
		mintLog.Address.Hex(), asset, mintLog.TxHash.Hex())

	if state != nil && !isEventEnabled(state, "FlashMintDetected") {
		return
	}

	score := w.cfg.Heuristics.FlashMintScore
	if state != nil {
		score = applyRiskOverrides(score, state)
	}
	if score > w.cfg.Heuristics.MaxRiskScore {
		score = w.cfg.Heuristics.MaxRiskScore
	}

	w.writeEvent(out, Finding{
		Contract:  mintLog.Address.Hex(),
		Deployer:  deployer,
		Block:     uint64(mintLog.BlockNumber),
		TokenType: tokenType,
		Asset:     asset,
		RiskScore: score,
		Flags:     []string{"FlashMintDetected"},
		TxHash:    mintLog.TxHash.Hex(),
	})
	w.writeStats()
}

func (w *Watcher) handleApproval(vLog types.Log, out *os.File) {
	if len(vLog.Topics) < 3 {
		return
	}

	stateRaw, ok := w.tracked.Load(vLog.Address)
	if !ok {
		return
	}
	state := stateRaw.(*ContractState)

	w.promMetrics.ApprovalsDetected.Inc()

	log.Printf("Approval detected on %s", vLog.Address.Hex())

	if !isEventEnabled(state, "ApprovalDetected") {
		return
	}

	flags := []string{"ApprovalDetected"}
	score := w.eventScore("ApprovalDetected")

	if len(vLog.Data) > 0 {
		val := new(big.Int).SetBytes(vLog.Data)
		// Check for Infinite Approval (2^256 - 1)
		maxUint256 := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
		if val.Cmp(maxUint256) == 0 {
			flags = append(flags, "InfiniteApproval")
			score += w.eventScore("InfiniteApproval")
		} else {
			w.configLock.RLock()
			whaleThreshold := w.whaleThreshold
			w.configLock.RUnlock()
			if whaleThreshold != nil && val.Cmp(whaleThreshold) >= 0 {
				flags = append(flags, "LargeApproval")
				score += w.eventScore("LargeApproval")
			}
		}
	}

	score = applyRiskOverrides(score, state)
	if score > w.cfg.Heuristics.MaxRiskScore {
		score = w.cfg.Heuristics.MaxRiskScore
	}

	w.writeEvent(out, Finding{
		Contract:  vLog.Address.Hex(),
		Deployer:  state.Deployer.Hex(),
		Block:     uint64(vLog.BlockNumber),
		TokenType: state.TokenType,
		RiskScore: score,
		Flags:     flags,
		TxHash:    vLog.TxHash.Hex(),
	})
	w.writeStats()
}

func (w *Watcher) handleOwnershipTransfer(vLog types.Log, out *os.File) {
	if len(vLog.Topics) < 3 {
		return
	}

	stateRaw, ok := w.tracked.Load(vLog.Address)
	if !ok {
		return
	}
	state := stateRaw.(*ContractState)

	w.promMetrics.OwnershipTransfersDetected.Inc()

	log.Printf("Ownership transfer detected on %s", vLog.Address.Hex())

	if !isEventEnabled(state, "OwnershipTransferred") {
		return
	}

	newOwner := common.HexToAddress(vLog.Topics[2].Hex())
	flags := []string{"OwnershipTransferred"}
	score := w.eventScore("OwnershipTransferred")

	if newOwner == (common.Address{}) {
		flags = append(flags, "OwnershipRenounced")
		score += w.eventScore("OwnershipRenounced")
	}

	score = applyRiskOverrides(score, state)
	if score > w.cfg.Heuristics.MaxRiskScore {
		score = w.cfg.Heuristics.MaxRiskScore
	}

	w.writeEvent(out, Finding{
		Contract:  vLog.Address.Hex(),
		Deployer:  state.Deployer.Hex(),
		Block:     uint64(vLog.BlockNumber),
		TokenType: state.TokenType,
		RiskScore: score,
		Flags:     flags,
		TxHash:    vLog.TxHash.Hex(),
	})
	w.writeStats()
}

func detectTokenType(code []byte) string {
	var hasERC721, hasERC1155 bool
	erc20 := []byte{0xa9, 0x05, 0x9c, 0xbb}
	erc721 := []byte{0x80, 0xac, 0x58, 0xcd}
	erc1155 := []byte{0xd9, 0xb6, 0x7a, 0x26}

	for i := 0; i <= len(code)-4; i++ {
		switch code[i] {
		case 0xa9:
			if bytes.Equal(code[i:i+4], erc20) {
				return "ERC20"
			}
		case 0x80:
			if !hasERC721 && bytes.Equal(code[i:i+4], erc721) {
				hasERC721 = true
			}
		case 0xd9:
			if !hasERC1155 && bytes.Equal(code[i:i+4], erc1155) {
				hasERC1155 = true
			}
		}
	}

	if hasERC721 {
		return "ERC721"
	}
	if hasERC1155 {
		return "ERC1155"
	}
	return "Unknown"
}

func loadConfiguration(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config open error: %v", err)
	}
	defer func() { _ = f.Close() }()

	var cfg Config
	if err := json.NewDecoder(f).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("config decode error: %v", err)
	}

	if cfg.Output == "" {
		cfg.Output = "evm-watch-events.jsonl"
	}
	if cfg.Log == "" {
		cfg.Log = "evm-watch.log"
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 20
	}
	if cfg.AnalyzerPoolSize <= 0 {
		cfg.AnalyzerPoolSize = cfg.Concurrency
	}
	if cfg.DBPath == "" {
		cfg.DBPath = "evm-watch.db"
	}

	return &cfg, nil
}

func validateConfig(cfg *Config) error {
	if len(cfg.RPC) == 0 {
		return fmt.Errorf("rpc list required in config")
	}

	hasValidRPC := false
	for _, r := range cfg.RPC {
		if r.URL != "" {
			hasValidRPC = true
			break
		}
	}
	if !hasValidRPC {
		return fmt.Errorf("at least one valid RPC URL is required")
	}

	if cfg.WhaleThreshold != "" {
		_, ok := new(big.Int).SetString(cfg.WhaleThreshold, 10)
		if !ok {
			return fmt.Errorf("invalid whale_threshold: %s", cfg.WhaleThreshold)
		}
	}
	return nil
}

func buildRPCURL(base, key string) string {
	if key == "" {
		return base
	}
	if strings.HasPrefix(key, "?") {
		return strings.TrimSuffix(base, "/") + key
	}
	if strings.HasSuffix(base, "/") {
		return base + key
	}
	return base + "/" + key
}

func containsHash(list []common.Hash, h common.Hash) bool {
	for _, v := range list {
		if v == h {
			return true
		}
	}
	return false
}

func (w *Watcher) writeEvent(out *os.File, f Finding) {
	w.fileLock.Lock()
	defer w.fileLock.Unlock()

	if err := json.NewEncoder(out).Encode(f); err != nil {
		log.Printf("json encode error: %v", err)
	}
}

func (w *Watcher) eventScore(key string) int {
	w.configLock.RLock()
	s, ok := w.cfg.Heuristics.EventScores[key]
	w.configLock.RUnlock()
	if !ok {
		return 0
	}
	return s
}

func applyRiskOverrides(score int, state *ContractState) int {
	if state.ScoreMultiplier > 0 && state.ScoreMultiplier != 1.0 {
		score = int(float64(score) * state.ScoreMultiplier)
	}
	if state.MaxRiskScore > 0 && score > state.MaxRiskScore {
		score = state.MaxRiskScore
	}
	return score
}

func isEventEnabled(state *ContractState, event string) bool {
	if state.EventOverrides == nil {
		return true
	}
	enabled, ok := state.EventOverrides[event]
	if !ok {
		return true
	}
	return enabled
}

func (w *Watcher) writeStats() {
	w.lock.RLock()
	defer w.lock.RUnlock()

	uptime := time.Since(w.startTime).Round(time.Second)
	log.Printf("stats uptime=%s", uptime)
}

// getCachedCode returns cached bytecode if available and unchanged
func (w *Watcher) getCachedCode(code []byte) ([]byte, bool) {
	codeHash := common.BytesToHash(code)
	w.codeCacheMu.RLock()
	defer w.codeCacheMu.RUnlock()
	if cached, ok := w.codeCache[codeHash]; ok {
		return cached, true
	}
	return code, false
}

// cacheCode stores bytecode in cache, evicting old entries if needed
func (w *Watcher) cacheCode(code []byte) {
	if len(code) == 0 {
		return
	}
	codeHash := common.BytesToHash(code)
	w.codeCacheMu.Lock()
	// Evict oldest if at capacity
	w.configLock.RLock()
	maxCache := w.maxCacheSize
	w.configLock.RUnlock()
	if len(w.codeCache) >= maxCache {
		for k := range w.codeCache {
			delete(w.codeCache, k)
			w.persistDeleteCodeCache(k)
			break
		}
	}
	w.codeCache[codeHash] = code
	w.codeCacheMu.Unlock()
	w.persistCodeCache(codeHash, code)
}

func (w *Watcher) initDB(path string) error {
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: 1 * time.Second})
	if err != nil {
		return err
	}
	w.db = db
	return db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte("deployerHistory"))
		if err != nil {
			return err
		}
		_, err = tx.CreateBucketIfNotExists([]byte("codeCache"))
		return err
	})
}

func (w *Watcher) closeDB() {
	if w.db != nil {
		w.db.Close()
	}
}

func (w *Watcher) persistDeployerHistory(addr common.Address, tms []time.Time) {
	if w.db == nil {
		return
	}
	if err := w.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("deployerHistory"))
		if b == nil {
			return nil
		}
		if len(tms) == 0 {
			return b.Delete(addr.Bytes())
		}
		buf := make([]byte, len(tms)*8)
		for i, tm := range tms {
			binary.BigEndian.PutUint64(buf[i*8:], uint64(tm.UnixNano()))
		}
		return b.Put(addr.Bytes(), buf)
	}); err != nil {
		log.Printf("DB persistDeployerHistory error: %v", err)
	}
}

func (w *Watcher) persistDeleteCodeCache(hash common.Hash) {
	if w.db == nil {
		return
	}
	if err := w.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("codeCache"))
		if b == nil {
			return nil
		}
		return b.Delete(hash.Bytes())
	}); err != nil {
		log.Printf("DB persistDeleteCodeCache error: %v", err)
	}
}

func (w *Watcher) persistCodeCache(hash common.Hash, code []byte) {
	if w.db == nil {
		return
	}
	if err := w.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("codeCache"))
		if b == nil {
			return nil
		}
		return b.Put(hash.Bytes(), code)
	}); err != nil {
		log.Printf("DB persistCodeCache error: %v", err)
	}
}

func (w *Watcher) loadDeployerHistoryFromDB() map[common.Address][]time.Time {
	result := make(map[common.Address][]time.Time)
	if w.db == nil {
		return result
	}
	if err := w.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("deployerHistory"))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			if len(v) == 0 || len(v)%8 != 0 {
				return nil
			}
			addr := common.BytesToAddress(k)
			tms := make([]time.Time, len(v)/8)
			for i := range tms {
				tms[i] = time.Unix(0, int64(binary.BigEndian.Uint64(v[i*8:])))
			}
			result[addr] = tms
			return nil
		})
	}); err != nil {
		log.Printf("DB loadDeployerHistoryFromDB error: %v", err)
	}
	return result
}

func (w *Watcher) loadCodeCacheFromDB() map[common.Hash][]byte {
	result := make(map[common.Hash][]byte)
	if w.db == nil {
		return result
	}
	if err := w.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("codeCache"))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			result[common.BytesToHash(k)] = v
			return nil
		})
	}); err != nil {
		log.Printf("DB loadCodeCacheFromDB error: %v", err)
	}
	return result
}
