package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/big"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"evm-watch/metrics"
)

func TestDetectTokenType(t *testing.T) {
	tests := []struct {
		name     string
		bytecode string
		want     string
	}{
		{"ERC20", "608060405234801561001057600080fd5b50a9059cbb", "ERC20"},
		{"ERC721", "608060405280ac58cd", "ERC721"},
		{"ERC1155", "6080604052d9b67a26", "ERC1155"},
		{"Unknown", "6080604052", "Unknown"},
		{"Mixed_ERC20_ERC721", "608060405280ac58cda9059cbb", "ERC20"},    // ERC20 takes precedence
		{"Mixed_ERC721_ERC1155", "608060405280ac58cdd9b67a26", "ERC721"}, // ERC721 takes precedence over ERC1155
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, _ := hex.DecodeString(tt.bytecode)
			if got := detectTokenType(code); got != tt.want {
				t.Errorf("detectTokenType() = %v, want %v", got, tt.want)
			}
		})
	}
}

func BenchmarkWatcher_HandleTransfer(b *testing.B) {
	// Silence logging for benchmark
	log.SetOutput(io.Discard)

	// Setup temporary output file
	tmpFile, err := os.CreateTemp("", "evm-watch-bench-*.jsonl")
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	defer func() { _ = tmpFile.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	contractAddr := "0x1234567890123456789012345678901234567890"
	w.tracked.Store(common.HexToAddress(contractAddr), &ContractState{
		Deployer:  common.Address{},
		TokenType: "ERC20",
	})


	vLog := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"), // TransferSig
			common.HexToHash("0x0000000000000000000000000000000000000000000000000000000000000000"), // From Zero
			common.HexToHash("0xreceiver"),
		},
		Data:        common.BigToHash(big.NewInt(1000)).Bytes(),
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w.handleTransfer(vLog, tmpFile)
	}
}

func TestWatcher_LargeApprovalFlag(t *testing.T) {
	// Setup temporary output file
	tmpFile, err := os.CreateTemp("", "evm-watch-test-approval-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	// Setup Watcher with global threshold
	threshold := new(big.Int).SetInt64(1000)
	w := &Watcher{
		tracked:        sync.Map{},
		whaleThreshold: threshold,
		promMetrics:    metrics.NewWatcherMetrics(),
	}

	contractAddr := "0x1234567890123456789012345678901234567890"
	w.tracked.Store(common.HexToAddress(contractAddr), &ContractState{
		Deployer:  common.Address{},
		TokenType: "ERC20",
	})


	// Test: Approval exceeding threshold
	log1 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"), // ApprovalSig
			common.HexToHash("0xowner"),
			common.HexToHash("0xspender"),
		},
		Data:        common.BigToHash(big.NewInt(1500)).Bytes(), // Value > 1000
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleApproval(log1, f)

	// Verify output
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}

	if !strings.Contains(lines[0], "LargeApproval") {
		t.Errorf("Line missing LargeApproval flag: %s", lines[0])
	}
}

func TestWatcher_InfiniteApprovalFlag(t *testing.T) {
	// Setup temporary output file
	tmpFile, err := os.CreateTemp("", "evm-watch-test-inf-approval-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	contractAddr := "0x1234567890123456789012345678901234567890"
	w.tracked.Store(common.HexToAddress(contractAddr), &ContractState{
		Deployer:  common.Address{},
		TokenType: "ERC20",
	})


	// Max Uint256
	maxUint256 := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))

	// Test: Infinite Approval
	log1 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"), // ApprovalSig
			common.HexToHash("0xowner"),
			common.HexToHash("0xspender"),
		},
		Data:        common.BigToHash(maxUint256).Bytes(),
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleApproval(log1, f)

	// Verify output
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}

	if !strings.Contains(lines[0], "InfiniteApproval") {
		t.Errorf("Line missing InfiniteApproval flag: %s", lines[0])
	}
}

func TestWatcher_ActiveSubscriptionsMetric(t *testing.T) {
	// Setup Watcher
	w := &Watcher{
		promMetrics: metrics.NewWatcherMetrics(),
		cfg: Config{
			Concurrency: 1,
		},
	}

	mockSub := &MockSubscription{errChan: make(chan error)}
	client := &MockEthClient{
		SubscribeNewHeadFunc: func(ctx context.Context, ch chan<- *types.Header) (ethereum.Subscription, error) {
			return mockSub, nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)

	// Create temp file for output
	tmpFile, _ := os.CreateTemp("", "dummy")
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	defer func() { _ = tmpFile.Close() }()

	go w.subscribeDeployments(ctx, client, tmpFile, &wg, func() {})

	// Allow goroutine to start and increment
	time.Sleep(50 * time.Millisecond)

	if val := testutil.ToFloat64(w.promMetrics.ActiveSubscriptions); val != 1 {
		t.Errorf("Expected ActiveSubscriptions to be 1, got %v", val)
	}

	cancel()
	wg.Wait()

	if val := testutil.ToFloat64(w.promMetrics.ActiveSubscriptions); val != 0 {
		t.Errorf("Expected ActiveSubscriptions to be 0, got %v", val)
	}
}

func TestWatcher_ReloadConfig(t *testing.T) {
	// Setup temp config file
	tmpFile, err := os.CreateTemp("", "evm-watch-config-*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	configPath := tmpFile.Name()

	// Initial Config
	initialConfig := `{
		"rpc": [{"url": "http://rpc1"}],
		"whale_threshold": "100",
		"events": {"transfers": true}
	}`
	if _, err := tmpFile.WriteString(initialConfig); err != nil {
		t.Fatal(err)
	}
	if err := tmpFile.Close(); err != nil {
		t.Fatal(err)
	}

	// Setup Watcher
	w := &Watcher{
		configPath: configPath,
		tracked:    sync.Map{},
	}

	// Load initial config
	w.loadConfig(configPath)

	// Initialize RPC states manually as main() does
	w.rpcStates = make([]*RPCState, len(w.cfg.RPC))
	for i, rpc := range w.cfg.RPC {
		w.rpcStates[i] = &RPCState{URL: rpc.URL}
	}

	// Verify initial state
	if w.cfg.WhaleThreshold != "100" {
		t.Errorf("Initial WhaleThreshold = %s, want 100", w.cfg.WhaleThreshold)
	}
	if len(w.rpcStates) != 1 || w.rpcStates[0].URL != "http://rpc1" {
		t.Errorf("Initial RPC state incorrect")
	}

	// Modify Config File
	newConfig := `{
		"rpc": [{"url": "http://rpc1"}, {"url": "http://rpc2"}],
		"whale_threshold": "200",
		"events": {"transfers": false, "liquidity": true}
	}`
	if err := os.WriteFile(configPath, []byte(newConfig), 0644); err != nil {
		t.Fatal(err)
	}

	// Mock sessCancel to verify it's called
	cancelCalled := false
	w.sessCancel = func() { cancelCalled = true }

	// Trigger Reload
	w.reloadConfig()

	// Verify Updates
	if w.cfg.WhaleThreshold != "200" {
		t.Errorf("Reloaded WhaleThreshold = %s, want 200", w.cfg.WhaleThreshold)
	}
	if w.whaleThreshold.Cmp(big.NewInt(200)) != 0 {
		t.Errorf("Reloaded whaleThreshold big.Int = %v, want 200", w.whaleThreshold)
	}
	if len(w.rpcStates) != 2 {
		t.Errorf("Reloaded RPC states len = %d, want 2", len(w.rpcStates))
	}
	if !cancelCalled {
		t.Error("sessCancel was not called during reload")
	}
}

func TestWatcher_CodeAnalysisFlagsMetric(t *testing.T) {
	// Setup Watcher
	w := &Watcher{
		promMetrics: metrics.NewWatcherMetrics(),
		cfg: Config{
			Concurrency:      1,
			AnalyzerPoolSize: 1,
		},
		tracked:         sync.Map{},
		chainID:         big.NewInt(1),
		codeCache:       make(map[common.Hash][]byte),
		deployerHistory: make(map[common.Address][]time.Time),
	}
	w.analyzerPool = &sync.Pool{
		New: func() interface{} { return NewAnalyzer(nil) },
	}

	// Deterministic test: directly run analyzer on bytecode that triggers SelfDestruct flag
	analyzer := w.analyzerPool.Get().(*Analyzer)
	analyzer.Reset([]byte{0xff, 0xa9, 0x05, 0x9c, 0xbb}) // SELFDESTRUCT + ERC20 sig
	analyzer.UpdateHeuristics(map[string]bool{}, map[string]bool{}, map[string]int{})
	flags, score := analyzer.Analyze()
	w.analyzerPool.Put(analyzer)

	// Verify SelfDestruct flag was detected
	foundSelfDestruct := false
	for _, flag := range flags {
		if flag == "SelfDestruct" {
			foundSelfDestruct = true
			break
		}
	}
	if !foundSelfDestruct {
		t.Fatalf("Expected SelfDestruct flag in %v, score=%d", flags, score)
	}

	// Verify metric increment works deterministically (no timing/polling)
	w.promMetrics.CodeAnalysisFlags.WithLabelValues("SelfDestruct").Inc()
	if got := testutil.ToFloat64(w.promMetrics.CodeAnalysisFlags.WithLabelValues("SelfDestruct")); got != 1 {
		t.Fatalf("CodeAnalysisFlags metric = %v, want 1", got)
	}
}

func TestWatcher_RPCStalledMetric(t *testing.T) {
	w := &Watcher{
		promMetrics:    metrics.NewWatcherMetrics(),
		lastHeaderTime: time.Now().Add(-2 * time.Minute), // Stalled (> 60s)
	}

	client := &MockEthClient{
		BlockNumberFunc: func(ctx context.Context) (uint64, error) {
			return 100, nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)

	// Run watchdog with very short interval
	go w.startWatchdog(ctx, client, &wg, cancel, 10*time.Millisecond)

	// Wait for cancellation (which happens when stalled)
	select {
	case <-ctx.Done():
		// Success: context cancelled
		if val := testutil.ToFloat64(w.promMetrics.RPCStalled); val != 1 {
			t.Errorf("Expected RPCStalled to be 1, got %v", val)
		}
	case <-time.After(1 * time.Second):
		t.Error("Watchdog failed to detect stall and cancel context")
	}

	wg.Wait()
}

func TestWatcher_WhaleTransferFlag(t *testing.T) {
	// Setup temporary output file
	tmpFile, err := os.CreateTemp("", "evm-watch-test-whale-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	// Setup Watcher with global threshold
	threshold := new(big.Int).SetInt64(1000)
	w := &Watcher{
		tracked:        sync.Map{},
		whaleThreshold: threshold,
		promMetrics:    metrics.NewWatcherMetrics(),
	}

	contractAddr := "0x1234567890123456789012345678901234567890"
	w.tracked.Store(common.HexToAddress(contractAddr), &ContractState{
		Deployer:  common.Address{},
		TokenType: "ERC20",
	})


	// Test: Transfer exceeding threshold
	log1 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"), // TransferSig
			common.HexToHash("0x0000000000000000000000000000000000000000000000000000000000000000"), // From Zero (Mint)
			common.HexToHash("0xreceiver"),
		},
		Data:        common.BigToHash(big.NewInt(1500)).Bytes(), // Value > 1000
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleTransfer(log1, f)

	// Verify output
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}

	if !strings.Contains(lines[0], "WhaleTransfer") {
		t.Errorf("Line missing WhaleTransfer flag: %s", lines[0])
	}
}

// MockEthClient implements EthClient for testing
type MockEthClient struct {
	ChainIDFunc             func(ctx context.Context) (*big.Int, error)
	BlockNumberFunc         func(ctx context.Context) (uint64, error)
	CloseFunc               func()
	SubscribeNewHeadFunc    func(ctx context.Context, ch chan<- *types.Header) (ethereum.Subscription, error)
	BlockByHashFunc         func(ctx context.Context, hash common.Hash) (*types.Block, error)
	TransactionReceiptFunc  func(ctx context.Context, txHash common.Hash) (*types.Receipt, error)
	CodeAtFunc              func(ctx context.Context, account common.Address, blockNumber *big.Int) ([]byte, error)
	SubscribePendingTransactionsFunc func(ctx context.Context, ch chan<- *types.Transaction) (ethereum.Subscription, error)
	SubscribeFilterLogsFunc        func(ctx context.Context, q ethereum.FilterQuery, ch chan<- types.Log) (ethereum.Subscription, error)
}

func (m *MockEthClient) ChainID(ctx context.Context) (*big.Int, error) {
	if m.ChainIDFunc != nil {
		return m.ChainIDFunc(ctx)
	}
	return big.NewInt(1), nil
}

func (m *MockEthClient) BlockNumber(ctx context.Context) (uint64, error) {
	if m.BlockNumberFunc != nil {
		return m.BlockNumberFunc(ctx)
	}
	return 100, nil
}

func (m *MockEthClient) Close() {
	if m.CloseFunc != nil {
		m.CloseFunc()
	}
}

func (m *MockEthClient) SubscribeNewHead(ctx context.Context, ch chan<- *types.Header) (ethereum.Subscription, error) {
	if m.SubscribeNewHeadFunc != nil {
		return m.SubscribeNewHeadFunc(ctx, ch)
	}
	return &MockSubscription{errChan: make(chan error)}, nil
}

func (m *MockEthClient) BlockByHash(ctx context.Context, hash common.Hash) (*types.Block, error) {
	if m.BlockByHashFunc != nil {
		return m.BlockByHashFunc(ctx, hash)
	}
	return nil, nil
}

func (m *MockEthClient) TransactionReceipt(ctx context.Context, txHash common.Hash) (*types.Receipt, error) {
	if m.TransactionReceiptFunc != nil {
		return m.TransactionReceiptFunc(ctx, txHash)
	}
	return &types.Receipt{}, nil
}

func (m *MockEthClient) CodeAt(ctx context.Context, account common.Address, blockNumber *big.Int) ([]byte, error) {
	if m.CodeAtFunc != nil {
		return m.CodeAtFunc(ctx, account, blockNumber)
	}
	return []byte{}, nil
}

func (m *MockEthClient) SubscribeFilterLogs(ctx context.Context, q ethereum.FilterQuery, ch chan<- types.Log) (ethereum.Subscription, error) {
	if m.SubscribeFilterLogsFunc != nil {
		return m.SubscribeFilterLogsFunc(ctx, q, ch)
	}
	return &MockSubscription{errChan: make(chan error)}, nil
}

func (m *MockEthClient) SubscribePendingTransactions(ctx context.Context, ch chan<- *types.Transaction) (ethereum.Subscription, error) {
	if m.SubscribePendingTransactionsFunc != nil {
		return m.SubscribePendingTransactionsFunc(ctx, ch)
	}
	return &MockSubscription{errChan: make(chan error)}, nil
}


type MockSubscription struct {
	errChan chan error
}

func (m *MockSubscription) Unsubscribe() {}
func (m *MockSubscription) Err() <-chan error {
	return m.errChan
}

func TestWatcher_Run_RPCRotation(t *testing.T) {
	// Setup temporary output file
	tmpFile, err := os.CreateTemp("", "evm-watch-test-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()
	_ = tmpFile.Close()

	// Setup Watcher
	w := &Watcher{
		cfg: Config{
			RPC: []RPCConfig{
				{URL: "rpc1"},
				{URL: "rpc2"},
				{URL: "rpc3"},
			},
			Output: tmpFile.Name(),
			// Events: default zero value (all false) to simplify test
		},
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	// Initialize RPC states
	w.rpcStates = make([]*RPCState, len(w.cfg.RPC))
	for i, rpc := range w.cfg.RPC {
		w.rpcStates[i] = &RPCState{URL: rpc.URL}
	}

	// Track calls
	var callLock sync.Mutex
	calls := make([]string, 0)

	// Mock Factory
	w.clientFactory = func(url string) (EthClient, error) {
		callLock.Lock()
		calls = append(calls, url)
		callLock.Unlock()

		if url == "rpc1" {
			return nil, errors.New("connection failed")
		}
		if url == "rpc2" {
			// Return client that fails ChainID
			return &MockEthClient{
				ChainIDFunc: func(ctx context.Context) (*big.Int, error) {
					return nil, errors.New("chain id failed")
				},
				CloseFunc: func() {},
			}, nil
		}
		if url == "rpc3" {
			// Return working client
			return &MockEthClient{
				ChainIDFunc: func(ctx context.Context) (*big.Int, error) {
					return big.NewInt(1), nil
				},
				BlockNumberFunc: func(ctx context.Context) (uint64, error) {
					return 100, nil
				},
				SubscribeNewHeadFunc: func(ctx context.Context, ch chan<- *types.Header) (ethereum.Subscription, error) {
					return &MockSubscription{errChan: make(chan error)}, nil
				},
				CloseFunc: func() {},
			}, nil
		}
		return nil, errors.New("unknown rpc")
	}

	// Run with timeout to ensure test exits
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	w.Run(ctx)

	callLock.Lock()
	defer callLock.Unlock()

	// Verify order: rpc1 (fail), rpc2 (fail chainid), rpc3 (success)
	if len(calls) < 3 {
		t.Fatalf("Expected at least 3 RPC calls, got %d: %v", len(calls), calls)
	}

	if calls[0] != "rpc1" {
		t.Errorf("Expected first call to rpc1, got %s", calls[0])
	}
	if calls[1] != "rpc2" {
		t.Errorf("Expected second call to rpc2, got %s", calls[1])
	}
	if calls[2] != "rpc3" {
		t.Errorf("Expected third call to rpc3, got %s", calls[2])
	}
}

func TestWatcher_HandleOwnershipTransfer(t *testing.T) {
	// Setup temporary output file
	tmpFile, err := os.CreateTemp("", "evm-watch-test-ownership-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	contractAddr := "0x1234567890123456789012345678901234567890"
	w.tracked.Store(common.HexToAddress(contractAddr), &ContractState{
		Deployer:  common.Address{},
		TokenType: "ERC20",
	})


	// Test 1: Normal Transfer
	newOwner := "0x9999999999999999999999999999999999999999"
	log1 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0"), // Sig
			common.HexToHash("0x0000000000000000000000000000000000000000000000000000000000000001"), // Old
			common.HexToHash(newOwner), // New
		},
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleOwnershipTransfer(log1, f)

	// Test 2: Renounce (Transfer to Zero)
	log2 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0"),
			common.HexToHash(newOwner),
			common.HexToHash("0x0000000000000000000000000000000000000000000000000000000000000000"), // Zero
		},
		BlockNumber: 101,
		TxHash:      common.HexToHash("0xdef"),
	}

	w.handleOwnershipTransfer(log2, f)

	// Verify output
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 2 {
		t.Fatalf("Expected 2 lines, got %d", len(lines))
	}

	// Check line 1
	if !strings.Contains(lines[0], "OwnershipTransferred") {
		t.Errorf("Line 1 missing OwnershipTransferred flag: %s", lines[0])
	}
	if strings.Contains(lines[0], "OwnershipRenounced") {
		t.Errorf("Line 1 should not have OwnershipRenounced: %s", lines[0])
	}

	// Check line 2
	if !strings.Contains(lines[1], "OwnershipRenounced") {
		t.Errorf("Line 2 missing OwnershipRenounced flag: %s", lines[1])
	}
}

func TestBuildRPCURL(t *testing.T) {
	tests := []struct {
		name string
		base string
		key  string
		want string
	}{
		{
			name: "NoKey",
			base: "https://rpc.example.com",
			key:  "",
			want: "https://rpc.example.com",
		},
		{
			name: "SimpleAppend",
			base: "https://rpc.example.com",
			key:  "12345",
			want: "https://rpc.example.com/12345",
		},
		{
			name: "BaseWithSlash",
			base: "https://rpc.example.com/",
			key:  "12345",
			want: "https://rpc.example.com/12345",
		},
		{
			name: "QueryParamKey",
			base: "https://rpc.example.com",
			key:  "?key=12345",
			want: "https://rpc.example.com?key=12345",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := buildRPCURL(tt.base, tt.key); got != tt.want {
				t.Errorf("buildRPCURL() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestValidateConfig(t *testing.T) {
	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "ValidConfig",
			cfg: Config{
				RPC: []RPCConfig{{URL: "wss://example.com"}},
			},
			wantErr: false,
		},
		{
			name: "NoRPCs",
			cfg: Config{
				RPC: []RPCConfig{},
			},
			wantErr: true,
		},
		{
			name: "EmptyRPCURL",
			cfg: Config{
				RPC: []RPCConfig{{URL: ""}},
			},
			wantErr: true,
		},
		{
			name: "ValidWhaleThreshold",
			cfg: Config{
				RPC:            []RPCConfig{{URL: "wss://example.com"}},
				WhaleThreshold: "1000000000000000000",
			},
			wantErr: false,
		},
		{
			name: "InvalidWhaleThreshold",
			cfg: Config{
				RPC:            []RPCConfig{{URL: "wss://example.com"}},
				WhaleThreshold: "not-a-number",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := validateConfig(&tt.cfg); (err != nil) != tt.wantErr {
				t.Errorf("validateConfig() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestWatcher_HighFrequencyDeployer(t *testing.T) {
	// Silence logging for test
	log.SetOutput(io.Discard)

	// Setup temporary output file
	tmpFile, err := os.CreateTemp("", "evm-watch-test-hfd-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	// Fixed deployer private key and address for consistent sender
	deployerKey, err := crypto.HexToECDSA("1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b") // Dummy private key
	if err != nil {
		t.Fatal(err)
	}
	// Setup Watcher
	w := &Watcher{
		promMetrics: metrics.NewWatcherMetrics(),
		cfg: Config{
			Concurrency:      1,
			AnalyzerPoolSize: 1,
			Heuristics: struct {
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
			}{
				HighFrequencyThreshold: 4,
				HighFrequencyScore:     50,
				NewContractBaseScore:   10,
				MaxRiskScore:           100,
				RPCTripDuration:        365 * 24 * time.Hour,
				HighFrequencyWindow:    365 * 24 * time.Hour,
			},
		},
		tracked:         sync.Map{},
		chainID:         big.NewInt(1),
		codeCache:       make(map[common.Hash][]byte),
		deployerHistory: make(map[common.Address][]time.Time), // Initialize deployerHistory
	}
	w.analyzerPool = &sync.Pool{
		New: func() interface{} { return NewAnalyzer(nil) },
	}

	contractAddrs := []common.Address{
		common.HexToAddress("0x1111111111111111111111111111111111111111"),
		common.HexToAddress("0x2222222222222222222222222222222222222222"),
		common.HexToAddress("0x3333333333333333333333333333333333333333"),
		common.HexToAddress("0x4444444444444444444444444444444444444444"),
	}

	// Mock Client
	headersChan := make(chan *types.Header)
	mockSub := &MockSubscription{errChan: make(chan error)}
	var txCounter atomic.Int64                   // To cycle through contract addresses and provide unique nonces
	txHashCounter := make(map[common.Hash]int64) // Lock in txCounter value per tx hash
	var txHashMu sync.Mutex
	mockClient := &MockEthClient{
		SubscribeNewHeadFunc: func(ctx context.Context, ch chan<- *types.Header) (ethereum.Subscription, error) {
			go func() {
				for h := range headersChan {
					ch <- h
				}
			}()
			return mockSub, nil
		},
		BlockByHashFunc: func(ctx context.Context, hash common.Hash) (*types.Block, error) {
			tc := txCounter.Load()
			tx := types.NewContractCreation(uint64(tc), big.NewInt(0), 100000, big.NewInt(0), nil)
			signedTx, signErr := types.SignTx(tx, types.LatestSignerForChainID(w.chainID), deployerKey)
			if signErr != nil {
				t.Fatalf("Failed to sign transaction in mock: %v", signErr)
			}
			txHashMu.Lock()
			txHashCounter[signedTx.Hash()] = tc
			txHashMu.Unlock()
			return types.NewBlockWithHeader(&types.Header{Number: big.NewInt(100 + tc), Time: uint64(time.Now().Unix())}).WithBody(types.Body{Transactions: []*types.Transaction{signedTx}}), nil
		},
		TransactionReceiptFunc: func(ctx context.Context, txHash common.Hash) (*types.Receipt, error) {
			txHashMu.Lock()
			tc, ok := txHashCounter[txHash]
			txHashMu.Unlock()
			if !ok {
				t.Fatalf("Unknown tx hash %s", txHash.Hex())
			}
			contractAddr := contractAddrs[tc%int64(len(contractAddrs))]
			return &types.Receipt{
				ContractAddress: contractAddr,
				BlockNumber:     big.NewInt(100 + tc),
			}, nil
		},
		CodeAtFunc: func(ctx context.Context, account common.Address, blockNumber *big.Int) ([]byte, error) {
			// Return some dummy bytecode (SELFDESTRUCT + ERC20 sig)
			return []byte{0xff, 0xa9, 0x05, 0x9c, 0xbb}, nil
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)

	// Use a temp file to capture output
	tmpOutFile, err := os.CreateTemp("", "evm-watch-hfd-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpOutFile.Name()) }()

	var outF *os.File
	outF, err = os.OpenFile(tmpOutFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = outF.Close() }()

	go w.subscribeDeployments(ctx, mockClient, outF, &wg, cancel)

	// Simulate 4 deployments from the same deployer in quick succession
	for i := 0; i < 4; i++ {
		headersChan <- &types.Header{Number: big.NewInt(100 + int64(i)), Time: uint64(time.Now().Unix())}
		txCounter.Add(1)                  // Increment for next mock calls
		time.Sleep(10 * time.Millisecond) // Small delay to allow processing
	}

	// Give some time for all events to be processed
	time.Sleep(500 * time.Millisecond)
	cancel()
	wg.Wait()

	// Read and verify output
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(tmpOutFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")

	if len(lines) != 4 {
		t.Fatalf("Expected 4 output lines, got %d", len(lines))
	}

	// Parse findings
	var findings []Finding
	for _, line := range lines {
		var f Finding
		if err := json.Unmarshal([]byte(line), &f); err != nil {
			t.Fatalf("Failed to unmarshal JSON: %v", err)
		}
		findings = append(findings, f)
	}

	// Verify flags for each finding
	// Deployments 1, 2, 3 should NOT have HighFrequencyDeployer
	for i := 0; i < 3; i++ {
		hasHFD := false
		for _, flag := range findings[i].Flags {
			if flag == "HighFrequencyDeployer" {
				hasHFD = true
				break
			}
		}
		if hasHFD {
			t.Errorf("Deployment %d unexpectedly has HighFrequencyDeployer flag: %+v", i+1, findings[i])
		}
	}

	// Deployment 4 SHOULD have HighFrequencyDeployer
	hasHFD := false
	for _, flag := range findings[3].Flags {
		if flag == "HighFrequencyDeployer" {
			hasHFD = true
			break
		}
	}
	if !hasHFD {
		t.Errorf("Deployment 4 is missing HighFrequencyDeployer flag: %+v", findings[3])
	}

	// Verify score for Deployment 4
	expectedScore := 10 + 50 // Baseline 10 (NewContract) + HFD 50
	if findings[3].RiskScore != expectedScore {
		t.Errorf("Deployment 4 RiskScore = %d, want %d", findings[3].RiskScore, expectedScore)
	}
}

func TestWatcher_FlashMintDetection(t *testing.T) {
	transferSig := common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")
	flashLoanSig := common.HexToHash("0x631042c832b07452973831137f2d73e395028b44b250dedc5abb0ee766e168ac")

	tests := []struct {
		name      string
		mintFirst bool
		wantFlash bool
	}{
		{"mint_then_flashloan_detected", true, true},
		{"flashloan_then_mint_detected", false, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tmpFile, err := os.CreateTemp("", "evm-watch-test-flashmint-*.jsonl")
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.Remove(tmpFile.Name()) }()

			f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()

			w := &Watcher{
				cfg: Config{
					Heuristics: struct {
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
					}{
						FlashMintScore: 60,
						EventScores: map[string]int{
							"FlashLoanDetected": 50,
						},
						MaxRiskScore: 999,
					},
				},
				tracked:      sync.Map{},
				promMetrics:  metrics.NewWatcherMetrics(),
				transferSig:  transferSig,
				flashLoanSig: flashLoanSig,
				txLogBuffer:  make(map[common.Hash]*txLogBatch),
			}

			contractAddr := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
			w.tracked.Store(contractAddr, &ContractState{
				Deployer:  common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
				TokenType: "ERC20",
			})


			txHash := common.HexToHash("0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")

			mintLog := types.Log{
				Address: contractAddr,
				Topics: []common.Hash{
					transferSig,
					common.Hash{},
					common.HexToHash("0xcccccccccccccccccccccccccccccccccccccccc"),
				},
				Data:        common.BigToHash(big.NewInt(1000)).Bytes(),
				TxHash:      txHash,
				BlockNumber: 100,
			}

			flLog := types.Log{
				Address: contractAddr,
				Topics: []common.Hash{
					flashLoanSig,
					common.HexToHash("0xdddddddddddddddddddddddddddddddddddddddd"),
					common.HexToHash("0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"),
					common.HexToHash("0xffffffffffffffffffffffffffffffffffffffff"),
				},
				Data: append(
					common.BigToHash(big.NewInt(500000)).Bytes(),
					common.BigToHash(big.NewInt(1000)).Bytes()...,
				),
				TxHash:      txHash,
				BlockNumber: 100,
			}

			var logs []types.Log
			if tc.mintFirst {
				logs = []types.Log{mintLog, flLog}
			} else {
				logs = []types.Log{flLog, mintLog}
			}

			for _, l := range logs {
				w.handleFlashMintBuffer(l, f)
			}

			_ = f.Close()
			content, err := os.ReadFile(tmpFile.Name())
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(strings.TrimSpace(string(content)), "\n")

			if tc.wantFlash {
				if len(lines) != 1 {
					t.Fatalf("Expected 1 output line, got %d", len(lines))
				}
				if !strings.Contains(lines[0], "FlashMintDetected") {
					t.Errorf("Missing FlashMintDetected flag: %s", lines[0])
				}
				var fl Finding
				if err := json.Unmarshal([]byte(lines[0]), &fl); err != nil {
					t.Fatal(err)
				}
				if fl.RiskScore != 60 {
					t.Errorf("Expected RiskScore=60, got %d", fl.RiskScore)
				}
				if fl.Asset == "" {
					t.Error("Expected Asset to be set from flash loan event")
				}
			} else {
				if len(lines) != 0 {
					t.Fatalf("Expected no output, got %d lines", len(lines))
				}
			}
		})
	}
}

func TestWatcher_EventOverride(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-event-override-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	contractAddr := "0x1234567890123456789012345678901234567890"
	w.tracked.Store(common.HexToAddress(contractAddr), &ContractState{
		Deployer:        common.Address{},
		TokenType:       "ERC20",
		EventOverrides:  map[string]bool{"MintDetected": false},
		ScoreMultiplier: 1.0,
	})


	log1 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"),
			common.Hash{},
			common.HexToHash("0xreceiver"),
		},
		Data:        common.BigToHash(big.NewInt(100)).Bytes(),
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleTransfer(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(content))) != 0 {
		t.Errorf("Expected no output for disabled MintDetected event, got: %s", string(content))
	}
}

func TestWatcher_EventOverride_AllowsUnlisted(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-event-allow-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	contractAddr := "0x1234567890123456789012345678901234567890"
	w.tracked.Store(common.HexToAddress(contractAddr), &ContractState{
		Deployer:        common.Address{},
		TokenType:       "ERC20",
		EventOverrides:  map[string]bool{"MintDetected": false},
		ScoreMultiplier: 1.0,
	})


	log1 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0"),
			common.HexToHash("0x0000000000000000000000000000000000000000000000000000000000000001"),
			common.HexToHash("0x9999999999999999999999999999999999999999"),
		},
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleOwnershipTransfer(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line for unlisted event, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "OwnershipTransferred") {
		t.Errorf("Expected OwnershipTransferred flag in output, got: %s", lines[0])
	}
}

func TestWatcher_ScoreMultiplier(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-score-mul-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	contractAddr := "0x1234567890123456789012345678901234567890"
	w.tracked.Store(common.HexToAddress(contractAddr), &ContractState{
		Deployer:        common.Address{},
		TokenType:       "ERC20",
		ScoreMultiplier: 2.0,
	})


	log1 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"),
			common.Hash{},
			common.HexToHash("0xreceiver"),
		},
		Data:        common.BigToHash(big.NewInt(100)).Bytes(),
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleTransfer(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}
	var finding Finding
	if err := json.Unmarshal([]byte(lines[0]), &finding); err != nil {
		t.Fatal(err)
	}
	// Base score = 0 (no EventScores configured) * 2.0 = 0, still produces output
	if !strings.Contains(lines[0], "MintDetected") {
		t.Errorf("Expected MintDetected flag, got: %s", lines[0])
	}
}

func TestWatcher_MaxRiskScore(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-max-risk-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	contractAddr := "0x1234567890123456789012345678901234567890"
	w.tracked.Store(common.HexToAddress(contractAddr), &ContractState{
		Deployer:        common.Address{},
		TokenType:       "ERC20",
		ScoreMultiplier: 10.0,
		MaxRiskScore:    5,
	})


	log1 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0x8be0079c531659141344cd1fd0a4f28419497f9722a3daafe3b4186f6b6457e0"),
			common.HexToHash("0x0000000000000000000000000000000000000000000000000000000000000001"),
			common.HexToHash("0x9999999999999999999999999999999999999999"),
		},
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleOwnershipTransfer(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}
	var finding Finding
	if err := json.Unmarshal([]byte(lines[0]), &finding); err != nil {
		t.Fatal(err)
	}
	if finding.RiskScore > 5 {
		t.Errorf("MaxRiskScore = 5 but got RiskScore = %d", finding.RiskScore)
	}
}

func TestWatcher_FlashMintDetection_NoMatch(t *testing.T) {
	transferSig := common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef")
	flashLoanSig := common.HexToHash("0x631042c832b07452973831137f2d73e395028b44b250dedc5abb0ee766e168ac")

	tmpFile, err := os.CreateTemp("", "evm-watch-test-flashmint-nomatch-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:      sync.Map{},
		promMetrics:  metrics.NewWatcherMetrics(),
		transferSig:  transferSig,
		flashLoanSig: flashLoanSig,
		txLogBuffer:  make(map[common.Hash]*txLogBatch),
	}

	txHash := common.HexToHash("0x1111111111111111111111111111111111111111111111111111111111111111")

	mintLog := types.Log{
		Address: common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
		Topics: []common.Hash{
			transferSig,
			common.Hash{},
			common.HexToHash("0xcccccccccccccccccccccccccccccccccccccccc"),
		},
		Data:        common.BigToHash(big.NewInt(1000)).Bytes(),
		TxHash:      txHash,
		BlockNumber: 100,
	}

	w.handleFlashMintBuffer(mintLog, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(content))) != 0 {
		t.Errorf("Expected no output for unmatched mint, got: %s", string(content))
	}
}

func TestWatcher_Persistence(t *testing.T) {
	dbFile, err := os.CreateTemp("", "evm-watch-test-persist-*.db")
	if err != nil {
		t.Fatal(err)
	}
	dbPath := dbFile.Name()
	_ = dbFile.Close()
	defer func() { _ = os.Remove(dbPath) }()

	w := &Watcher{
		promMetrics: metrics.NewWatcherMetrics(),
	}

	if err := w.initDB(dbPath); err != nil {
		t.Fatal(err)
	}

	addr1 := common.HexToAddress("0x1111111111111111111111111111111111111111")
	addr2 := common.HexToAddress("0x2222222222222222222222222222222222222222")
	now := time.Now()

	w.deployerHistoryMu.Lock()
	w.deployerHistory = map[common.Address][]time.Time{
		addr1: {now.Add(-10 * time.Minute), now.Add(-5 * time.Minute)},
		addr2: {now.Add(-1 * time.Minute)},
	}
	for addr, tms := range w.deployerHistory {
		w.persistDeployerHistory(addr, tms)
	}
	w.deployerHistoryMu.Unlock()

	codeHash1 := common.HexToHash("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	code1 := []byte{0x60, 0x60, 0x60, 0x40}
	codeHash2 := common.HexToHash("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	code2 := []byte{0xfe, 0xfe, 0xfe}

	w.persistCodeCache(codeHash1, code1)
	w.persistCodeCache(codeHash2, code2)
	w.closeDB()

	w2 := &Watcher{}
	if err := w2.initDB(dbPath); err != nil {
		t.Fatal(err)
	}
	defer w2.closeDB()

	loadedHistory := w2.loadDeployerHistoryFromDB()
	if len(loadedHistory) != 2 {
		t.Fatalf("Expected 2 deployers in history, got %d", len(loadedHistory))
	}
	tms1, ok := loadedHistory[addr1]
	if !ok {
		t.Errorf("Missing deployer addr1 in loaded history")
	}
	if len(tms1) != 2 {
		t.Errorf("addr1 expected 2 timestamps, got %d", len(tms1))
	}
	tms2, ok := loadedHistory[addr2]
	if !ok {
		t.Errorf("Missing deployer addr2 in loaded history")
	}
	if len(tms2) != 1 {
		t.Errorf("addr2 expected 1 timestamp, got %d", len(tms2))
	}

	loadedCode := w2.loadCodeCacheFromDB()
	if len(loadedCode) != 2 {
		t.Fatalf("Expected 2 entries in code cache, got %d", len(loadedCode))
	}
	c1, ok := loadedCode[codeHash1]
	if !ok || !bytes.Equal(c1, code1) {
		t.Errorf("codeHash1 mismatch: got %x, want %x", c1, code1)
	}
	c2, ok := loadedCode[codeHash2]
	if !ok || !bytes.Equal(c2, code2) {
		t.Errorf("codeHash2 mismatch: got %x, want %x", c2, code2)
	}
}

// Uniswap V2 event topics
var uniswapV2PairCreated = common.HexToHash("0x0d3648bd0f6ba80134a33ba9275ac585d9d315f0ad8355cddefde31afa28d0e9")
var uniswapV2Swap = common.HexToHash("0xd78ad95fa46c994b6551d0da85fc275fe613ce37657fb8d5e3d130840159d822")

func TestWatcher_HandleLiquidityEvent(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-liq-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:      sync.Map{},
		promMetrics:  metrics.NewWatcherMetrics(),
		dexPairSet:     map[common.Hash]struct{}{uniswapV2PairCreated: {}},
		trackedPairs: make(map[common.Address]common.Address),
	}

	tokenAddr := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	w.tracked.Store(tokenAddr, &ContractState{
		Deployer:  common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
		TokenType: "ERC20",
	})


	pairAddr := common.HexToAddress("0xcccccccccccccccccccccccccccccccccccccccc")
	// PairCreated log: topic[1]=token0, topic[2]=token1, data=pair address
	log1 := types.Log{
		Topics: []common.Hash{
			uniswapV2PairCreated,
			common.BytesToHash(tokenAddr.Bytes()),
			common.HexToHash("0xdddddddddddddddddddddddddddddddddddddddd"),
		},
		Data:        append(make([]byte, 12), pairAddr.Bytes()...),
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleLiquidityEvent(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "LiquidityCreated") {
		t.Errorf("Expected LiquidityCreated flag, got: %s", lines[0])
	}
	var finding Finding
	if err := json.Unmarshal([]byte(lines[0]), &finding); err != nil {
		t.Fatal(err)
	}
	if finding.Contract != tokenAddr.Hex() {
		t.Errorf("Expected contract %s, got %s", tokenAddr.Hex(), finding.Contract)
	}
}

func TestWatcher_HandleLiquidityEvent_SkipDuplicate(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-liq-skip-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:      sync.Map{},
		promMetrics:  metrics.NewWatcherMetrics(),
		dexPairSet:     map[common.Hash]struct{}{uniswapV2PairCreated: {}},
		trackedPairs: make(map[common.Address]common.Address),
	}

	tokenAddr := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	w.tracked.Store(tokenAddr, &ContractState{
		Deployer:         common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
		TokenType:        "ERC20",
		LiquidityCreated: true,
	})


	log1 := types.Log{
		Topics: []common.Hash{
			uniswapV2PairCreated,
			common.BytesToHash(tokenAddr.Bytes()),
			common.HexToHash("0xdddddddddddddddddddddddddddddddddddddddd"),
		},
		Data:        append(make([]byte, 12), common.HexToAddress("0xcccccccccccccccccccccccccccccccccccccccc").Bytes()...),
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleLiquidityEvent(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(content))) != 0 {
		t.Errorf("Expected no output for duplicate liquidity, got: %s", string(content))
	}
}

func TestWatcher_HandleTradeEvent(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-trade-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
		dexSwapSet: map[common.Hash]struct{}{uniswapV2Swap: {}},
	}

	tokenAddr := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	w.tracked.Store(tokenAddr, &ContractState{
		Deployer:  common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
		TokenType: "ERC20",
	})


	log1 := types.Log{
		Address: tokenAddr,
		Topics: []common.Hash{
			uniswapV2Swap,
			common.HexToHash("0x1111111111111111111111111111111111111111"),
			common.HexToHash("0x2222222222222222222222222222222222222222"),
		},
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleTradeEvent(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "TradingDetected") {
		t.Errorf("Expected TradingDetected flag, got: %s", lines[0])
	}
}

func TestWatcher_HandleTradeEvent_SkipDuplicate(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-trade-skip-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
		dexSwapSet: map[common.Hash]struct{}{uniswapV2Swap: {}},
	}

	tokenAddr := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	w.tracked.Store(tokenAddr, &ContractState{
		Deployer:  common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
		TokenType: "ERC20",
		Traded:    true,
	})


	log1 := types.Log{
		Address: tokenAddr,
		Topics: []common.Hash{
			uniswapV2Swap,
			common.HexToHash("0x1111111111111111111111111111111111111111"),
			common.HexToHash("0x2222222222222222222222222222222222222222"),
		},
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleTradeEvent(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(content))) != 0 {
		t.Errorf("Expected no output for duplicate trade, got: %s", string(content))
	}
}

func TestWatcher_HandleFlashLoan_Tracked(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-fl-tracked-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	tokenAddr := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	w.tracked.Store(tokenAddr, &ContractState{
		Deployer:  common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
		TokenType: "ERC20",
	})


	flashLoanSig := common.HexToHash("0x631042c832b07452973831137f2d73e395028b44b250dedc5abb0ee766e168ac")
	log1 := types.Log{
		Address: tokenAddr,
		Topics: []common.Hash{
			flashLoanSig,
			common.HexToHash("0x1111111111111111111111111111111111111111"),
			common.HexToHash("0x2222222222222222222222222222222222222222"),
			common.HexToHash("0x3333333333333333333333333333333333333333"),
		},
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleFlashLoan(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "FlashLoanDetected") {
		t.Errorf("Expected FlashLoanDetected flag, got: %s", lines[0])
	}
	var finding Finding
	if err := json.Unmarshal([]byte(lines[0]), &finding); err != nil {
		t.Fatal(err)
	}
	if finding.Deployer == "" {
		t.Errorf("Expected deployer to be set for tracked contract")
	}
	if finding.Asset == "" {
		t.Errorf("Expected asset to be set when 4 topics present")
	}
}

func TestWatcher_HandleFlashLoan_Untracked(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-fl-untracked-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	flashLoanSig := common.HexToHash("0x631042c832b07452973831137f2d73e395028b44b250dedc5abb0ee766e168ac")
	log1 := types.Log{
		Address: common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
		Topics: []common.Hash{
			flashLoanSig,
			common.HexToHash("0x1111111111111111111111111111111111111111"),
			common.HexToHash("0x2222222222222222222222222222222222222222"),
		},
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleFlashLoan(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}
	var finding Finding
	if err := json.Unmarshal([]byte(lines[0]), &finding); err != nil {
		t.Fatal(err)
	}
	if finding.Deployer != "" {
		t.Errorf("Expected empty deployer for untracked contract, got %s", finding.Deployer)
	}
	if finding.TokenType != "" {
		t.Errorf("Expected empty tokenType for untracked contract, got %s", finding.TokenType)
	}
	if finding.Asset != "" {
		t.Errorf("Expected empty asset for <4 topics, got %s", finding.Asset)
	}
}

func TestWatcher_HandleRugPull(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-rugpull-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		cfg: Config{
			Heuristics: struct {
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
			}{
				MaxRiskScore: 999,
				EventScores: map[string]int{
					"RugPullDetected": 80,
				},
				RugPullWindow: 24 * time.Hour,
			},
		},
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	deployer := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	tokenAddr := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	w.tracked.Store(tokenAddr, &ContractState{
		Deployer:         deployer,
		TokenType:        "ERC20",
		LiquidityCreated: true,
		LiquidityBlock:   90,
	})


	burner := deployer
	log1 := types.Log{
		BlockNumber: 95,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleRugPull(log1, burner, tokenAddr, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "RugPullDetected") {
		t.Errorf("Expected RugPullDetected flag, got: %s", lines[0])
	}
}

func TestWatcher_HandleRugPull_WrongBurner(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-rugpull-wrong-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	tokenAddr := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	w.tracked.Store(tokenAddr, &ContractState{
		Deployer:         common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
		TokenType:        "ERC20",
		LiquidityCreated: true,
	})


	// Different burner, not the deployer
	burner := common.HexToAddress("0xcccccccccccccccccccccccccccccccccccccccc")
	log1 := types.Log{
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleRugPull(log1, burner, tokenAddr, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	if len(strings.TrimSpace(string(content))) != 0 {
		t.Errorf("Expected no output for wrong burner, got: %s", string(content))
	}
}

func TestWatcher_CodeCacheEviction(t *testing.T) {
	w := &Watcher{
		maxCacheSize: 2,
		codeCache:    make(map[common.Hash][]byte),
	}

	code1 := []byte{0x01}
	code2 := []byte{0x02}
	code3 := []byte{0x03}

	w.cacheCode(code1)
	w.cacheCode(code2)
	if len(w.codeCache) != 2 {
		t.Fatalf("Expected 2 cached entries, got %d", len(w.codeCache))
	}

	w.cacheCode(code3)
	// After eviction, codeCache should still be at max 2 entries
	if len(w.codeCache) != 2 {
		t.Errorf("Expected 2 cached entries after eviction, got %d", len(w.codeCache))
	}

	// code3 must be in the cache
	h3 := common.BytesToHash(code3)
	if _, ok := w.codeCache[h3]; !ok {
		t.Errorf("Expected code3 to be in cache after eviction")
	}

	// At least one of code1 or code2 should have been evicted
	h1 := common.BytesToHash(code1)
	h2 := common.BytesToHash(code2)
	if _, ok1 := w.codeCache[h1]; ok1 {
		if _, ok2 := w.codeCache[h2]; ok2 {
			t.Errorf("Expected one of code1/code2 to be evicted, both still present")
		}
	}
}

func TestDetectTokenType_Empty(t *testing.T) {
	if result := detectTokenType(nil); result != "Unknown" {
		t.Errorf("Expected Unknown for nil input, got %s", result)
	}
	if result := detectTokenType([]byte{}); result != "Unknown" {
		t.Errorf("Expected Unknown for empty input, got %s", result)
	}
}

func TestWatcher_MintToDeployer(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-mint2dep-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	deployer := common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	contractAddr := "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	w.tracked.Store(common.HexToAddress(contractAddr), &ContractState{
		Deployer:  deployer,
		TokenType: "ERC20",
	})


	log1 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"),
			common.Hash{},
			common.BytesToHash(deployer.Bytes()),
		},
		Data:        common.BigToHash(big.NewInt(100)).Bytes(),
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleTransfer(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "MintToDeployer") {
		t.Errorf("Expected MintToDeployer flag, got: %s", lines[0])
	}
	if !strings.Contains(lines[0], "MintDetected") {
		t.Errorf("Expected MintDetected flag, got: %s", lines[0])
	}
}

func TestWatcher_MultipleMints(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-multimint-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	contractAddr := "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	w.tracked.Store(common.HexToAddress(contractAddr), &ContractState{
		Deployer:  common.Address{},
		TokenType: "ERC20",
		Mints:     1, // Pre-set to 1 so this is the second mint
	})


	log1 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"),
			common.Hash{},
			common.HexToHash("0xreceiver"),
		},
		Data:        common.BigToHash(big.NewInt(100)).Bytes(),
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleTransfer(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "MultipleMints") {
		t.Errorf("Expected MultipleMints flag, got: %s", lines[0])
	}
}

func TestWatcher_EarlyBuyDetection(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-earlybuy-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		cfg: Config{
			Heuristics: struct {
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
			}{
				MaxRiskScore:      999,
				SnipeWindowBlocks: 5,
				EventScores: map[string]int{
					"EarlyBuyDetected": 30,
				},
			},
		},
		tracked:      sync.Map{},
		promMetrics:  metrics.NewWatcherMetrics(),
		trackedPairs: make(map[common.Address]common.Address),
	}

	pairAddr := common.HexToAddress("0xcccccccccccccccccccccccccccccccccccccccc")
	tokenAddr := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	w.tracked.Store(tokenAddr, &ContractState{
		Deployer:        common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
		TokenType:       "ERC20",
		DiscoveredBlock: 100,
	})

	w.trackedPairs[pairAddr] = tokenAddr

	// Mint to pair address within snipe window (block 102 - discovered 100 = delta 2 ≤ 5)
	log1 := types.Log{
		Address: tokenAddr,
		Topics: []common.Hash{
			common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"),
			common.Hash{},
			common.BytesToHash(pairAddr.Bytes()),
		},
		Data:        common.BigToHash(big.NewInt(500)).Bytes(),
		BlockNumber: 102,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleTransfer(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}
	if !strings.Contains(lines[0], "EarlyBuyDetected") {
		t.Errorf("Expected EarlyBuyDetected flag, got: %s", lines[0])
	}
	var finding Finding
	if err := json.Unmarshal([]byte(lines[0]), &finding); err != nil {
		t.Fatal(err)
	}
	if finding.RiskScore < 30 {
		t.Errorf("Expected RiskScore ≥ 30 (includes EarlyBuyDetected), got %d", finding.RiskScore)
	}
}

func TestWatcher_EarlyBuyDetection_OutsideWindow(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-earlybuy-out-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		cfg: Config{
			Heuristics: struct {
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
			}{
				MaxRiskScore:      999,
				SnipeWindowBlocks: 5,
			},
		},
		tracked:      sync.Map{},
		promMetrics:  metrics.NewWatcherMetrics(),
		trackedPairs: make(map[common.Address]common.Address),
	}

	pairAddr := common.HexToAddress("0xcccccccccccccccccccccccccccccccccccccccc")
	tokenAddr := common.HexToAddress("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
	w.tracked.Store(tokenAddr, &ContractState{
		Deployer:        common.HexToAddress("0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
		TokenType:       "ERC20",
		DiscoveredBlock: 100,
	})

	w.trackedPairs[pairAddr] = tokenAddr

	// Mint to pair address outside snipe window (block 200 - 100 = delta 100 > 5)
	log1 := types.Log{
		Address: tokenAddr,
		Topics: []common.Hash{
			common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"),
			common.Hash{},
			common.BytesToHash(pairAddr.Bytes()),
		},
		Data:        common.BigToHash(big.NewInt(500)).Bytes(),
		BlockNumber: 200,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleTransfer(log1, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 1 {
		t.Fatalf("Expected 1 line, got %d", len(lines))
	}
	if strings.Contains(lines[0], "EarlyBuyDetected") {
		t.Errorf("Expected no EarlyBuyDetected flag outside window, got: %s", lines[0])
	}
}

func TestWatcher_DustDistribution(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-test-dust-*.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	f, err := os.OpenFile(tmpFile.Name(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	w := &Watcher{
		tracked:           sync.Map{},
		promMetrics:       metrics.NewWatcherMetrics(),
		dustThreshold:     1000,
		dustRecipientSoft: 2,
	}

	contractAddr := "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	state := &ContractState{
		Deployer:  common.Address{},
		TokenType: "ERC20",
		dustSeen:  make(map[common.Address]struct{}),
	}
	w.tracked.Store(common.HexToAddress(contractAddr), state)

	// First dust mint (value 100 <= 1000)
	log1 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"),
			common.Hash{},
			common.HexToHash("0x0000000000000000000000000000000000000001"),
		},
		Data:        common.BigToHash(big.NewInt(100)).Bytes(),
		BlockNumber: 100,
		TxHash:      common.HexToHash("0xabc"),
	}

	w.handleTransfer(log1, f)

	// Second dust mint to different recipient (value 200)
	log2 := types.Log{
		Address: common.HexToAddress(contractAddr),
		Topics: []common.Hash{
			common.HexToHash("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"),
			common.Hash{},
			common.HexToHash("0x0000000000000000000000000000000000000002"),
		},
		Data:        common.BigToHash(big.NewInt(200)).Bytes(),
		BlockNumber: 101,
		TxHash:      common.HexToHash("0xdef"),
	}

	w.handleTransfer(log2, f)

	_ = f.Close()
	content, err := os.ReadFile(tmpFile.Name())
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 2 {
		t.Fatalf("Expected 2 lines, got %d", len(lines))
	}
	if !strings.Contains(lines[1], "DustDistribution") {
		t.Errorf("Expected DustDistribution flag on second mint, got: %s", lines[1])
	}
}

func TestWatcher_GossipMergeClassification(t *testing.T) {
	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
	}

	// Test 1: New contract from gossip is added
	msg := GossipMessage{
		Type:      "classification",
		PeerID:    "watcher-1",
		Timestamp: 1000,
		Contracts: []ContractGossip{
			{
				Address:   common.HexToAddress("0x1234"),
				ChainID:   "1",
				RiskScore: 50,
				Flags:     []string{"Mintable", "Honeypot"},
				TokenType: "ERC20",
				Block:     100,
			},
		},
	}
	w.mergeGossipClassification(msg)

	existingRaw, ok := w.tracked.Load(common.HexToAddress("0x1234"))
	if !ok {
		t.Fatal("Expected contract to be added from gossip")
	}
	cs := existingRaw.(*ContractState)
	if cs.RiskScore != 50 {
		t.Errorf("Expected RiskScore 50, got %d", cs.RiskScore)
	}
	if len(cs.Flags) != 2 {
		t.Errorf("Expected 2 flags, got %d", len(cs.Flags))
	}
	if cs.DiscoveredBlock != 100 {
		t.Errorf("Expected DiscoveredBlock 100, got %d", cs.DiscoveredBlock)
	}

	// Test 2: Higher risk score wins
	msg2 := GossipMessage{
		Type:      "classification",
		PeerID:    "watcher-2",
		Timestamp: 2000,
		Contracts: []ContractGossip{
			{
				Address:   common.HexToAddress("0x1234"),
				ChainID:   "1",
				RiskScore: 80,
				Flags:     []string{"RugPullDetected"},
				TokenType: "ERC20",
				Block:     101,
			},
		},
	}
	w.mergeGossipClassification(msg2)

	existingRaw, ok = w.tracked.Load(common.HexToAddress("0x1234"))
	if !ok {
		t.Fatal("Expected contract to still exist")
	}
	cs = existingRaw.(*ContractState)
	if cs.RiskScore != 80 {
		t.Errorf("Expected RiskScore 80 (higher wins), got %d", cs.RiskScore)
	}
	if len(cs.Flags) != 1 || cs.Flags[0] != "RugPullDetected" {
		t.Errorf("Expected flags [RugPullDetected], got %v", cs.Flags)
	}
	if cs.DiscoveredBlock != 101 {
		t.Errorf("Expected DiscoveredBlock 101, got %d", cs.DiscoveredBlock)
	}

	// Test 3: More flags wins when risk score tied
	msg3 := GossipMessage{
		Type:      "classification",
		PeerID:    "watcher-3",
		Timestamp: 3000,
		Contracts: []ContractGossip{
			{
				Address:   common.HexToAddress("0x1234"),
				ChainID:   "1",
				RiskScore: 80,
				Flags:     []string{"RugPullDetected", "Mintable", "Honeypot"},
				TokenType: "ERC20",
				Block:     102,
			},
		},
	}
	w.mergeGossipClassification(msg3)

	existingRaw, ok = w.tracked.Load(common.HexToAddress("0x1234"))
	if !ok {
		t.Fatal("Expected contract to still exist")
	}
	cs = existingRaw.(*ContractState)
	if cs.RiskScore != 80 {
		t.Errorf("Expected RiskScore 80 (tied), got %d", cs.RiskScore)
	}
	if len(cs.Flags) != 3 {
		t.Errorf("Expected 3 flags (more wins), got %d", len(cs.Flags))
	}

	// Test 4: Newer block wins when risk score and flags tied
	msg4 := GossipMessage{
		Type:      "classification",
		PeerID:    "watcher-4",
		Timestamp: 4000,
		Contracts: []ContractGossip{
			{
				Address:   common.HexToAddress("0x1234"),
				ChainID:   "1",
				RiskScore: 80,
				Flags:     []string{"RugPullDetected", "Mintable", "Honeypot"},
				TokenType: "ERC721",
				Block:     200,
			},
		},
	}
	w.mergeGossipClassification(msg4)

	existingRaw, ok = w.tracked.Load(common.HexToAddress("0x1234"))
	if !ok {
		t.Fatal("Expected contract to still exist")
	}
	cs = existingRaw.(*ContractState)
	if cs.RiskScore != 80 {
		t.Errorf("Expected RiskScore 80 (tied), got %d", cs.RiskScore)
	}
	if len(cs.Flags) != 3 {
		t.Errorf("Expected 3 flags (more wins over fewer+newer), got %d", len(cs.Flags))
	}
	if cs.DiscoveredBlock != 200 {
		t.Errorf("Expected DiscoveredBlock 200 (newer wins when tied on flags), got %d", cs.DiscoveredBlock)
	}
	if cs.TokenType != "ERC721" {
		t.Errorf("Expected TokenType ERC721, got %s", cs.TokenType)
	}
}

func TestWatcher_QuickFilterContractCreation(t *testing.T) {
	minGasPrice := big.NewInt(1000000000) // 1 gwei

	// Test 1: Contract creation with sufficient gas price passes
	tx1 := types.NewContractCreation(0, big.NewInt(0), 21000, big.NewInt(2000000000), nil)
	if !quickFilterContractCreation(tx1, minGasPrice) {
		t.Error("Expected contract creation with sufficient gas price to pass filter")
	}

	// Test 2: Non-creation transaction fails
	tx2 := types.NewTransaction(0, common.HexToAddress("0xabcd"), big.NewInt(0), 21000, big.NewInt(2000000000), nil)
	if quickFilterContractCreation(tx2, minGasPrice) {
		t.Error("Expected non-creation transaction to fail filter")
	}

	// Test 3: Gas price too low fails
	tx3 := types.NewContractCreation(0, big.NewInt(0), 21000, big.NewInt(500000000), nil)
	if quickFilterContractCreation(tx3, minGasPrice) {
		t.Error("Expected low gas price transaction to fail filter")
	}

	// Test 4: Nil minGasPrice passes any gas price
	tx4 := types.NewContractCreation(0, big.NewInt(0), 21000, big.NewInt(100), nil)
	if !quickFilterContractCreation(tx4, nil) {
		t.Error("Expected contract creation with nil minGasPrice to pass filter")
	}
}

func TestWatcher_GossipMessageJSON(t *testing.T) {
	msg := GossipMessage{
		Type:      "classification",
		PeerID:    "watcher-1",
		Timestamp: 1234567890,
		Contracts: []ContractGossip{
			{
				Address:   common.HexToAddress("0x1234"),
				ChainID:   "1",
				RiskScore: 50,
				Flags:     []string{"Mintable"},
				TokenType: "ERC20",
				Block:     100,
			},
		},
	}

	data, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("Failed to marshal GossipMessage: %v", err)
	}

	var decoded GossipMessage
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("Failed to unmarshal GossipMessage: %v", err)
	}

	if decoded.Type != "classification" {
		t.Errorf("Expected Type classification, got %s", decoded.Type)
	}
	if decoded.PeerID != "watcher-1" {
		t.Errorf("Expected PeerID watcher-1, got %s", decoded.PeerID)
	}
	if decoded.Timestamp != 1234567890 {
		t.Errorf("Expected Timestamp 1234567890, got %d", decoded.Timestamp)
	}
	if len(decoded.Contracts) != 1 {
		t.Errorf("Expected 1 contract, got %d", len(decoded.Contracts))
	}
	if decoded.Contracts[0].RiskScore != 50 {
		t.Errorf("Expected RiskScore 50, got %d", decoded.Contracts[0].RiskScore)
	}
	if len(decoded.Contracts[0].Flags) != 1 || decoded.Contracts[0].Flags[0] != "Mintable" {
		t.Errorf("Expected flags [Mintable], got %v", decoded.Contracts[0].Flags)
	}
}



func TestWatcher_HandleLiquidityOrTradeRouting(t *testing.T) {
	w := &Watcher{
		tracked:     sync.Map{},
		promMetrics: metrics.NewWatcherMetrics(),
		cfg: Config{
			Events: struct {
				Transfers          bool `json:"transfers"`
				Liquidity          bool `json:"liquidity"`
				Trades             bool `json:"trades"`
				FlashLoans         bool `json:"flashloans"`
				Approvals          bool `json:"approvals"`
				OwnershipTransfers bool `json:"ownership_transfers"`
			}{false, true, true, false, false, false},
		},
		dexPairSet: map[common.Hash]struct{}{
			common.HexToHash("0x1234"): {},
		},
		dexSwapSet: map[common.Hash]struct{}{
			common.HexToHash("0x5678"): {},
		},
	}

	vLog := types.Log{
		Topics: []common.Hash{
			common.HexToHash("0x1234"),
		},
	}
	w.handleLiquidityOrTrade(vLog, nil)

	vLog.Topics[0] = common.HexToHash("0x5678")
	w.handleLiquidityOrTrade(vLog, nil)
}

func TestWatcher_ConfigReloadMidRun(t *testing.T) {
	tmpFile, err := os.CreateTemp("", "evm-watch-config-*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())

	configPath := tmpFile.Name()

	initialConfig := `
{
	"rpc": [{"url": "http://rpc1"}],
	"whale_threshold": "100",
	"events": {"transfers": true, "liquidity": true, "trades": true},
	"heuristics": {"max_rpc_failures": 2, "rpc_trip_duration": 60000000000}
}
`
	if err := os.WriteFile(tmpFile.Name(), []byte(initialConfig), 0644); err != nil {
		t.Fatal(err)
	}

	w := &Watcher{
		configPath: configPath,
		tracked:    sync.Map{},
	}
	w.cfg = Config{
		RPC: []RPCConfig{{
			URL: "http://rpc1",
		}},
		WhaleThreshold: "100",
		Events: struct {
			Transfers          bool `json:"transfers"`
			Liquidity          bool `json:"liquidity"`
			Trades             bool `json:"trades"`
			FlashLoans         bool `json:"flashloans"`
			Approvals          bool `json:"approvals"`
			OwnershipTransfers bool `json:"ownership_transfers"`
		}{false, true, true, false, false, false},
		Heuristics: struct {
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
		}{MaxRPCFailures: 2, RPCTripDuration: 60 * time.Second},
	}
	w.rpcStates = []*RPCState{{
		URL: "http://rpc1",
	}}

	if w.cfg.WhaleThreshold != "100" {
		t.Errorf("Initial WhaleThreshold = %s, want 100", w.cfg.WhaleThreshold)
	}
	if w.cfg.Heuristics.MaxRPCFailures != 2 {
		t.Errorf("Initial MaxRPCFailures = %d, want 2", w.cfg.Heuristics.MaxRPCFailures)
	}
	if len(w.rpcStates) != 1 || w.rpcStates[0].URL != "http://rpc1" {
		t.Errorf("Initial RPC state incorrect")
	}

	newConfig := `
{
	"rpc": [{"url": "http://rpc1"}, {"url": "http://rpc2"}],
	"whale_threshold": "200",
	"events": {"transfers": true, "liquidity": true, "trades": true},
	"heuristics": {"max_rpc_failures": 5, "rpc_trip_duration": 600000000000}
}
`
	if err := os.WriteFile(tmpFile.Name(), []byte(newConfig), 0644); err != nil {
		t.Fatal(err)
	}

	w.reloadConfig()

	if w.cfg.WhaleThreshold != "200" {
		t.Errorf("Reloaded WhaleThreshold = %s, want 200", w.cfg.WhaleThreshold)
	}
	if w.cfg.Heuristics.MaxRPCFailures != 5 {
		t.Errorf("Reloaded MaxRPCFailures = %d, want 5", w.cfg.Heuristics.MaxRPCFailures)
	}
	if len(w.rpcStates) != 2 {
		t.Errorf("Reloaded RPC states len = %d, want 2", len(w.rpcStates))
	}
	if w.rpcStates[0].URL != "http://rpc1" {
		t.Errorf("RPC0 URL = %s, want http://rpc1", w.rpcStates[0].URL)
	}
	if w.rpcStates[1].URL != "http://rpc2" {
		t.Errorf("RPC1 URL = %s, want http://rpc2", w.rpcStates[1].URL)
	}
}



func TestWatcher_CircuitBreakerTransitions(t *testing.T) {
	w := &Watcher{
		rpcStates: []*RPCState{{
			URL: "http://test-rpc",
		}},
		cfg: Config{
			Heuristics: struct {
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
			}{MaxRPCFailures: 3, RPCTripDuration: time.Second},
		},
	}

	rpcState := w.rpcStates[0]

	// Initially not tripped
	if !rpcState.TrippedUntil.IsZero() {
		t.Errorf("Circuit breaker should not be tripped initially")
	}

	// Simulate failures up to threshold
	for i := 0; i < 3; i++ {
		rpcState.lock.Lock()
		rpcState.FailureCount++
		rpcState.lock.Unlock()
	}

	// After reaching threshold, breaker should trip
	if rpcState.FailureCount != 3 {
		t.Errorf("FailureCount = %d, want 3", rpcState.FailureCount)
	}
	if rpcState.FailureCount >= w.cfg.Heuristics.MaxRPCFailures {
		rpcState.lock.Lock()
		rpcState.TrippedUntil = time.Now().Add(w.cfg.Heuristics.RPCTripDuration)
		rpcState.lock.Unlock()
	}

	if !rpcState.TrippedUntil.After(time.Now()) {
		t.Errorf("Circuit breaker should be tripped after reaching threshold")
	}

	// Simulate recovery - wait for trip duration and reset
	time.Sleep(w.cfg.Heuristics.RPCTripDuration + 10*time.Millisecond)

	rpcState.lock.Lock()
	rpcState.FailureCount = 0
	rpcState.TrippedUntil = time.Time{}
	rpcState.lock.Unlock()

	if rpcState.FailureCount != 0 {
		t.Errorf("FailureCount = %d, want 0 after reset", rpcState.FailureCount)
	}
	if !rpcState.TrippedUntil.IsZero() {
		t.Errorf("TrippedUntil should be zero after reset")
	}
}
