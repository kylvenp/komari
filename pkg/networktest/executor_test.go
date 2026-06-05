package networktest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	v2 "github.com/komari-monitor/komari/protocol/v2"
)

func TestExecuteNextTraceRejectsInvalidTargetHost(t *testing.T) {
	executor := testExecutor()

	result := executor.ExecuteNextTrace(context.Background(), v2.NextTraceParams{
		TaskID:     "task-1",
		TargetHost: "example.com;rm",
	})

	if result.OK {
		t.Fatal("result.OK = true, want false")
	}
	if !strings.Contains(result.Error, "forbidden") {
		t.Fatalf("result.Error = %q, want forbidden character error", result.Error)
	}
}

func TestExecuteNextTraceCommandNotFound(t *testing.T) {
	executor := testExecutor()
	executor.commandFinder = func() (string, error) {
		return "", errors.New("nexttrace command not found")
	}

	result := executor.ExecuteNextTrace(context.Background(), v2.NextTraceParams{
		TaskID:     "task-1",
		TargetHost: "example.com",
	})

	if result.OK {
		t.Fatal("result.OK = true, want false")
	}
	if result.Error != "nexttrace command not found" {
		t.Fatalf("result.Error = %q, want command not found", result.Error)
	}
}

func TestExecuteNextTraceTimeout(t *testing.T) {
	executor := testExecutor()
	executor.commandRunner = func(ctx context.Context, command string, args []string, stdoutLimit, stderrLimit int64) commandOutput {
		<-ctx.Done()
		return commandOutput{exitCode: -1, err: ctx.Err()}
	}

	result := executor.ExecuteNextTrace(context.Background(), v2.NextTraceParams{
		TaskID:     "task-1",
		TargetHost: "example.com",
		TimeoutMs:  1,
	})

	if result.OK {
		t.Fatal("result.OK = true, want false")
	}
	if result.Error != "timeout" {
		t.Fatalf("result.Error = %q, want timeout", result.Error)
	}
}

func TestExecuteNextTraceBestEffortJSONParse(t *testing.T) {
	executor := testExecutor()
	executor.commandRunner = func(ctx context.Context, command string, args []string, stdoutLimit, stderrLimit int64) commandOutput {
		return commandOutput{
			stdout: []byte(`{
				"summary": {"hop_count": 1, "reached": true, "packet_loss": 0, "rtt_ms": 12.5},
				"hops": [{"hop": 1, "host": "edge", "ip": "203.0.113.1", "rtt_ms": 12.5, "loss": 0, "asn": "AS64500", "location": "lab"}]
			}`),
			exitCode: 0,
		}
	}

	result := executor.ExecuteNextTrace(context.Background(), v2.NextTraceParams{
		TaskID:     "task-1",
		SourceID:   "agent-a",
		TargetID:   "agent-b",
		TargetHost: "example.com",
		IPFamily:   v2.IPFamilyIPv4,
		Protocol:   v2.TraceProtocolICMP,
		MaxHops:    20,
		TimeoutMs:  1000,
	})

	if !result.OK {
		t.Fatalf("result.OK = false, error = %q", result.Error)
	}
	if result.Summary.HopCount != 1 || !result.Summary.Reached || result.Summary.RTTMs != 12.5 {
		t.Fatalf("unexpected summary: %#v", result.Summary)
	}
	if len(result.Hops) != 1 {
		t.Fatalf("len(result.Hops) = %d, want 1", len(result.Hops))
	}
	if result.Hops[0].IP != "203.0.113.1" {
		t.Fatalf("hop IP = %q, want 203.0.113.1", result.Hops[0].IP)
	}
	if len(result.Raw) == 0 {
		t.Fatal("result.Raw is empty, want raw JSON preserved")
	}
}

func TestHandleRequestDispatchesNextTrace(t *testing.T) {
	executor := testExecutor()
	resp := executor.HandleRequest(context.Background(), v2.Request{
		JSONRPC: v2.Version,
		ID:      "rpc-1",
		Method:  v2.MethodNetworkTestNextTrace,
		Params: v2.NextTraceParams{
			TaskID:     "task-1",
			TargetHost: "example.com",
		},
	})

	if resp.Error != nil {
		t.Fatalf("resp.Error = %#v, want nil", resp.Error)
	}
	if resp.ID != "rpc-1" {
		t.Fatalf("resp.ID = %#v, want rpc-1", resp.ID)
	}
	result, ok := resp.Result.(v2.NextTraceResult)
	if !ok {
		t.Fatalf("resp.Result = %T, want NextTraceResult", resp.Result)
	}
	if !result.OK {
		t.Fatalf("result.OK = false, error = %q", result.Error)
	}
}

func testExecutor() *Executor {
	executor := NewExecutor()
	executor.commandFinder = func() (string, error) {
		return "nexttrace", nil
	}
	executor.commandRunner = func(ctx context.Context, command string, args []string, stdoutLimit, stderrLimit int64) commandOutput {
		return commandOutput{exitCode: 0}
	}
	now := time.Date(2026, 6, 5, 10, 0, 0, 0, time.UTC)
	executor.now = func() time.Time {
		return now
	}
	return executor
}
