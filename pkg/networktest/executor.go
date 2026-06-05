package networktest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"time"
	"unicode"

	v2 "github.com/komari-monitor/komari/protocol/v2"
)

const (
	defaultMaxConcurrency = 2
	defaultStdoutLimit    = 512 * 1024
	defaultStderrLimit    = 64 * 1024
	defaultTimeoutMs      = 10_000
	defaultMaxHops        = 30
)

var errCommandTimeout = errors.New("command timeout")

type Executor struct {
	sem           chan struct{}
	stdoutLimit   int64
	stderrLimit   int64
	commandFinder func() (string, error)
	commandRunner func(ctx context.Context, command string, args []string, stdoutLimit, stderrLimit int64) commandOutput
	now           func() time.Time
}

type commandOutput struct {
	stdout          []byte
	stderr          []byte
	exitCode        int
	stdoutTruncated bool
	stderrTruncated bool
	err             error
}

func NewExecutor() *Executor {
	return &Executor{
		sem:         make(chan struct{}, defaultMaxConcurrency),
		stdoutLimit: defaultStdoutLimit,
		stderrLimit: defaultStderrLimit,
		commandFinder: func() (string, error) {
			return findNextTraceCommand()
		},
		commandRunner: runCommand,
		now:           time.Now,
	}
}

func (e *Executor) HandleRequest(ctx context.Context, req v2.Request) v2.Response {
	if e == nil {
		e = NewExecutor()
	}
	e.ensureDefaults()
	if req.JSONRPC != v2.Version {
		return v2.Error(req.ID, -32600, "invalid jsonrpc version", nil)
	}
	if req.Method != v2.MethodNetworkTestNextTrace {
		return v2.Error(req.ID, -32601, "method not found", req.Method)
	}
	var params v2.NextTraceParams
	if err := bindParams(req.Params, &params); err != nil {
		return v2.Error(req.ID, -32602, "invalid nextTrace params", err.Error())
	}
	return v2.Success(req.ID, e.ExecuteNextTrace(ctx, params))
}

func (e *Executor) ExecuteNextTrace(ctx context.Context, params v2.NextTraceParams) (result v2.NextTraceResult) {
	if e == nil {
		e = NewExecutor()
	}
	e.ensureDefaults()

	startedAt := e.now()
	result = v2.NextTraceResult{
		TaskID:     params.TaskID,
		SourceID:   params.SourceID,
		TargetID:   params.TargetID,
		TargetHost: params.TargetHost,
		IPFamily:   params.IPFamily,
		Protocol:   params.Protocol,
		StartedAt:  startedAt.Format(time.RFC3339Nano),
		ExitCode:   -1,
	}
	defer func() {
		finishedAt := e.now()
		result.FinishedAt = finishedAt.Format(time.RFC3339Nano)
		result.DurationMs = int(finishedAt.Sub(startedAt).Milliseconds())
	}()

	if err := validateTargetHost(params.TargetHost); err != nil {
		result.Error = err.Error()
		return
	}

	select {
	case e.sem <- struct{}{}:
		defer func() { <-e.sem }()
	case <-ctx.Done():
		result.Error = ctx.Err().Error()
		return
	}

	command, err := e.commandFinder()
	if err != nil {
		result.Error = err.Error()
		return
	}

	timeoutMs := params.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = defaultTimeoutMs
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	output := e.commandRunner(runCtx, command, nextTraceArgs(params), e.stdoutLimit, e.stderrLimit)
	result.ExitCode = output.exitCode
	result.Truncated = output.stdoutTruncated || output.stderrTruncated
	result.RawText = string(output.stdout)

	if len(bytes.TrimSpace(output.stdout)) > 0 {
		result.Raw = json.RawMessage(bytes.TrimSpace(output.stdout))
		parseTraceJSON(output.stdout, &result)
	}

	if output.err != nil {
		result.Error = output.err.Error()
		if errors.Is(output.err, context.DeadlineExceeded) || errors.Is(output.err, errCommandTimeout) {
			result.Error = "timeout"
		}
		if len(output.stderr) > 0 {
			result.Error = strings.TrimSpace(result.Error + ": " + string(output.stderr))
		}
		return
	}

	result.OK = true
	return
}

func bindParams(raw any, target any) error {
	b, err := json.Marshal(raw)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, target)
}

func (e *Executor) ensureDefaults() {
	if e.sem == nil {
		e.sem = make(chan struct{}, defaultMaxConcurrency)
	}
	if e.stdoutLimit <= 0 {
		e.stdoutLimit = defaultStdoutLimit
	}
	if e.stderrLimit <= 0 {
		e.stderrLimit = defaultStderrLimit
	}
	if e.commandFinder == nil {
		e.commandFinder = findNextTraceCommand
	}
	if e.commandRunner == nil {
		e.commandRunner = runCommand
	}
	if e.now == nil {
		e.now = time.Now
	}
}

func findNextTraceCommand() (string, error) {
	for _, name := range []string{"nexttrace", "ntrace"} {
		path, err := exec.LookPath(name)
		if err == nil {
			return path, nil
		}
	}
	return "", errors.New("nexttrace command not found")
}

func nextTraceArgs(params v2.NextTraceParams) []string {
	maxHops := params.MaxHops
	if maxHops <= 0 {
		maxHops = defaultMaxHops
	}

	args := []string{"-j", "-m", strconv.Itoa(maxHops)}
	switch params.IPFamily {
	case v2.IPFamilyIPv4:
		args = append(args, "-4")
	case v2.IPFamilyIPv6:
		args = append(args, "-6")
	}
	switch params.Protocol {
	case v2.TraceProtocolTCP:
		args = append(args, "-T")
	case v2.TraceProtocolUDP:
		args = append(args, "-U")
	}
	return append(args, params.TargetHost)
}

func runCommand(ctx context.Context, command string, args []string, stdoutLimit, stderrLimit int64) commandOutput {
	cmd := exec.CommandContext(ctx, command, args...)

	stdout := newLimitedBuffer(stdoutLimit)
	stderr := newLimitedBuffer(stderrLimit)
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	out := commandOutput{
		stdout:          stdout.Bytes(),
		stderr:          stderr.Bytes(),
		exitCode:        0,
		stdoutTruncated: stdout.Truncated(),
		stderrTruncated: stderr.Truncated(),
		err:             err,
	}
	if ctx.Err() == context.DeadlineExceeded {
		out.err = errCommandTimeout
	}
	if err != nil {
		out.exitCode = -1
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			out.exitCode = exitErr.ExitCode()
		}
	}
	return out
}

func validateTargetHost(host string) error {
	if host == "" {
		return errors.New("target_host is required")
	}
	if len(host) > 253 {
		return errors.New("target_host is too long")
	}
	for _, r := range host {
		if unicode.IsSpace(r) || strings.ContainsRune(";|&`<>\"'\\$(){}[]*?", r) {
			return fmt.Errorf("target_host contains forbidden character %q", r)
		}
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	return validateDomain(host)
}

func validateDomain(host string) error {
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") {
		return errors.New("target_host is not a valid domain")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return errors.New("target_host must be an IP address or domain")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return errors.New("target_host has invalid domain label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("target_host has invalid domain label")
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && r != '-' {
				return errors.New("target_host is not a valid domain")
			}
		}
	}
	return nil
}

type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int64
	written   int64
	truncated bool
}

func newLimitedBuffer(limit int64) *limitedBuffer {
	if limit <= 0 {
		limit = defaultStdoutLimit
	}
	return &limitedBuffer{limit: limit}
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.written += int64(len(p))
	remaining := b.limit - int64(b.buf.Len())
	if remaining <= 0 {
		b.truncated = true
		return len(p), nil
	}
	if int64(len(p)) > remaining {
		_, _ = b.buf.Write(p[:remaining])
		b.truncated = true
		return len(p), nil
	}
	_, _ = b.buf.Write(p)
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte {
	return b.buf.Bytes()
}

func (b *limitedBuffer) Truncated() bool {
	return b.truncated || b.written > b.limit
}

func parseTraceJSON(raw []byte, result *v2.NextTraceResult) {
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		result.Raw = nil
		return
	}

	if summary, ok := findObject(value, "summary"); ok {
		result.Summary.HopCount = intFromMap(summary, "hop_count", "hopCount", "hops")
		result.Summary.Reached = boolFromMap(summary, "reached", "success")
		result.Summary.PacketLoss = floatFromMap(summary, "packet_loss", "packetLoss", "loss")
		result.Summary.RTTMs = floatFromMap(summary, "rtt_ms", "rttMs", "rtt")
	}

	if hops, ok := findArray(value, "hops", "traces", "trace"); ok {
		result.Hops = parseHops(hops)
		if result.Summary.HopCount == 0 {
			result.Summary.HopCount = len(result.Hops)
		}
	}
}

func findObject(value any, keys ...string) (map[string]any, bool) {
	switch typed := value.(type) {
	case map[string]any:
		for _, key := range keys {
			if object, ok := typed[key].(map[string]any); ok {
				return object, true
			}
		}
		for _, next := range typed {
			if object, ok := findObject(next, keys...); ok {
				return object, true
			}
		}
	case []any:
		for _, next := range typed {
			if object, ok := findObject(next, keys...); ok {
				return object, true
			}
		}
	}
	return nil, false
}

func findArray(value any, keys ...string) ([]any, bool) {
	switch typed := value.(type) {
	case map[string]any:
		for _, key := range keys {
			if array, ok := typed[key].([]any); ok {
				return array, true
			}
		}
		for _, next := range typed {
			if array, ok := findArray(next, keys...); ok {
				return array, true
			}
		}
	case []any:
		for _, next := range typed {
			if array, ok := findArray(next, keys...); ok {
				return array, true
			}
		}
	}
	return nil, false
}

func parseHops(values []any) []v2.TraceHop {
	hops := make([]v2.TraceHop, 0, len(values))
	for _, value := range values {
		object, ok := value.(map[string]any)
		if !ok {
			continue
		}
		hops = append(hops, v2.TraceHop{
			Hop:      intFromMap(object, "hop", "ttl"),
			Host:     stringFromMap(object, "host", "hostname", "name"),
			IP:       stringFromMap(object, "ip", "addr", "address"),
			RTTMs:    floatFromMap(object, "rtt_ms", "rttMs", "rtt"),
			Loss:     floatFromMap(object, "loss", "packet_loss", "packetLoss"),
			ASN:      stringFromMap(object, "asn", "as"),
			Location: stringFromMap(object, "location", "geo"),
		})
	}
	return hops
}

func intFromMap(object map[string]any, keys ...string) int {
	for _, key := range keys {
		switch value := object[key].(type) {
		case float64:
			return int(value)
		case int:
			return value
		case string:
			parsed, _ := strconv.Atoi(value)
			return parsed
		}
	}
	return 0
}

func floatFromMap(object map[string]any, keys ...string) float64 {
	for _, key := range keys {
		switch value := object[key].(type) {
		case float64:
			return value
		case int:
			return float64(value)
		case string:
			parsed, _ := strconv.ParseFloat(value, 64)
			return parsed
		}
	}
	return 0
}

func boolFromMap(object map[string]any, keys ...string) bool {
	for _, key := range keys {
		switch value := object[key].(type) {
		case bool:
			return value
		case string:
			parsed, _ := strconv.ParseBool(value)
			return parsed
		}
	}
	return false
}

func stringFromMap(object map[string]any, keys ...string) string {
	for _, key := range keys {
		switch value := object[key].(type) {
		case string:
			return value
		case float64:
			return strconv.FormatFloat(value, 'f', -1, 64)
		case int:
			return strconv.Itoa(value)
		}
	}
	return ""
}

var _ io.Writer = (*limitedBuffer)(nil)
