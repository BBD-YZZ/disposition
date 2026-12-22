package main

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestRedactingWriterRedactsSecretAcrossWrites(t *testing.T) {
	const secret = "plan-zap-fixture-key"
	var output bytes.Buffer
	writer := &redactingWriter{dst: &output, secret: secret}
	for _, part := range []string{"startup: ", secret[:7], secret[7:15], secret[15:], " loaded\n"} {
		if _, err := writer.Write([]byte(part)); err != nil {
			t.Fatalf("write log chunk: %v", err)
		}
	}
	if err := writer.Flush(); err != nil {
		t.Fatalf("flush buffered log suffix: %v", err)
	}
	if got, want := output.String(), "startup: [REDACTED] loaded\n"; got != want {
		t.Fatalf("redacted log = %q, want %q", got, want)
	}
}

func TestWriteZAPConfigIsPrivate(t *testing.T) {
	path, err := writeZAPConfig("fixture-only-key")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(path) })

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("config permissions = %o, want 600", info.Mode().Perm())
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"mcp.enabled=true",
		"mcp.port=8282",
		"mcp.securityKeyEnabled=true",
		"mcp.securityKey=fixture-only-key",
		"mcp.secureOnly=false",
	} {
		if !strings.Contains(string(contents), expected) {
			t.Fatalf("ZAP config is missing required setting %q", expected)
		}
	}
}

func TestStartZAPRuntimeDisabledByDefault(t *testing.T) {
	t.Setenv("DISPOSITION_ZAP_ENABLED", "false")
	t.Setenv("DISPOSITION_MCP_SECRET_ZAP_KEY", "")

	runtime, err := startZAPRuntime()
	if err != nil {
		t.Fatal(err)
	}
	if runtime != nil {
		t.Fatal("ZAP runtime started while disabled")
	}
}

func TestZAPSecretIsGeneratedWhenMissing(t *testing.T) {
	t.Setenv("DISPOSITION_ZAP_ENABLED", "true")
	t.Setenv("DISPOSITION_MCP_SECRET_ZAP_KEY", "")

	key, err := zapSecret()
	if err != nil {
		t.Fatalf("generate ZAP key: %v", err)
	}
	if len(key) != 43 {
		t.Fatalf("generated key length = %d, want 43", len(key))
	}
	if got := os.Getenv("DISPOSITION_MCP_SECRET_ZAP_KEY"); got != key {
		t.Fatal("generated key was not installed in the process environment")
	}
}

func TestEnsureZAPMCPPortAvailableRejectsExistingListener(t *testing.T) {
	listener, err := net.Listen("tcp", zapMCPAddress)
	if err != nil {
		t.Fatalf("bind test ZAP MCP listener: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	if err := ensureZAPMCPPortAvailable(); err == nil {
		t.Fatal("preflight accepted an occupied ZAP MCP port")
	}
}

func TestZAPRuntimeCloseStopsChild(t *testing.T) {
	if os.Getenv("DISPOSITION_ZAP_CLOSE_HELPER") == "1" {
		select {}
	}

	cmd := exec.Command(os.Args[0], "-test.run=TestZAPRuntimeCloseStopsChild")
	cmd.Env = append(os.Environ(), "DISPOSITION_ZAP_CLOSE_HELPER=1")
	prepareZAPCommand(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	runtime := &zapRuntime{cmd: cmd, done: make(chan struct{})}
	go func() {
		runtime.exitErr = cmd.Wait()
		close(runtime.done)
	}()

	runtime.Close()
	select {
	case <-runtime.done:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not stop the ZAP child")
	}
}
