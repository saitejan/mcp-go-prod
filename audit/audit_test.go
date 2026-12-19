package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/mcp"

	"github.com/saitejan/mcp-go-prod/auth"
)

func run(t *testing.T, opts Options, ctx context.Context, res *mcp.CallToolResult, herr error) map[string]any {
	t.Helper()
	var buf bytes.Buffer
	opts.Logger = slog.New(slog.NewJSONHandler(&buf, nil))
	tick := time.Unix(0, 0)
	opts.Now = func() time.Time { tick = tick.Add(25 * time.Millisecond); return tick }
	h := Middleware(opts)(func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) { return res, herr })
	req := mcp.CallToolRequest{}
	req.Params.Name = "transfer"
	req.Params.Arguments = map[string]any{"to": "bob", "amount": 10}
	_, _ = h(ctx, req)
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("log line %q: %v", buf.String(), err)
	}
	return line
}

func TestAuditOK(t *testing.T) {
	ctx := auth.WithClaims(context.Background(), &auth.Claims{Subject: "alice", ClientID: "app"})
	line := run(t, Options{}, ctx, mcp.NewToolResultText("done"), nil)
	if line["msg"] != "mcp.tool.call" || line["tool"] != "transfer" || line["outcome"] != "ok" ||
		line["subject"] != "alice" || line["client_id"] != "app" || line["duration_ms"] != 25.0 || line["level"] != "INFO" {
		t.Fatalf("line = %v", line)
	}
	if names, _ := json.Marshal(line["arg_names"]); string(names) != `["amount","to"]` {
		t.Fatalf("arg_names = %s", names)
	}
	if h, _ := line["args_sha256"].(string); len(h) != 64 {
		t.Fatalf("args_sha256 = %v", line["args_sha256"])
	}
	if _, ok := line["args"]; ok {
		t.Fatal("argument values logged by default")
	}
}

func TestAuditOutcomes(t *testing.T) {
	ctx := context.Background()
	if l := run(t, Options{}, ctx, mcp.NewToolResultError("nope"), nil); l["outcome"] != "tool_error" || l["level"] != "WARN" {
		t.Fatalf("tool error line = %v", l)
	}
	if l := run(t, Options{}, ctx, nil, errors.New("boom")); l["outcome"] != "error" || l["error"] != "boom" {
		t.Fatalf("error line = %v", l)
	}
}

func TestAuditIncludeArgs(t *testing.T) {
	l := run(t, Options{IncludeArgValues: true}, context.Background(), mcp.NewToolResultText("x"), nil)
	b, _ := json.Marshal(l["args"])
	if !strings.Contains(string(b), `"to":"bob"`) {
		t.Fatalf("args = %s", b)
	}
}
