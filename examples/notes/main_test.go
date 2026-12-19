package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/saitejan/mcp-go-prod/auth"
	"github.com/saitejan/mcp-go-prod/toollock"
)

// The tool definitions are locked. Rerun with TOOLLOCK_UPDATE=1 after a
// reviewed change.
func TestToolsLocked(t *testing.T) {
	toollock.Check(t, NewServer(slog.New(slog.NewTextHandler(io.Discard, nil))), "testdata/tools.lock.json")
}

func startServer(t *testing.T, logs *bytes.Buffer) *httptest.Server {
	t.Helper()
	v := auth.StaticTokens(map[string]auth.Claims{
		"reader": {Subject: "alice", ClientID: "cli", Scopes: []string{"notes:read"}},
		"writer": {Subject: "alice", ClientID: "cli", Scopes: []string{"notes:read", "notes:write"}},
	})
	logger := slog.New(slog.NewJSONHandler(logs, nil))
	ts := httptest.NewUnstartedServer(nil)
	ts.Start()
	resource := ts.URL + "/mcp"
	ts.Config.Handler = Handler(NewServer(logger), v, resource, "https://auth.example.com/")
	t.Cleanup(ts.Close)
	return ts
}

func connect(t *testing.T, url, token string) *client.Client {
	t.Helper()
	c, err := client.NewStreamableHttpClient(url+"/mcp",
		transport.WithHTTPHeaders(map[string]string{"Authorization": "Bearer " + token}))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	init := mcp.InitializeRequest{}
	init.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
	init.Params.ClientInfo = mcp.Implementation{Name: "test", Version: "0"}
	if _, err := c.Initialize(ctx, init); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func toolNames(t *testing.T, c *client.Client) []string {
	t.Helper()
	res, err := c.ListTools(context.Background(), mcp.ListToolsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range res.Tools {
		names = append(names, tl.Name)
	}
	return names
}

func call(t *testing.T, c *client.Client, name string, args map[string]any) (*mcp.CallToolResult, error) {
	t.Helper()
	req := mcp.CallToolRequest{}
	req.Params.Name = name
	req.Params.Arguments = args
	return c.CallTool(context.Background(), req)
}

func text(r *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range r.Content {
		if tc, ok := c.(mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

func TestEndToEnd(t *testing.T) {
	var logs bytes.Buffer
	ts := startServer(t, &logs)

	t.Run("no token gets 401 with metadata pointer", func(t *testing.T) {
		resp, err := http.Post(ts.URL+"/mcp", "application/json", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("status %d", resp.StatusCode)
		}
		want := `resource_metadata="` + ts.URL + `/.well-known/oauth-protected-resource/mcp"`
		if got := resp.Header.Get("WWW-Authenticate"); !strings.Contains(got, want) {
			t.Fatalf("WWW-Authenticate = %q, want it to contain %s", got, want)
		}
	})

	t.Run("metadata endpoint is public", func(t *testing.T) {
		resp, err := http.Get(ts.URL + "/.well-known/oauth-protected-resource/mcp")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 200 || !strings.Contains(string(body), "notes:write") {
			t.Fatalf("status %d body %s", resp.StatusCode, body)
		}
	})

	t.Run("reader sees and calls only read tools", func(t *testing.T) {
		c := connect(t, ts.URL, "reader")
		if got := strings.Join(toolNames(t, c), ","); got != "list_notes" {
			t.Fatalf("tools = %s", got)
		}
		r, err := call(t, c, "list_notes", nil)
		if err != nil || text(r) != "No notes yet." {
			t.Fatalf("list: %v %v", r, err)
		}
		// Hidden tools can't be called either.
		r, err = call(t, c, "add_note", map[string]any{"text": "hi"})
		if err == nil && (r == nil || !r.IsError) {
			t.Fatalf("reader called add_note: %v", text(r))
		}
	})

	t.Run("writer adds and lists notes under their subject", func(t *testing.T) {
		c := connect(t, ts.URL, "writer")
		if got := strings.Join(toolNames(t, c), ","); got != "add_note,list_notes" {
			t.Fatalf("tools = %s", got)
		}
		if r, err := call(t, c, "add_note", map[string]any{"text": "buy milk"}); err != nil || r.IsError {
			t.Fatalf("add: %v %v", r, err)
		}
		r, err := call(t, c, "list_notes", nil)
		if err != nil || text(r) != "buy milk" {
			t.Fatalf("list: %q %v", text(r), err)
		}
	})

	t.Run("audit log has caller and no argument values", func(t *testing.T) {
		out := logs.String()
		for _, want := range []string{`"tool":"add_note"`, `"subject":"alice"`, `"client_id":"cli"`, `"arg_names":["text"]`, `"outcome":"ok"`} {
			if !strings.Contains(out, want) {
				t.Errorf("audit log missing %s:\n%s", want, out)
			}
		}
		if strings.Contains(out, "buy milk") {
			t.Errorf("audit log leaked an argument value:\n%s", out)
		}
	})
}
