// Package audit writes one structured log line per MCP tool call: who called
// which tool, from which session, how long it took and how it ended.
//
// Argument values are left out by default, because tool arguments often hold
// user data. Each line carries the argument names and a SHA-256 of the
// arguments instead, so you can still match repeated calls.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"slices"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/saitejan/mcp-go-prod/auth"
)

// Options configures Middleware.
type Options struct {
	// Logger receives the lines. Default: slog.Default().
	Logger *slog.Logger
	// Message is the log message. Default: "mcp.tool.call".
	Message string
	// IncludeArgValues logs the arguments themselves. Off by default.
	IncludeArgValues bool
	// Now overrides the clock, for tests.
	Now func() time.Time
}

// Middleware returns a tool handler middleware that logs every call.
// Put it first so its timing covers the other middlewares:
//
//	server.NewMCPServer("notes", "1.0.0",
//		server.WithToolHandlerMiddleware(audit.Middleware(audit.Options{})),
//		server.WithToolHandlerMiddleware(scopes.Middleware()),
//	)
//
// Outcome is "ok", "tool_error" (the tool returned IsError) or "error" (the
// handler returned a Go error). Caller fields come from auth.Claims when the
// request went through auth.Middleware.
func Middleware(opts Options) server.ToolHandlerMiddleware {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Message == "" {
		opts.Message = "mcp.tool.call"
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return func(next server.ToolHandlerFunc) server.ToolHandlerFunc {
		return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			start := opts.Now()
			res, err := next(ctx, req)
			elapsed := opts.Now().Sub(start)

			outcome := "ok"
			switch {
			case err != nil:
				outcome = "error"
			case res != nil && res.IsError:
				outcome = "tool_error"
			}

			args := req.GetArguments()
			attrs := []slog.Attr{
				slog.String("tool", req.Params.Name),
				slog.String("outcome", outcome),
				slog.Int64("duration_ms", elapsed.Milliseconds()),
				slog.Any("arg_names", argNames(args)),
				slog.String("args_sha256", argsHash(args)),
			}
			if sess := server.ClientSessionFromContext(ctx); sess != nil && sess.SessionID() != "" {
				attrs = append(attrs, slog.String("session", sess.SessionID()))
			}
			if c, ok := auth.ClaimsFromContext(ctx); ok {
				if c.Subject != "" {
					attrs = append(attrs, slog.String("subject", c.Subject))
				}
				if c.ClientID != "" {
					attrs = append(attrs, slog.String("client_id", c.ClientID))
				}
			}
			if opts.IncludeArgValues {
				attrs = append(attrs, slog.Any("args", args))
			}
			if err != nil {
				attrs = append(attrs, slog.String("error", err.Error()))
			}

			level := slog.LevelInfo
			if outcome != "ok" {
				level = slog.LevelWarn
			}
			opts.Logger.LogAttrs(ctx, level, opts.Message, attrs...)
			return res, err
		}
	}
}

func argNames(args map[string]any) []string {
	names := make([]string, 0, len(args))
	for k := range args {
		names = append(names, k)
	}
	slices.Sort(names)
	return names
}

// argsHash hashes the arguments as canonical JSON (map keys sorted).
func argsHash(args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	b, err := json.Marshal(args)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
