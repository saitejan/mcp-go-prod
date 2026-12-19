package auth

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// ToolScopes maps a tool name to the scopes a caller needs to use it.
// Tools that aren't listed need no extra scope.
type ToolScopes map[string][]string

// Filter returns a server.ToolFilterFunc that hides tools the caller's token
// can't use. mcp-go applies tool filters to both tools/list and tools/call,
// so a hidden tool can't be called either. Calls without claims (stdio, or a
// route without Middleware) see only tools that need no scope.
//
//	server.NewMCPServer("notes", "1.0.0", server.WithToolFilter(scopes.Filter()))
func (ts ToolScopes) Filter() server.ToolFilterFunc {
	return func(ctx context.Context, tools []mcp.Tool) []mcp.Tool {
		claims, _ := ClaimsFromContext(ctx)
		out := tools[:0:0]
		for _, t := range tools {
			if claims.HasScopes(ts[t.Name]...) {
				out = append(out, t)
			}
		}
		return out
	}
}

// Middleware returns a tool handler middleware that refuses a call when the
// caller lacks the tool's scopes, with a tool error that names them. Use it
// when you want tools to stay visible in tools/list (so the model can tell
// the user to ask for more access); use Filter to hide them instead.
//
//	server.NewMCPServer("notes", "1.0.0", server.WithToolHandlerMiddleware(scopes.Middleware()))
func (ts ToolScopes) Middleware() server.ToolHandlerMiddleware {
	return func(next server.ToolHandlerFunc) server.ToolHandlerFunc {
		return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			claims, _ := ClaimsFromContext(ctx)
			if missing := claims.Missing(ts[req.Params.Name]...); len(missing) > 0 {
				return mcp.NewToolResultError(fmt.Sprintf(
					"permission denied: %s needs scope %s", req.Params.Name, strings.Join(missing, " "))), nil
			}
			return next(ctx, req)
		}
	}
}

// All returns every scope named in ts, sorted and without duplicates, for
// the scopes_supported field of your Protected Resource Metadata.
func (ts ToolScopes) All() []string {
	seen := map[string]bool{}
	var out []string
	for _, scopes := range ts {
		for _, s := range scopes {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	return out
}
