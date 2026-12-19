// Command notes is a small MCP server over Streamable HTTP that uses every
// package in mcp-go-prod: bearer-token auth, per-tool scopes, an audit log and
// a tool lock test (see main_test.go).
//
// Local run with a development token:
//
//	go run ./examples/notes -dev-token devtoken
//	curl -s localhost:8080/mcp -H 'Authorization: Bearer devtoken' ...
//
// With a real authorization server:
//
//	go run ./examples/notes \
//	  -resource https://mcp.example.com/mcp \
//	  -issuer https://auth.example.com/ \
//	  -jwks https://auth.example.com/.well-known/jwks.json
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/saitejan/mcp-go-prod/audit"
	"github.com/saitejan/mcp-go-prod/auth"
)

// Scopes says which scope each tool needs.
var Scopes = auth.ToolScopes{
	"list_notes": {"notes:read"},
	"add_note":   {"notes:write"},
}

type store struct {
	mu    sync.Mutex
	notes map[string][]string // subject -> notes
}

// NewServer builds the MCP server. Tests call it too.
func NewServer(logger *slog.Logger) *server.MCPServer {
	st := &store{notes: map[string][]string{}}
	s := server.NewMCPServer("notes", "0.1.0",
		server.WithToolCapabilities(false),
		server.WithRecovery(),
		server.WithToolFilter(Scopes.Filter()),
		server.WithToolHandlerMiddleware(audit.Middleware(audit.Options{Logger: logger})),
	)

	s.AddTool(mcp.NewTool("list_notes",
		mcp.WithDescription("List the caller's notes, newest last."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithIdempotentHintAnnotation(true),
		mcp.WithOpenWorldHintAnnotation(false),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		who := subject(ctx)
		st.mu.Lock()
		notes := append([]string(nil), st.notes[who]...)
		st.mu.Unlock()
		if len(notes) == 0 {
			return mcp.NewToolResultText("No notes yet."), nil
		}
		return mcp.NewToolResultText(strings.Join(notes, "\n")), nil
	})

	s.AddTool(mcp.NewTool("add_note",
		mcp.WithDescription("Save a short note for the caller."),
		mcp.WithString("text", mcp.Required(), mcp.Description("The note, up to 500 characters.")),
		mcp.WithReadOnlyHintAnnotation(false),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithOpenWorldHintAnnotation(false),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		text, err := req.RequireString("text")
		if err != nil {
			return mcp.NewToolResultError(err.Error()), nil
		}
		if len(text) > 500 {
			return mcp.NewToolResultError("note is longer than 500 characters"), nil
		}
		who := subject(ctx)
		st.mu.Lock()
		st.notes[who] = append(st.notes[who], text)
		n := len(st.notes[who])
		st.mu.Unlock()
		return mcp.NewToolResultText(fmt.Sprintf("Saved. You have %d notes.", n)), nil
	})
	return s
}

func subject(ctx context.Context) string {
	if c, ok := auth.ClaimsFromContext(ctx); ok && c.Subject != "" {
		return c.Subject
	}
	return "anonymous"
}

// Handler wires the MCP endpoint, the auth middleware and the Protected
// Resource Metadata endpoint onto one mux.
func Handler(s *server.MCPServer, v auth.Verifier, resource, issuer string) http.Handler {
	metaPath := server.ProtectedResourceMetadataPath(resource)
	metaURL := resource
	if u, err := url.Parse(resource); err == nil {
		u.Path = metaPath
		metaURL = u.String()
	}

	mux := http.NewServeMux()
	mux.Handle(metaPath, server.NewProtectedResourceMetadataHandler(server.ProtectedResourceMetadataConfig{
		Resource:               resource,
		AuthorizationServers:   nonEmpty(issuer),
		ScopesSupported:        Scopes.All(),
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "Notes MCP example",
	}))

	httpServer := server.NewStreamableHTTPServer(s, server.WithHTTPContextFunc(auth.ContextFunc()))
	mux.Handle("/mcp", auth.Middleware(v, auth.Options{ResourceMetadataURL: metaURL})(httpServer))
	return mux
}

func nonEmpty(s string) []string {
	if s == "" {
		return nil
	}
	return []string{s}
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8080", "listen address")
	resource := flag.String("resource", "http://127.0.0.1:8080/mcp", "this server's canonical URL (the token audience)")
	issuer := flag.String("issuer", "", "authorization server issuer")
	jwks := flag.String("jwks", "", "authorization server JWKS URL")
	devToken := flag.String("dev-token", "", "accept this static token with every scope (local development only)")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	var v auth.Verifier
	switch {
	case *devToken != "":
		logger.Warn("using a static development token; do not deploy this")
		v = auth.StaticTokens(map[string]auth.Claims{
			*devToken: {Subject: "dev", Scopes: Scopes.All()},
		})
	case *issuer != "" && *jwks != "":
		var err error
		v, err = auth.NewJWTVerifier(auth.JWTConfig{Issuer: *issuer, Audience: *resource, JWKSURL: *jwks})
		if err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatal("set -dev-token, or both -issuer and -jwks")
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           Handler(NewServer(logger), v, *resource, *issuer),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		logger.Info("listening", "addr", *addr, "mcp", *resource)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
}
