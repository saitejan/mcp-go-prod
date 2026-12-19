package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/mark3labs/mcp-go/server"
)

// Options configures Middleware.
type Options struct {
	// ResourceMetadataURL is the absolute URL of your Protected Resource
	// Metadata document, for example
	// "https://mcp.example.com/.well-known/oauth-protected-resource/mcp".
	// It goes in the WWW-Authenticate header of every 401 so MCP clients can
	// find the authorization server (RFC 9728 section 5.1). Strongly
	// recommended; MCP clients rely on it.
	ResourceMetadataURL string
	// RequiredScopes must all be present on every request. Use
	// RequireToolScopes for per-tool scopes.
	RequiredScopes []string
	// OnReject, if set, is called for every rejected request, for logging.
	// It must not write to w.
	OnReject func(r *http.Request, status int, err error)
}

// Middleware returns net/http middleware that requires a valid bearer token
// on every request except CORS preflights. Put it in front of mcp-go's
// StreamableHTTPServer, and keep the metadata endpoint outside it:
//
//	mux.Handle("/.well-known/oauth-protected-resource/mcp", server.NewProtectedResourceMetadataHandler(meta))
//	mux.Handle("/mcp", auth.Middleware(verifier, opts)(httpServer))
//
// Tokens are read only from the Authorization header. The MCP spec forbids
// tokens in the query string, so those are ignored.
func Middleware(v Verifier, opts Options) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != "" {
				next.ServeHTTP(w, r)
				return
			}
			raw, ok := bearerToken(r)
			if !ok {
				reject(w, r, opts, http.StatusUnauthorized, "", "", errors.New("missing bearer token"))
				return
			}
			claims, err := v.Verify(r.Context(), raw)
			if err != nil {
				reject(w, r, opts, http.StatusUnauthorized, "invalid_token", "The access token is invalid or expired", err)
				return
			}
			if missing := claims.Missing(opts.RequiredScopes...); len(missing) > 0 {
				reject(w, r, opts, http.StatusForbidden, "insufficient_scope", "The access token is missing required scopes",
					fmt.Errorf("missing scopes %v", missing))
				return
			}
			next.ServeHTTP(w, r.WithContext(WithClaims(r.Context(), claims)))
		})
	}
}

// ContextFunc copies the verified claims from the HTTP request into the
// context mcp-go passes to handlers. mcp-go already builds that context from
// the request today, so this is a safety net that keeps working if that
// changes. Use it with server.WithHTTPContextFunc.
func ContextFunc() server.HTTPContextFunc {
	return func(ctx context.Context, r *http.Request) context.Context {
		if c, ok := ClaimsFromContext(r.Context()); ok {
			return WithClaims(ctx, c)
		}
		return ctx
	}
}

func bearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	scheme, tok, ok := strings.Cut(h, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	tok = strings.TrimSpace(tok)
	return tok, tok != ""
}

func reject(w http.ResponseWriter, r *http.Request, opts Options, status int, code, desc string, err error) {
	if opts.OnReject != nil {
		opts.OnReject(r, status, err)
	}
	var params []string
	if opts.ResourceMetadataURL != "" {
		params = append(params, fmt.Sprintf("resource_metadata=%q", opts.ResourceMetadataURL))
	}
	if code != "" {
		params = append(params, fmt.Sprintf("error=%q", code))
	}
	if desc != "" {
		params = append(params, fmt.Sprintf("error_description=%q", desc))
	}
	if code == "insufficient_scope" && len(opts.RequiredScopes) > 0 {
		params = append(params, fmt.Sprintf("scope=%q", strings.Join(opts.RequiredScopes, " ")))
	}
	value := "Bearer"
	if len(params) > 0 {
		value += " " + strings.Join(params, ", ")
	}
	w.Header().Set("WWW-Authenticate", value)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	body := map[string]string{}
	if code == "" {
		body["error"] = "unauthorized"
	} else {
		body["error"] = code
		body["error_description"] = desc
	}
	_ = json.NewEncoder(w).Encode(body)
}
