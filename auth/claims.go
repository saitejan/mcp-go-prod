// Package auth verifies OAuth 2.1 bearer tokens for mcp-go servers that run
// over Streamable HTTP.
//
// mcp-go already serves Protected Resource Metadata (RFC 9728), which tells
// clients where to get a token. This package does the other half: it checks
// the token on every request, answers with the right 401 or 403 and
// WWW-Authenticate header, and hands the verified claims to tool handlers.
package auth

import (
	"context"
	"errors"
	"slices"
	"time"
)

// Claims are the verified facts about the caller, taken from the access token.
type Claims struct {
	// Subject is the "sub" claim: the user or service the token was issued to.
	Subject string
	// Issuer is the "iss" claim.
	Issuer string
	// Audience is the "aud" claim.
	Audience []string
	// ClientID is the "client_id" claim, or "azp" when client_id is absent.
	ClientID string
	// Scopes come from "scope" (space separated) or "scp" (string or list).
	Scopes []string
	// ExpiresAt is the "exp" claim. Zero for static tokens.
	ExpiresAt time.Time
	// Extra holds every claim in the token, for anything not mapped above.
	Extra map[string]any
}

// HasScopes reports whether the claims carry every scope given.
func (c *Claims) HasScopes(scopes ...string) bool {
	if c == nil {
		return len(scopes) == 0
	}
	for _, s := range scopes {
		if !slices.Contains(c.Scopes, s) {
			return false
		}
	}
	return true
}

// Missing returns the scopes from want that the claims don't carry.
func (c *Claims) Missing(want ...string) []string {
	var out []string
	for _, s := range want {
		if c == nil || !slices.Contains(c.Scopes, s) {
			out = append(out, s)
		}
	}
	return out
}

// Verifier checks a raw bearer token and returns its claims.
type Verifier interface {
	Verify(ctx context.Context, token string) (*Claims, error)
}

// VerifierFunc adapts a function to the Verifier interface.
type VerifierFunc func(ctx context.Context, token string) (*Claims, error)

// Verify calls f.
func (f VerifierFunc) Verify(ctx context.Context, token string) (*Claims, error) {
	return f(ctx, token)
}

// ErrInvalidToken is wrapped by every error a Verifier in this package
// returns for a token that must be rejected.
var ErrInvalidToken = errors.New("invalid token")

type claimsKey struct{}

// WithClaims returns a copy of ctx that carries c.
func WithClaims(ctx context.Context, c *Claims) context.Context {
	return context.WithValue(ctx, claimsKey{}, c)
}

// ClaimsFromContext returns the claims that Middleware stored for this request.
func ClaimsFromContext(ctx context.Context) (*Claims, bool) {
	c, ok := ctx.Value(claimsKey{}).(*Claims)
	return c, ok && c != nil
}
