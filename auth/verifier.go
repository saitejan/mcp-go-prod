package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// JWTConfig configures NewJWTVerifier.
type JWTConfig struct {
	// Issuer must match the token's "iss" claim exactly. Required.
	Issuer string
	// Audience must appear in the token's "aud" claim. Required. Per the MCP
	// authorization spec this is your server's canonical URL, so tokens
	// minted for another service are rejected.
	Audience string
	// JWKSURL is where the authorization server publishes its signing keys.
	// Required.
	JWKSURL string
	// Algorithms lists the accepted signing algorithms. Default: RS256, ES256.
	// HMAC and "none" are never accepted.
	Algorithms []string
	// Leeway allows for clock skew on exp, nbf and iat. Default: 30s.
	Leeway time.Duration
	// HTTPClient fetches the JWKS. Default: a client with a 10s timeout.
	HTTPClient *http.Client
	// CacheTTL is how long a fetched JWKS is trusted. Default: 1h.
	CacheTTL time.Duration
	// MinRefresh is the shortest gap between refetches caused by an unknown
	// key id. Default: 30s.
	MinRefresh time.Duration
	// Now overrides the clock, for tests.
	Now func() time.Time
}

type jwtVerifier struct {
	cfg  JWTConfig
	keys *jwksCache
}

// NewJWTVerifier returns a Verifier for JWT access tokens signed by an OAuth
// authorization server that publishes a JWKS (Auth0, Okta, Keycloak, Entra ID,
// Cognito, Logto and most others).
func NewJWTVerifier(cfg JWTConfig) (Verifier, error) {
	if cfg.Issuer == "" || cfg.Audience == "" || cfg.JWKSURL == "" {
		return nil, errors.New("auth: Issuer, Audience and JWKSURL are required")
	}
	if len(cfg.Algorithms) == 0 {
		cfg.Algorithms = []string{"RS256", "ES256"}
	}
	for _, a := range cfg.Algorithms {
		if strings.HasPrefix(a, "HS") || strings.EqualFold(a, "none") {
			return nil, fmt.Errorf("auth: algorithm %q is not allowed for access tokens", a)
		}
	}
	if cfg.Leeway == 0 {
		cfg.Leeway = 30 * time.Second
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.CacheTTL == 0 {
		cfg.CacheTTL = time.Hour
	}
	if cfg.MinRefresh == 0 {
		cfg.MinRefresh = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &jwtVerifier{
		cfg: cfg,
		keys: &jwksCache{
			url:        cfg.JWKSURL,
			client:     cfg.HTTPClient,
			ttl:        cfg.CacheTTL,
			minRefresh: cfg.MinRefresh,
			now:        cfg.Now,
		},
	}, nil
}

func (v *jwtVerifier) Verify(ctx context.Context, raw string) (*Claims, error) {
	mc := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(raw, mc, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		k, err := v.keys.get(ctx, kid)
		if err != nil {
			return nil, err
		}
		if k.alg != "" && k.alg != t.Method.Alg() {
			return nil, fmt.Errorf("key %q is for %s, token uses %s", kid, k.alg, t.Method.Alg())
		}
		return k.key, nil
	},
		jwt.WithValidMethods(v.cfg.Algorithms),
		jwt.WithIssuer(v.cfg.Issuer),
		jwt.WithAudience(v.cfg.Audience),
		jwt.WithLeeway(v.cfg.Leeway),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(v.cfg.Now),
	)
	if err != nil {
		if errors.Is(err, ErrInvalidToken) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}
	return claimsFromMap(mc), nil
}

func claimsFromMap(mc jwt.MapClaims) *Claims {
	c := &Claims{Extra: map[string]any(mc)}
	c.Subject, _ = mc.GetSubject()
	c.Issuer, _ = mc.GetIssuer()
	c.Audience, _ = mc.GetAudience()
	if exp, _ := mc.GetExpirationTime(); exp != nil {
		c.ExpiresAt = exp.Time
	}
	if id, ok := mc["client_id"].(string); ok {
		c.ClientID = id
	} else if azp, ok := mc["azp"].(string); ok {
		c.ClientID = azp
	}
	c.Scopes = scopesFrom(mc["scope"])
	if len(c.Scopes) == 0 {
		c.Scopes = scopesFrom(mc["scp"])
	}
	return c
}

func scopesFrom(v any) []string {
	switch s := v.(type) {
	case string:
		return strings.Fields(s)
	case []any:
		out := make([]string, 0, len(s))
		for _, x := range s {
			if str, ok := x.(string); ok && str != "" {
				out = append(out, str)
			}
		}
		return out
	case []string:
		return s
	}
	return nil
}

// StaticTokens returns a Verifier that accepts a fixed set of tokens, for
// local development, tests and internal service-to-service calls. Each token
// maps to the claims a request with it gets. Comparison is constant time.
func StaticTokens(tokens map[string]Claims) Verifier {
	type entry struct {
		sum    [32]byte
		claims Claims
	}
	entries := make([]entry, 0, len(tokens))
	for tok, c := range tokens {
		entries = append(entries, entry{sha256.Sum256([]byte(tok)), c})
	}
	return VerifierFunc(func(_ context.Context, raw string) (*Claims, error) {
		sum := sha256.Sum256([]byte(raw))
		var found *Claims
		for i := range entries {
			if subtle.ConstantTimeCompare(sum[:], entries[i].sum[:]) == 1 {
				c := entries[i].claims
				found = &c
			}
		}
		if found == nil {
			return nil, fmt.Errorf("%w: unknown token", ErrInvalidToken)
		}
		return found, nil
	})
}
