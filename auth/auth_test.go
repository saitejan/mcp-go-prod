package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testIssuer   = "https://auth.example.com/"
	testAudience = "https://mcp.example.com/mcp"
)

type jwksServer struct {
	*httptest.Server
	body    atomic.Value // []byte
	fetches atomic.Int32
}

func newJWKSServer(t *testing.T, keys ...map[string]string) *jwksServer {
	t.Helper()
	s := &jwksServer{}
	s.set(keys...)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.fetches.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.body.Load().([]byte))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *jwksServer) set(keys ...map[string]string) {
	b, _ := json.Marshal(map[string]any{"keys": keys})
	s.body.Store(b)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func rsaJWK(kid string, k *rsa.PrivateKey) map[string]string {
	return map[string]string{
		"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
		"n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes()),
	}
}

func ecJWK(t *testing.T, kid string, k *ecdsa.PrivateKey) map[string]string {
	t.Helper()
	pt, err := k.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"kty": "EC", "kid": kid, "crv": "P-256", "alg": "ES256",
		"x": b64(pt[1:33]), "y": b64(pt[33:]),
	}
}

func sign(t *testing.T, method jwt.SigningMethod, kid string, key any, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(method, claims)
	if kid != "" {
		tok.Header["kid"] = kid
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func goodClaims(now time.Time) jwt.MapClaims {
	return jwt.MapClaims{
		"iss": testIssuer, "aud": testAudience, "sub": "user-1",
		"exp": now.Add(time.Hour).Unix(), "iat": now.Unix(),
		"scope": "notes:read notes:write", "client_id": "cli-123",
	}
}

func mustRSA(t *testing.T) *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newVerifier(t *testing.T, url string, now func() time.Time) Verifier {
	t.Helper()
	v, err := NewJWTVerifier(JWTConfig{Issuer: testIssuer, Audience: testAudience, JWKSURL: url, Now: now, MinRefresh: time.Nanosecond})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestJWTVerifier(t *testing.T) {
	rsaKey := mustRSA(t)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	js := newJWKSServer(t, rsaJWK("r1", rsaKey), ecJWK(t, "e1", ecKey))
	now := time.Now()
	v := newVerifier(t, js.URL, func() time.Time { return now })
	ctx := context.Background()

	t.Run("rs256 ok", func(t *testing.T) {
		c, err := v.Verify(ctx, sign(t, jwt.SigningMethodRS256, "r1", rsaKey, goodClaims(now)))
		if err != nil {
			t.Fatal(err)
		}
		if c.Subject != "user-1" || c.ClientID != "cli-123" || !c.HasScopes("notes:read", "notes:write") {
			t.Fatalf("claims = %+v", c)
		}
	})
	t.Run("es256 ok with scp list", func(t *testing.T) {
		mc := goodClaims(now)
		delete(mc, "scope")
		mc["scp"] = []string{"notes:read"}
		c, err := v.Verify(ctx, sign(t, jwt.SigningMethodES256, "e1", ecKey, mc))
		if err != nil {
			t.Fatal(err)
		}
		if !c.HasScopes("notes:read") || c.HasScopes("notes:write") {
			t.Fatalf("scopes = %v", c.Scopes)
		}
	})

	bad := map[string]func() string{
		"expired": func() string {
			mc := goodClaims(now)
			mc["exp"] = now.Add(-time.Hour).Unix()
			return sign(t, jwt.SigningMethodRS256, "r1", rsaKey, mc)
		},
		"no exp": func() string {
			mc := goodClaims(now)
			delete(mc, "exp")
			return sign(t, jwt.SigningMethodRS256, "r1", rsaKey, mc)
		},
		"wrong audience": func() string {
			mc := goodClaims(now)
			mc["aud"] = "https://other.example.com"
			return sign(t, jwt.SigningMethodRS256, "r1", rsaKey, mc)
		},
		"wrong issuer": func() string {
			mc := goodClaims(now)
			mc["iss"] = "https://evil.example.com/"
			return sign(t, jwt.SigningMethodRS256, "r1", rsaKey, mc)
		},
		"signed by another key": func() string {
			return sign(t, jwt.SigningMethodRS256, "r1", mustRSA(t), goodClaims(now))
		},
		"hmac with public key bytes": func() string {
			return sign(t, jwt.SigningMethodHS256, "r1", rsaKey.N.Bytes(), goodClaims(now))
		},
		"alg none": func() string {
			return sign(t, jwt.SigningMethodNone, "r1", jwt.UnsafeAllowNoneSignatureType, goodClaims(now))
		},
		"key alg mismatch": func() string {
			// e1 is published for ES256; an RS256 header naming it must fail.
			return sign(t, jwt.SigningMethodRS256, "e1", rsaKey, goodClaims(now))
		},
		"garbage": func() string { return "not.a.jwt" },
	}
	for name, mk := range bad {
		t.Run(name, func(t *testing.T) {
			_, err := v.Verify(ctx, mk())
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("err = %v, want ErrInvalidToken", err)
			}
		})
	}
}

func TestJWKSRotation(t *testing.T) {
	old, rotated := mustRSA(t), mustRSA(t)
	js := newJWKSServer(t, rsaJWK("old", old))
	now := time.Now()
	v := newVerifier(t, js.URL, time.Now)
	ctx := context.Background()

	if _, err := v.Verify(ctx, sign(t, jwt.SigningMethodRS256, "old", old, goodClaims(now))); err != nil {
		t.Fatal(err)
	}
	js.set(rsaJWK("new", rotated))
	if _, err := v.Verify(ctx, sign(t, jwt.SigningMethodRS256, "new", rotated, goodClaims(now))); err != nil {
		t.Fatalf("after rotation: %v", err)
	}
	if got := js.fetches.Load(); got != 2 {
		t.Fatalf("fetches = %d, want 2", got)
	}
}

func TestJWKSRefreshIsRateLimited(t *testing.T) {
	k := mustRSA(t)
	js := newJWKSServer(t, rsaJWK("k", k))
	now := time.Now()
	v, err := NewJWTVerifier(JWTConfig{Issuer: testIssuer, Audience: testAudience, JWKSURL: js.URL,
		Now: func() time.Time { return now }, MinRefresh: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := 0; i < 20; i++ {
		_, _ = v.Verify(ctx, sign(t, jwt.SigningMethodRS256, "unknown", k, goodClaims(now)))
	}
	if got := js.fetches.Load(); got != 1 {
		t.Fatalf("fetches = %d, want 1 (unknown kids must not hammer the JWKS)", got)
	}
}

func TestNewJWTVerifierRejectsHMAC(t *testing.T) {
	_, err := NewJWTVerifier(JWTConfig{Issuer: "i", Audience: "a", JWKSURL: "u", Algorithms: []string{"HS256"}})
	if err == nil {
		t.Fatal("HS256 accepted")
	}
	if _, err := NewJWTVerifier(JWTConfig{Issuer: "i"}); err == nil {
		t.Fatal("missing fields accepted")
	}
}

func TestStaticTokens(t *testing.T) {
	v := StaticTokens(map[string]Claims{"secret": {Subject: "svc", Scopes: []string{"a"}}})
	c, err := v.Verify(context.Background(), "secret")
	if err != nil || c.Subject != "svc" {
		t.Fatalf("c=%v err=%v", c, err)
	}
	if _, err := v.Verify(context.Background(), "secreT"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err = %v", err)
	}
}

func TestMiddleware(t *testing.T) {
	v := StaticTokens(map[string]Claims{
		"full":  {Subject: "u", Scopes: []string{"mcp"}},
		"empty": {Subject: "u"},
	})
	var rejected []int
	h := Middleware(v, Options{
		ResourceMetadataURL: "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
		RequiredScopes:      []string{"mcp"},
		OnReject:            func(_ *http.Request, status int, _ error) { rejected = append(rejected, status) },
	})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, ok := ClaimsFromContext(r.Context())
		if !ok {
			t.Error("no claims in context")
		}
		_, _ = w.Write([]byte(c.Subject))
	}))

	do := func(method, authz, query string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "/mcp"+query, nil)
		if authz != "" {
			r.Header.Set("Authorization", authz)
		}
		if method == http.MethodOptions {
			r.Header.Set("Access-Control-Request-Method", "POST")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}

	w := do("POST", "", "")
	if w.Code != 401 {
		t.Fatalf("missing: %d", w.Code)
	}
	wa := w.Header().Get("WWW-Authenticate")
	if !strings.Contains(wa, `resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`) || strings.Contains(wa, "error=") {
		t.Fatalf("missing-token header = %q", wa)
	}

	if w := do("POST", "Bearer nope", ""); w.Code != 401 || !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="invalid_token"`) {
		t.Fatalf("invalid: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
	if w := do("POST", "Bearer empty", ""); w.Code != 403 || !strings.Contains(w.Header().Get("WWW-Authenticate"), `scope="mcp"`) {
		t.Fatalf("scope: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
	if w := do("POST", "", "?access_token=full"); w.Code != 401 {
		t.Fatalf("query token accepted: %d", w.Code)
	}
	if w := do("POST", "Basic full", ""); w.Code != 401 {
		t.Fatalf("basic scheme accepted: %d", w.Code)
	}
	if w := do("POST", "bearer full", ""); w.Code != 200 || w.Body.String() != "u" {
		t.Fatalf("ok: %d %q", w.Code, w.Body.String())
	}
	if len(rejected) != 5 {
		t.Fatalf("OnReject calls = %v", rejected)
	}
}

func TestMiddlewarePassesPreflight(t *testing.T) {
	called := false
	h := Middleware(StaticTokens(nil), Options{})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	r := httptest.NewRequest(http.MethodOptions, "/mcp", nil)
	r.Header.Set("Access-Control-Request-Method", "POST")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if !called {
		t.Fatal("preflight was blocked")
	}
}
