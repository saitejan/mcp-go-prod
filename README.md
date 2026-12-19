# mcp-go-prod

Production pieces for [mcp-go](https://github.com/mark3labs/mcp-go) servers: OAuth bearer-token auth, per-tool scopes, an audit log, and a CI check that catches changed tool definitions.

```
go get github.com/saitejan/mcp-go-prod
```

| Package | What it does |
|---|---|
| [`auth`](auth) | Checks the bearer token on every Streamable HTTP request (JWT + JWKS, or static tokens for dev). Answers with the 401/403 and `WWW-Authenticate` header MCP clients expect, and hands verified claims to your tool handlers. |
| `auth.ToolScopes` | Per-tool scopes: hide tools the caller can't use (`Filter`) or refuse them with a clear tool error (`Middleware`). |
| [`audit`](audit) | One structured `slog` line per tool call: tool, caller, client, session, duration, outcome. Argument names and a hash, never values, unless you opt in. |
| [`toollock`](toollock) | A lock file of your tool names, descriptions and schemas. A test fails when any of them change, so every prompt change shows up as a reviewed diff. |

## What mcp-go already gives you

Use these as they are; this module doesn't replace them.

- **Protected Resource Metadata** (RFC 9728): `server.NewProtectedResourceMetadataHandler`.
- **Rate limits**: `server.WithRateLimit`.
- **Tracing**: the `tracing` package and its OpenTelemetry adapter.
- **Panic recovery, input/output schema validation**: `server.WithRecovery`, `server.WithInputSchemaValidation`.

mcp-go advertises where to get a token, but leaves checking it to you. That check, plus scopes, auditing and the tool lock, is what this module adds.

## Quick start

```go
verifier, err := auth.NewJWTVerifier(auth.JWTConfig{
	Issuer:   "https://auth.example.com/",
	Audience: "https://mcp.example.com/mcp", // your server's canonical URL
	JWKSURL:  "https://auth.example.com/.well-known/jwks.json",
})
if err != nil {
	log.Fatal(err)
}

scopes := auth.ToolScopes{
	"list_notes": {"notes:read"},
	"add_note":   {"notes:write"},
}

s := server.NewMCPServer("notes", "1.0.0",
	server.WithToolFilter(scopes.Filter()),
	server.WithToolHandlerMiddleware(audit.Middleware(audit.Options{})),
)
// s.AddTool(...)

mux := http.NewServeMux()
mux.Handle("/.well-known/oauth-protected-resource/mcp", server.NewProtectedResourceMetadataHandler(
	server.ProtectedResourceMetadataConfig{
		Resource:             "https://mcp.example.com/mcp",
		AuthorizationServers: []string{"https://auth.example.com/"},
		ScopesSupported:      scopes.All(),
	}))
mux.Handle("/mcp", auth.Middleware(verifier, auth.Options{
	ResourceMetadataURL: "https://mcp.example.com/.well-known/oauth-protected-resource/mcp",
})(server.NewStreamableHTTPServer(s, server.WithHTTPContextFunc(auth.ContextFunc()))))
```

In a tool handler:

```go
claims, _ := auth.ClaimsFromContext(ctx)
owner := claims.Subject
```

And one test to lock your tools:

```go
func TestToolsLocked(t *testing.T) {
	toollock.Check(t, newServer(), "testdata/tools.lock.json")
}
```

Create or accept changes with `TOOLLOCK_UPDATE=1 go test ./...`.

A full working server is in [`examples/notes`](examples/notes), with an end-to-end test that runs a real mcp-go client against it:

```
go run ./examples/notes -dev-token devtoken
```

## Auth details

- **Algorithms:** RS256 and ES256 by default, configurable. HMAC and `none` are refused at setup.
- **Claims checked:** `iss`, `aud` and `exp` are required; 30s clock leeway by default.
- **Key rotation:** keys are cached for an hour. An unknown key id triggers a refetch, at most once every 30s, so a flood of bad tokens can't hammer your authorization server.
- **Token location:** only the `Authorization` header. Query-string tokens are ignored, as the MCP spec requires.
- **Scopes:** read from `scope` (space separated) or `scp` (string or list).
- **CORS:** preflight `OPTIONS` requests pass through without a token.
- **Responses:** a missing token gets `401` with `resource_metadata`, a bad token gets `401 error="invalid_token"`, and a token missing a required scope gets `403 error="insufficient_scope"`.

`auth.StaticTokens` is for local development, tests and internal service calls. Don't use it for public servers.

## Status

v0.1. The API may change before v1.0. Tested with mcp-go v1.10.0 on Go 1.25+.

Planned: a `toollock` CLI that locks any MCP server over stdio or HTTP, not just Go ones; and per-tool scope checks at the HTTP layer, so clients can do step-up auth. Ideas and issues are welcome.

## Sponsor

<!-- SPONSORS: the button below works once GitHub Sponsors is set up for saitejan. -->
If this saves you time, [sponsoring on GitHub](https://github.com/sponsors/saitejan) keeps it maintained. Company sponsors get priority on issues.

<!-- PAID KIT: add one line linking the paid starter kit once its listing is live. -->

## License

MIT
