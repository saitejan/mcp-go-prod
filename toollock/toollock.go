// Package toollock keeps a checked-in snapshot of an mcp-go server's tool
// definitions and fails a test when they change.
//
// A tool's name, description and schemas are what the model reads, so a
// changed description is a changed prompt. A lock file turns every such
// change into a reviewable diff in a pull request, and catches accidental or
// injected edits (the "rug pull" problem) before they ship.
//
//	func TestToolsLocked(t *testing.T) {
//		toollock.Check(t, newServer(), "testdata/tools.lock.json")
//	}
//
// Run with TOOLLOCK_UPDATE=1 to write or refresh the lock file.
package toollock

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// UpdateEnv is the environment variable that makes Check rewrite the lock file.
const UpdateEnv = "TOOLLOCK_UPDATE"

// Version is the lock file format version.
const Version = 1

type lockFile struct {
	Version int                        `json:"version"`
	Tools   map[string]json.RawMessage `json:"tools"`
}

// Snapshot returns the lock file contents for every tool registered on s:
// stable, indented JSON with tools sorted by name. The _meta field is left
// out because servers often put build or runtime details there.
func Snapshot(s *server.MCPServer) ([]byte, error) {
	reg := s.ListTools()
	tools := make([]mcp.Tool, 0, len(reg))
	for _, st := range reg {
		tools = append(tools, st.Tool)
	}
	return SnapshotTools(tools)
}

// SnapshotTools is Snapshot for a plain list of tool definitions, such as the
// result of a tools/list call to a server written in any language.
func SnapshotTools(tools []mcp.Tool) ([]byte, error) {
	lf := lockFile{Version: Version, Tools: map[string]json.RawMessage{}}
	for _, t := range tools {
		if _, dup := lf.Tools[t.Name]; dup {
			return nil, fmt.Errorf("toollock: duplicate tool name %q", t.Name)
		}
		canon, err := canonical(t)
		if err != nil {
			return nil, fmt.Errorf("toollock: tool %q: %w", t.Name, err)
		}
		lf.Tools[t.Name] = canon
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(lf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// canonical marshals a tool, drops _meta, and re-marshals through a generic
// value so that map keys come out sorted.
func canonical(t mcp.Tool) (json.RawMessage, error) {
	b, err := json.Marshal(t)
	if err != nil {
		return nil, err
	}
	var v map[string]any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	delete(v, "_meta")
	return json.Marshal(v)
}

// Change describes how one tool differs from the lock file.
type Change struct {
	Tool string
	// Kind is "added", "removed" or "changed".
	Kind string
	// Fields lists the top-level fields that changed, such as "description"
	// or "inputSchema". Empty for added and removed tools.
	Fields []string
}

func (c Change) String() string {
	if c.Kind == "changed" {
		return fmt.Sprintf("%s: changed %s", c.Tool, strings.Join(c.Fields, ", "))
	}
	return fmt.Sprintf("%s: %s", c.Tool, c.Kind)
}

// Diff compares two lock files and lists the changes, sorted by tool name.
func Diff(locked, current []byte) ([]Change, error) {
	var a, b lockFile
	if err := json.Unmarshal(locked, &a); err != nil {
		return nil, fmt.Errorf("toollock: reading lock file: %w", err)
	}
	if err := json.Unmarshal(current, &b); err != nil {
		return nil, fmt.Errorf("toollock: reading snapshot: %w", err)
	}
	if a.Version != Version {
		return nil, fmt.Errorf("toollock: lock file version %d, want %d (rerun with %s=1)", a.Version, Version, UpdateEnv)
	}
	names := map[string]bool{}
	for n := range a.Tools {
		names[n] = true
	}
	for n := range b.Tools {
		names[n] = true
	}
	var changes []Change
	for _, n := range slices.Sorted(maps.Keys(names)) {
		old, inOld := a.Tools[n]
		cur, inCur := b.Tools[n]
		switch {
		case !inOld:
			changes = append(changes, Change{Tool: n, Kind: "added"})
		case !inCur:
			changes = append(changes, Change{Tool: n, Kind: "removed"})
		default:
			fields, err := changedFields(old, cur)
			if err != nil {
				return nil, fmt.Errorf("toollock: tool %q: %w", n, err)
			}
			if len(fields) > 0 {
				changes = append(changes, Change{Tool: n, Kind: "changed", Fields: fields})
			}
		}
	}
	return changes, nil
}

func changedFields(a, b json.RawMessage) ([]string, error) {
	var ma, mb map[string]json.RawMessage
	if err := json.Unmarshal(a, &ma); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &mb); err != nil {
		return nil, err
	}
	keys := map[string]bool{}
	for k := range ma {
		keys[k] = true
	}
	for k := range mb {
		keys[k] = true
	}
	var out []string
	for _, k := range slices.Sorted(maps.Keys(keys)) {
		if !jsonEqual(ma[k], mb[k]) {
			out = append(out, k)
		}
	}
	return out, nil
}

func jsonEqual(a, b json.RawMessage) bool {
	if len(a) == 0 || len(b) == 0 {
		return len(a) == len(b)
	}
	var va, vb any
	if json.Unmarshal(a, &va) != nil || json.Unmarshal(b, &vb) != nil {
		return bytes.Equal(a, b)
	}
	ca, _ := json.Marshal(va)
	cb, _ := json.Marshal(vb)
	return bytes.Equal(ca, cb)
}

// Check compares the tools on s with the lock file at path and reports every
// difference as a test failure. With TOOLLOCK_UPDATE=1 it writes the lock
// file instead and creates any missing directories.
func Check(t testing.TB, s *server.MCPServer, path string) {
	t.Helper()
	snap, err := Snapshot(s)
	if err != nil {
		t.Fatal(err)
	}
	CheckSnapshot(t, snap, path)
}

// CheckSnapshot is Check for a snapshot made with SnapshotTools.
func CheckSnapshot(t testing.TB, snap []byte, path string) {
	t.Helper()
	if os.Getenv(UpdateEnv) != "" {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, snap, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("toollock: wrote %s", path)
		return
	}
	locked, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		t.Fatalf("toollock: %s does not exist; run the test with %s=1 to create it", path, UpdateEnv)
	}
	if err != nil {
		t.Fatal(err)
	}
	changes, err := Diff(locked, snap)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) == 0 {
		return
	}
	lines := make([]string, len(changes))
	for i, c := range changes {
		lines[i] = "  " + c.String()
	}
	t.Errorf("toollock: tool definitions differ from %s:\n%s\nReview the change, then rerun with %s=1 to accept it.",
		path, strings.Join(lines, "\n"), UpdateEnv)
}
