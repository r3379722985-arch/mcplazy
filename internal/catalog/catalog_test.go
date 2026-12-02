package catalog

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestSearchPruneIDFAndTokenSavings(t *testing.T) {
	cachePath := filepath.Join(t.TempDir(), "tools_cache.json")
	tags := map[string][]string{
		"fs":     {"file", "disk"},
		"github": {"git", "repo"},
	}
	c := New(cachePath, tags, 1200)

	err := c.UpdateServer("fs", []Tool{
		{
			Name:        "read_file",
			Description: "Read a file from disk",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}},"required":["path"]}`),
		},
		{
			Name:        "list_files",
			Description: "List files in directory",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`),
		},
		{
			Name:        "delete_file",
			Description: "Delete a file from disk",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"path":{"type":"string"}}}`),
		},
	})
	if err != nil {
		t.Fatalf("UpdateServer fs: %v", err)
	}

	err = c.UpdateServer("github", []Tool{
		{
			Name:        "list_issues",
			Description: "List GitHub issues in a repository",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"repo":{"type":"string"}}}`),
		},
		{
			Name:        "create_issue",
			Description: "Create a GitHub issue in a repository",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"repo":{"type":"string"},"title":{"type":"string"},"body":{"type":"string"}}}`),
		},
	})
	if err != nil {
		t.Fatalf("UpdateServer github: %v", err)
	}

	// Reload from disk and prune denied tool.
	reloaded := New(cachePath, tags, 400)
	changed := reloaded.Prune(
		func(srv string) bool { return srv == "fs" || srv == "github" },
		func(srv, tool string) bool { return tool != "delete_file" },
	)
	if !changed {
		t.Fatalf("expected Prune to report changed=true")
	}
	if !reloaded.HasServer("fs") || reloaded.ToolCount("fs") != 2 {
		t.Fatalf("expected 2 cached tools for fs after prune, got %d", reloaded.ToolCount("fs"))
	}

	// Strict multi-token AND: "delete_file" (tokens: delete, file) must NOT return read_file or list_files.
	empty := reloaded.Search("delete_file", "", false, 10)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected pruned tool not returned on multi-token query, got %#v", empty)
	}

	// Multi-token AND match: "read disk" matches read_file (name + desc), not list_files.
	andRes := reloaded.Search("read disk", "", false, 10)
	if len(andRes) != 1 || andRes[0].Name != "read_file" {
		t.Fatalf("expected only read_file for 'read disk', got %+v", andRes)
	}

	resWithSchema := reloaded.Search("create issue", "github", true, 10)
	if len(resWithSchema) != 1 || len(resWithSchema[0].InputSchema) == 0 {
		t.Fatalf("expected schema included for github create_issue, got %+v", resWithSchema)
	}

	// Repeated schema search for the same tool must not double-count loaded tokens.
	firstStats := reloaded.TokenSavings()
	_ = reloaded.Search("create issue", "github", true, 10)
	secondStats := reloaded.TokenSavings()
	if firstStats.LoadedSchemaTokens != secondStats.LoadedSchemaTokens {
		t.Fatalf("expected deduplicated loaded tokens, got %d vs %d", firstStats.LoadedSchemaTokens, secondStats.LoadedSchemaTokens)
	}
	if secondStats.FullCatalogTokens <= 0 {
		t.Fatalf("expected positive full catalog tokens, got %+v", secondStats)
	}

	// Small catalog with large meta-tool footprint exposes negative savings honestly.
	small := New("", tags, 4000)
	_ = small.UpdateServer("fs", []Tool{{Name: "ping", Description: "Ping"}})
	negStats := small.TokenSavings()
	if negStats.SavedTokens >= 0 {
		t.Fatalf("expected negative SavedTokens for tiny catalog, got %+v", negStats)
	}
}
