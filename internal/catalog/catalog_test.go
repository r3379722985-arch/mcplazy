package catalog

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestSearchPruneAndTokenSavings(t *testing.T) {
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
	reloaded.Prune(
		func(srv string) bool { return srv == "fs" || srv == "github" },
		func(srv, tool string) bool { return tool != "delete_file" },
	)
	if !reloaded.HasServer("fs") || reloaded.ToolCount("fs") != 1 {
		t.Fatalf("expected 1 cached tool for fs after prune, got %d", reloaded.ToolCount("fs"))
	}

	res := reloaded.Search("read_file", "", false, 10)
	if len(res) == 0 || res[0].Name != "read_file" {
		t.Fatalf("expected read_file as top hit, got %+v", res)
	}
	if len(res[0].InputSchema) != 0 {
		t.Fatalf("expected schema omitted when includeSchema=false")
	}

	empty := reloaded.Search("delete_file", "", false, 10)
	if empty == nil || len(empty) != 0 {
		t.Fatalf("expected pruned tool not returned, got %#v", empty)
	}

	resWithSchema := reloaded.Search("issue", "github", true, 10)
	if len(resWithSchema) != 1 || len(resWithSchema[0].InputSchema) == 0 {
		t.Fatalf("expected schema included for github issue tool, got %+v", resWithSchema)
	}

	// Repeated schema search for the same tool must not double-count loaded tokens.
	firstStats := reloaded.TokenSavings()
	_ = reloaded.Search("issue", "github", true, 10)
	secondStats := reloaded.TokenSavings()
	if firstStats.LoadedSchemaTokens != secondStats.LoadedSchemaTokens {
		t.Fatalf("expected deduplicated loaded tokens, got %d vs %d", firstStats.LoadedSchemaTokens, secondStats.LoadedSchemaTokens)
	}
	if secondStats.FullCatalogTokens <= 0 {
		t.Fatalf("expected positive full catalog tokens, got %+v", secondStats)
	}
}
