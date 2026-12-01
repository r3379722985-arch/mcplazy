package catalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Tool represents an MCP tool definition cached from a downstream server.
type Tool struct {
	Server      string          `json:"server"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

// ServerCache stores cached tools for a single server.
type ServerCache struct {
	UpdatedAt time.Time `json:"updatedAt"`
	Tools     []Tool    `json:"tools"`
}

type diskCache struct {
	Version int                    `json:"version"`
	Servers map[string]ServerCache `json:"servers"`
}

// SearchResult is a ranked tool match returned by search_tools.
type SearchResult struct {
	Server      string          `json:"server"`
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
	Score       int             `json:"score"`
}

// TokenStats estimates context tokens saved by lazy loading.
// SavedTokens may be negative when the total downstream catalog is smaller than the meta-tools.
type TokenStats struct {
	FullCatalogTokens  int     `json:"full_catalog_tokens_est"`
	MetaToolsTokens    int     `json:"meta_tools_tokens_est"`
	LoadedSchemaTokens int     `json:"loaded_schema_tokens_est"`
	SavedTokens        int     `json:"saved_tokens_est"`
	SavedPercent       float64 `json:"saved_percent"`
}

// Catalog manages the local tool index, keyword search, and token savings estimation.
type Catalog struct {
	mu          sync.RWMutex
	saveMu      sync.Mutex
	cachePath   string
	stderrSink  io.Writer
	servers     map[string]ServerCache
	serverTags  map[string][]string
	metaTokens  int
	loadedTools map[string]int // key: "server\x00tool" -> schema byte footprint
}

// New creates a Catalog and loads any existing disk cache (ignoring missing files).
func New(cachePath string, serverTags map[string][]string, metaToolsBytes int, stderrSink ...io.Writer) *Catalog {
	var sink io.Writer
	if len(stderrSink) > 0 {
		sink = stderrSink[0]
	}
	c := &Catalog{
		cachePath:   cachePath,
		stderrSink:  sink,
		servers:     make(map[string]ServerCache),
		serverTags:  serverTags,
		metaTokens:  estimateTokens(metaToolsBytes),
		loadedTools: make(map[string]int),
	}
	if err := c.Load(); err != nil && !errors.Is(err, os.ErrNotExist) && c.stderrSink != nil {
		fmt.Fprintf(c.stderrSink, "[mcplazy] warning: ignoring unreadable cache %q: %v\n", cachePath, err)
	}
	return c
}

// Load reads cached tool definitions from disk if present.
func (c *Catalog) Load() error {
	if c.cachePath == "" {
		return nil
	}
	data, err := os.ReadFile(c.cachePath)
	if err != nil {
		return err
	}
	var dc diskCache
	if err := json.Unmarshal(data, &dc); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if dc.Servers != nil {
		c.servers = dc.Servers
	}
	return nil
}

// Prune removes removed/disabled servers and policy-blocked tools from the in-memory index.
func (c *Catalog) Prune(serverAllowed func(server string) bool, toolAllowed func(server, tool string) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for srv, sc := range c.servers {
		if serverAllowed != nil && !serverAllowed(srv) {
			delete(c.servers, srv)
			continue
		}
		if toolAllowed != nil {
			filtered := make([]Tool, 0, len(sc.Tools))
			for _, t := range sc.Tools {
				if toolAllowed(srv, t.Name) {
					filtered = append(filtered, t)
				}
			}
			sc.Tools = filtered
			c.servers[srv] = sc
		}
	}
}

// Save writes the current tool cache atomically to disk.
func (c *Catalog) Save() error {
	if c.cachePath == "" {
		return nil
	}
	c.saveMu.Lock()
	defer c.saveMu.Unlock()

	c.mu.RLock()
	dc := diskCache{
		Version: 1,
		Servers: c.servers,
	}
	data, err := json.MarshalIndent(dc, "", "  ")
	c.mu.RUnlock()
	if err != nil {
		return err
	}

	dir := filepath.Dir(c.cachePath)
	if dir == "" {
		dir = "."
	}
	if dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	f, err := os.CreateTemp(dir, "tools_cache-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, c.cachePath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// UpdateServer replaces the cached tools for a server and persists to disk.
func (c *Catalog) UpdateServer(server string, tools []Tool) error {
	cloned := make([]Tool, len(tools))
	copy(cloned, tools)
	for i := range cloned {
		cloned[i].Server = server
	}
	c.mu.Lock()
	c.servers[server] = ServerCache{
		UpdatedAt: time.Now().UTC(),
		Tools:     cloned,
	}
	prefix := server + "\x00"
	for k := range c.loadedTools {
		if strings.HasPrefix(k, prefix) {
			delete(c.loadedTools, k)
		}
	}
	c.mu.Unlock()
	return c.Save()
}

// HasServer reports whether a server has cached tool metadata.
func (c *Catalog) HasServer(server string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.servers[server]
	return ok
}

// ToolCount returns the number of cached tools for a server.
func (c *Catalog) ToolCount(server string) int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.servers[server].Tools)
}

// Search performs AND-matched keyword scoring across cached tools.
func (c *Catalog) Search(query, serverFilter string, includeSchema bool, limit int) []SearchResult {
	if limit <= 0 {
		limit = 20
	}
	exactQuery := strings.ToLower(strings.TrimSpace(query))
	tokens := tokenize(exactQuery)

	c.mu.RLock()
	results := make([]SearchResult, 0)
	for srvName, sc := range c.servers {
		if serverFilter != "" && srvName != serverFilter {
			continue
		}
		tags := strings.ToLower(strings.Join(c.serverTags[srvName], " "))
		for _, t := range sc.Tools {
			score := scoreTool(t, tags, exactQuery, tokens)
			if len(tokens) > 0 && score == 0 {
				continue
			}
			item := SearchResult{
				Server:      srvName,
				Name:        t.Name,
				Description: t.Description,
				Score:       score,
			}
			if includeSchema {
				item.InputSchema = t.InputSchema
			}
			results = append(results, item)
		}
	}
	c.mu.RUnlock()

	sort.Slice(results, func(i, j int) bool {
		if results[i].Score != results[j].Score {
			return results[i].Score > results[j].Score
		}
		if results[i].Server != results[j].Server {
			return results[i].Server < results[j].Server
		}
		return results[i].Name < results[j].Name
	})

	if len(results) > limit {
		results = results[:limit]
	}

	if includeSchema && len(results) > 0 {
		c.mu.Lock()
		for _, r := range results {
			key := r.Server + "\x00" + r.Name
			c.loadedTools[key] = len(r.Name) + len(r.Description) + len(r.InputSchema) + 32
		}
		c.mu.Unlock()
	}

	return results
}

// TokenSavings computes estimated context tokens saved vs exposing all downstream tools upfront.
func (c *Catalog) TokenSavings() TokenStats {
	c.mu.RLock()
	defer c.mu.RUnlock()

	var fullBytes int
	for _, sc := range c.servers {
		for _, t := range sc.Tools {
			fullBytes += len(t.Name) + len(t.Description) + len(t.InputSchema) + 32
		}
	}

	var loadedBytes int
	for _, b := range c.loadedTools {
		loadedBytes += b
	}

	fullTokens := estimateTokens(fullBytes)
	loadedTokens := estimateTokens(loadedBytes)
	actualTokens := c.metaTokens + loadedTokens
	saved := fullTokens - actualTokens
	var pct float64
	if fullTokens > 0 {
		pct = float64(saved) / float64(fullTokens) * 100
	}
	return TokenStats{
		FullCatalogTokens:  fullTokens,
		MetaToolsTokens:    c.metaTokens,
		LoadedSchemaTokens: loadedTokens,
		SavedTokens:        saved,
		SavedPercent:       pct,
	}
}

func estimateTokens(byteLen int) int {
	if byteLen <= 0 {
		return 0
	}
	// Heuristic: ~4 bytes per token for English/JSON schemas.
	return (byteLen + 3) / 4
}

func tokenize(q string) []string {
	if q == "" {
		return nil
	}
	return strings.FieldsFunc(q, func(r rune) bool {
		return r == ' ' || r == '_' || r == '-' || r == '.' || r == '/' || r == ','
	})
}

func scoreTool(t Tool, serverTags, exactQuery string, tokens []string) int {
	if len(tokens) == 0 {
		return 1
	}
	name := strings.ToLower(t.Name)
	desc := strings.ToLower(t.Description)
	srv := strings.ToLower(t.Server)

	score := 0
	if exactQuery != "" && name == exactQuery {
		score += 30
	}

	matchedTokens := 0
	for _, tok := range tokens {
		tokMatched := false
		switch {
		case name == tok:
			score += 20
			tokMatched = true
		case strings.HasPrefix(name, tok):
			score += 14
			tokMatched = true
		case strings.Contains(name, tok):
			score += 10
			tokMatched = true
		}
		if strings.Contains(desc, tok) {
			score += 4
			tokMatched = true
		}
		if strings.Contains(srv, tok) || strings.Contains(serverTags, tok) {
			score += 3
			tokMatched = true
		}
		if tokMatched {
			matchedTokens++
		}
	}

	// Require all query tokens to match so pruned/unrelated tools are not returned as false hits.
	if matchedTokens < len(tokens) {
		return 0
	}
	if len(tokens) > 1 {
		score += 15
	}
	return score
}
