package catalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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

// Catalog manages the local tool index, IDF-weighted keyword search, and token savings estimation.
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

// SetServerTags updates server tag metadata (used during hot-reload).
func (c *Catalog) SetServerTags(tags map[string][]string) {
	c.mu.Lock()
	c.serverTags = tags
	c.mu.Unlock()
}

// SetCachePath updates the disk cache target path (used during hot-reload).
func (c *Catalog) SetCachePath(cachePath string) {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	c.mu.Lock()
	c.cachePath = cachePath
	c.mu.Unlock()
}

// Load reads cached tool definitions from disk if present.
func (c *Catalog) Load() error {
	c.mu.RLock()
	cachePath := c.cachePath
	c.mu.RUnlock()
	if cachePath == "" {
		return nil
	}
	data, err := os.ReadFile(cachePath)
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
// Returns true if any cached server or tool entry was removed.
func (c *Catalog) Prune(serverAllowed func(server string) bool, toolAllowed func(server, tool string) bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	changed := false
	for srv, sc := range c.servers {
		if serverAllowed != nil && !serverAllowed(srv) {
			delete(c.servers, srv)
			prefix := srv + "\x00"
			for k := range c.loadedTools {
				if strings.HasPrefix(k, prefix) {
					delete(c.loadedTools, k)
				}
			}
			changed = true
			continue
		}
		if toolAllowed != nil {
			filtered := make([]Tool, 0, len(sc.Tools))
			for _, t := range sc.Tools {
				if toolAllowed(srv, t.Name) {
					filtered = append(filtered, t)
				} else {
					delete(c.loadedTools, srv+"\x00"+t.Name)
					changed = true
				}
			}
			sc.Tools = filtered
			c.servers[srv] = sc
		}
	}
	return changed
}

// Save writes the current tool cache atomically to disk.
func (c *Catalog) Save() error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()

	c.mu.RLock()
	cachePath := c.cachePath
	if cachePath == "" {
		c.mu.RUnlock()
		return nil
	}
	dc := diskCache{
		Version: 1,
		Servers: c.servers,
	}
	data, err := json.MarshalIndent(dc, "", "  ")
	c.mu.RUnlock()
	if err != nil {
		return err
	}

	dir := filepath.Dir(cachePath)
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
	if err := os.Rename(tmpPath, cachePath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// RemoveServer deletes a server's cached tools from memory (caller saves if needed).
func (c *Catalog) RemoveServer(server string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.servers[server]; !ok {
		return false
	}
	delete(c.servers, server)
	prefix := server + "\x00"
	for k := range c.loadedTools {
		if strings.HasPrefix(k, prefix) {
			delete(c.loadedTools, k)
		}
	}
	return true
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

// GetTool returns a cached tool definition by server and tool name, if present.
func (c *Catalog) GetTool(server, name string) (Tool, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	sc, ok := c.servers[server]
	if !ok {
		return Tool{}, false
	}
	for _, t := range sc.Tools {
		if t.Name == name {
			return t, true
		}
	}
	return Tool{}, false
}

// Search performs strict-AND keyword scoring with IDF weighting across cached tools
// and records loaded schema footprints when includeSchema is true.
func (c *Catalog) Search(query, serverFilter string, includeSchema bool, limit int) []SearchResult {
	return c.search(query, serverFilter, includeSchema, limit, true)
}

// SearchReadOnly performs the same search without modifying token-savings loadedTools metrics.
func (c *Catalog) SearchReadOnly(query, serverFilter string, includeSchema bool, limit int) []SearchResult {
	return c.search(query, serverFilter, includeSchema, limit, false)
}

func (c *Catalog) search(query, serverFilter string, includeSchema bool, limit int, trackLoaded bool) []SearchResult {
	if limit <= 0 {
		limit = 20
	}
	exactQuery := strings.ToLower(strings.TrimSpace(query))
	tokens := uniqueTokens(tokenize(exactQuery))

	c.mu.RLock()
	// Compute inverse document frequency weights across candidate tools so rare, specific terms rank higher.
	var totalDocs int
	docFreq := make(map[string]int, len(tokens))
	for srvName, sc := range c.servers {
		if serverFilter != "" && srvName != serverFilter {
			continue
		}
		if len(tokens) == 0 {
			totalDocs += len(sc.Tools)
			continue
		}
		tags := strings.ToLower(strings.Join(c.serverTags[srvName], " "))
		srvLower := strings.ToLower(srvName)
		for _, t := range sc.Tools {
			totalDocs++
			hay := strings.ToLower(t.Name) + " " + strings.ToLower(t.Description) + " " + srvLower + " " + tags
			for _, tok := range tokens {
				if strings.Contains(hay, tok) {
					docFreq[tok]++
				}
			}
		}
	}

	idf := make(map[string]float64, len(tokens))
	for _, tok := range tokens {
		df := docFreq[tok]
		// Smooth BM25-style IDF clamped to [1.0, 2.5].
		w := 1.0
		if totalDocs > 0 && df > 0 {
			w = 1.0 + math.Log(float64(totalDocs+1)/float64(df+1))
			if w > 2.5 {
				w = 2.5
			}
		}
		idf[tok] = w
	}

	results := make([]SearchResult, 0)
	for srvName, sc := range c.servers {
		if serverFilter != "" && srvName != serverFilter {
			continue
		}
		tags := strings.ToLower(strings.Join(c.serverTags[srvName], " "))
		for _, t := range sc.Tools {
			score := scoreTool(t, tags, exactQuery, tokens, idf)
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

	if trackLoaded && includeSchema && len(results) > 0 {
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

func uniqueTokens(tokens []string) []string {
	if len(tokens) <= 1 {
		return tokens
	}
	seen := make(map[string]struct{}, len(tokens))
	out := make([]string, 0, len(tokens))
	for _, tok := range tokens {
		if _, ok := seen[tok]; !ok {
			seen[tok] = struct{}{}
			out = append(out, tok)
		}
	}
	return out
}

func scoreTool(t Tool, serverTags, exactQuery string, tokens []string, idf map[string]float64) int {
	if len(tokens) == 0 {
		return 1
	}
	name := strings.ToLower(t.Name)
	desc := strings.ToLower(t.Description)
	srv := strings.ToLower(t.Server)

	rawScore := 0.0
	if exactQuery != "" && name == exactQuery {
		rawScore += 30
	}

	matchedTokens := 0
	for _, tok := range tokens {
		w := idf[tok]
		if w <= 0 {
			w = 1.0
		}
		tokScore := 0.0
		switch {
		case name == tok:
			tokScore += 20
		case strings.HasPrefix(name, tok):
			tokScore += 14
		case strings.Contains(name, tok):
			tokScore += 10
		}
		if strings.Contains(desc, tok) {
			tokScore += 4
		}
		if strings.Contains(srv, tok) || strings.Contains(serverTags, tok) {
			tokScore += 3
		}
		if tokScore > 0 {
			matchedTokens++
			rawScore += tokScore * w
		}
	}

	// Require all query tokens to match so pruned/unrelated tools are not returned as false hits.
	if matchedTokens < len(tokens) {
		return 0
	}
	if len(tokens) > 1 {
		rawScore += 15
	}
	return int(math.Round(rawScore))
}
