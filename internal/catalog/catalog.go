package catalog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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
	"unicode"

	"github.com/r3379722985-arch/mcplazy/internal/guard"
)

// Tool represents an MCP tool definition cached from a downstream server.
type Tool struct {
	Server       string          `json:"server"`
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
	SHA256       string          `json:"sha256,omitempty"`
	PinStatus    string          `json:"pin_status,omitempty"`
	Quarantined  bool            `json:"quarantined,omitempty"`
	Warnings     []string        `json:"warnings,omitempty"`
	paramNames   string
	nameLower    string
	nameNorm     string
	titleLower   string
	descLower    string
	baseHay      string
	nameWords    map[string]struct{}
	titleWords   map[string]struct{}
	descWords    map[string]struct{}
	paramWords   map[string]struct{}
	allWords     map[string]struct{}
}

// Resource represents a cached MCP resource advertised by a downstream server.
type Resource struct {
	Server      string `json:"server,omitempty"`
	URI         string `json:"uri"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// ResourceTemplate represents a cached MCP URI template advertised by a downstream server.
type ResourceTemplate struct {
	Server      string `json:"server,omitempty"`
	URITemplate string `json:"uriTemplate"`
	Name        string `json:"name"`
	Title       string `json:"title,omitempty"`
	Description string `json:"description,omitempty"`
	MimeType    string `json:"mimeType,omitempty"`
}

// PromptArgument describes an argument accepted by a cached MCP prompt.
type PromptArgument struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

// Prompt represents a cached MCP prompt advertised by a downstream server.
type Prompt struct {
	Server      string           `json:"server,omitempty"`
	Name        string           `json:"name"`
	Title       string           `json:"title,omitempty"`
	Description string           `json:"description,omitempty"`
	Arguments   []PromptArgument `json:"arguments,omitempty"`
}

// ServerCache stores cached tools, resources, prompts, and pinned SHA-256 digests for a single server.
type ServerCache struct {
	UpdatedAt         time.Time          `json:"updatedAt"`
	Tools             []Tool             `json:"tools"`
	Resources         []Resource         `json:"resources,omitempty"`
	ResourceTemplates []ResourceTemplate `json:"resourceTemplates,omitempty"`
	Prompts           []Prompt           `json:"prompts,omitempty"`
	PinnedHashes      map[string]string  `json:"pinnedHashes,omitempty"`
}

type diskCache struct {
	Version int                    `json:"version"`
	Servers map[string]ServerCache `json:"servers"`
}

// SearchResult is a ranked tool match returned by search_tools.
type SearchResult struct {
	Server       string          `json:"server"`
	Name         string          `json:"name"`
	Title        string          `json:"title,omitempty"`
	Description  string          `json:"description,omitempty"`
	InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
	OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
	Annotations  json.RawMessage `json:"annotations,omitempty"`
	SHA256       string          `json:"sha256,omitempty"`
	PinStatus    string          `json:"pin_status,omitempty"`
	Quarantined  bool            `json:"quarantined,omitempty"`
	Warnings     []string        `json:"warnings,omitempty"`
	Score        int             `json:"score"`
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
		for srv, sc := range dc.Servers {
			for i := range sc.Tools {
				normalizeTool(&sc.Tools[i], srv)
				if len(sc.PinnedHashes) > 0 {
					expected, pinned := sc.PinnedHashes[sc.Tools[i].Name]
					if !pinned {
						sc.Tools[i].PinStatus = "unpinned"
					} else if expected != sc.Tools[i].SHA256 {
						sc.Tools[i].PinStatus = "drifted"
					} else {
						sc.Tools[i].PinStatus = "pinned"
						sc.Tools[i].Quarantined = false
					}
				} else {
					sc.Tools[i].PinStatus = "unpinned"
					sc.Tools[i].Quarantined = false
				}
			}
			dc.Servers[srv] = sc
		}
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
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(dc)
	c.mu.RUnlock()
	if err != nil {
		return err
	}
	data := buf.Bytes()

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
	_ = os.Chmod(tmpPath, 0o600)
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

// UpdateServer replaces the cached tools for a server, pins their SHA-256 baseline, and persists to disk.
func (c *Catalog) UpdateServer(server string, tools []Tool) error {
	_, err := c.UpdateServerWithPins(server, tools, false, true)
	return err
}

// UpdateServerWithPins refreshes cached tools, evaluates canonical SHA-256 pin drift,
// and optionally quarantines drifted/unpinned tools when enforcePin is true.
// When approveNewPins is true (or no prior pin baseline exists), current tool digests become the pinned baseline.
func (c *Catalog) UpdateServerWithPins(server string, tools []Tool, enforcePin, approveNewPins bool) ([]string, error) {
	cloned := make([]Tool, len(tools))
	copy(cloned, tools)
	for i := range cloned {
		normalizeTool(&cloned[i], server)
	}

	var drifted []string
	c.mu.Lock()
	existingPins := c.servers[server].PinnedHashes
	var nextPins map[string]string
	if approveNewPins || (!enforcePin && len(existingPins) == 0) {
		nextPins = make(map[string]string, len(cloned))
		for i := range cloned {
			nextPins[cloned[i].Name] = cloned[i].SHA256
			cloned[i].PinStatus = "pinned"
			cloned[i].Quarantined = false
		}
	} else {
		nextPins = make(map[string]string, len(existingPins))
		for k, v := range existingPins {
			nextPins[k] = v
		}
		for i := range cloned {
			expected, pinned := existingPins[cloned[i].Name]
			if !pinned {
				cloned[i].PinStatus = "unpinned"
				cloned[i].Quarantined = enforcePin
				drifted = append(drifted, cloned[i].Name+" (unpinned)")
			} else if expected != cloned[i].SHA256 {
				cloned[i].PinStatus = "drifted"
				cloned[i].Quarantined = enforcePin
				drifted = append(drifted, cloned[i].Name+" (drifted)")
			} else {
				cloned[i].PinStatus = "pinned"
				cloned[i].Quarantined = false
			}
		}
	}

	prev := c.servers[server]
	c.servers[server] = ServerCache{
		UpdatedAt:         time.Now().UTC(),
		Tools:             cloned,
		Resources:         prev.Resources,
		ResourceTemplates: prev.ResourceTemplates,
		Prompts:           prev.Prompts,
		PinnedHashes:      nextPins,
	}
	prefix := server + "\x00"
	for k := range c.loadedTools {
		if strings.HasPrefix(k, prefix) {
			delete(c.loadedTools, k)
		}
	}
	c.mu.Unlock()

	if err := c.Save(); err != nil {
		return drifted, err
	}
	return drifted, nil
}

// ApproveServerPins trusts and re-pins all currently cached tools for a server, clearing any quarantine flags.
func (c *Catalog) ApproveServerPins(server string) (int, error) {
	c.mu.Lock()
	sc, ok := c.servers[server]
	if !ok {
		c.mu.Unlock()
		return 0, fmt.Errorf("no cached tools for server %q", server)
	}
	pins := make(map[string]string, len(sc.Tools))
	for i := range sc.Tools {
		normalizeTool(&sc.Tools[i], server)
		pins[sc.Tools[i].Name] = sc.Tools[i].SHA256
		sc.Tools[i].PinStatus = "pinned"
		sc.Tools[i].Quarantined = false
	}
	sc.PinnedHashes = pins
	sc.UpdatedAt = time.Now().UTC()
	c.servers[server] = sc
	count := len(sc.Tools)
	c.mu.Unlock()
	if err := c.Save(); err != nil {
		return 0, err
	}
	return count, nil
}

// QuarantinedCount returns the number of pin-quarantined tools for a server.
func (c *Catalog) QuarantinedCount(server string) int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n := 0
	for _, t := range c.servers[server].Tools {
		if t.Quarantined {
			n++
		}
	}
	return n
}

// UnpinnedOrDriftedCount returns the number of cached tools that are not currently pinned.
func (c *Catalog) UnpinnedOrDriftedCount(server string) int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	n := 0
	for _, t := range c.servers[server].Tools {
		if t.Quarantined || t.PinStatus != "pinned" {
			n++
		}
	}
	return n
}

// ServerWarnings returns a copy of static poisoning warnings already computed for a server's cached tools.
func (c *Catalog) ServerWarnings(server string) map[string][]string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var out map[string][]string
	for _, t := range c.servers[server].Tools {
		if len(t.Warnings) > 0 {
			if out == nil {
				out = make(map[string][]string)
			}
			cp := make([]string, len(t.Warnings))
			copy(cp, t.Warnings)
			out[t.Name] = cp
		}
	}
	return out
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

// RecordLoaded records schema byte footprints for the given search results (used by profile-filtered searches).
func (c *Catalog) RecordLoaded(results []SearchResult) {
	if len(results) == 0 {
		return
	}
	c.mu.Lock()
	for _, r := range results {
		key := r.Server + "\x00" + r.Name
		c.loadedTools[key] = len(r.Name) + len(r.Title) + len(r.Description) + len(r.InputSchema) + len(r.OutputSchema) + len(r.Annotations) + 32
	}
	c.mu.Unlock()
}

func (c *Catalog) search(query, serverFilter string, includeSchema bool, limit int, trackLoaded bool) []SearchResult {
	if limit <= 0 {
		limit = 20
	}
	trimmedQuery := strings.TrimSpace(query)
	exactQuery := strings.ToLower(trimmedQuery)
	tokens := uniqueTokens(tokenize(trimmedQuery))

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
		srvTagWords := extractWordSet(srvLower + " " + tags)
		srvTagStr := srvLower + " " + tags
		for _, t := range sc.Tools {
			totalDocs++
			hay := t.baseHay
			if hay == "" {
				hay = buildToolBaseHay(t)
			}
			for _, tok := range tokens {
				if matchesAnyTerm(hay, srvTagStr, t.allWords, srvTagWords, tok, synonymTerms(tok)) {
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
		srvTagWords := extractWordSet(srvName + " " + tags)
		for _, t := range sc.Tools {
			score := scoreTool(t, tags, srvTagWords, exactQuery, tokens, idf)
			if len(tokens) > 0 && score == 0 {
				continue
			}
			item := SearchResult{
				Server:      srvName,
				Name:        t.Name,
				Title:       t.Title,
				Description: t.Description,
				Annotations: t.Annotations,
				SHA256:      t.SHA256,
				PinStatus:   t.PinStatus,
				Quarantined: t.Quarantined,
				Warnings:    t.Warnings,
				Score:       score,
			}
			if includeSchema {
				item.InputSchema = t.InputSchema
				item.OutputSchema = t.OutputSchema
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
			c.loadedTools[key] = len(r.Name) + len(r.Title) + len(r.Description) + len(r.InputSchema) + len(r.OutputSchema) + len(r.Annotations) + 32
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
			fullBytes += len(t.Name) + len(t.Title) + len(t.Description) + len(t.InputSchema) + len(t.OutputSchema) + len(t.Annotations) + 32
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

var devSynonymGroups = [][]string{
	{"read", "get", "fetch", "load", "cat", "view"},
	{"write", "save", "put", "edit", "update", "modify"},
	{"delete", "remove", "rm", "del", "drop", "unlink", "erase"},
	{"list", "ls", "dir", "browse"},
	{"search", "find", "grep", "query", "lookup"},
	{"create", "new", "add", "make"},
	{"run", "exec", "execute", "shell", "cmd"},
	{"file", "files", "path", "document"},
	{"folder", "directory", "dir"},
}

var zhTermSynonyms = map[string][]string{
	"读":  {"read", "get", "fetch"},
	"读取": {"read", "get", "fetch"},
	"查看": {"read", "get", "view", "list"},
	"写":  {"write", "save", "edit"},
	"写入": {"write", "save", "put"},
	"修改": {"edit", "update", "modify", "write"},
	"删":  {"delete", "remove", "rm"},
	"删除": {"delete", "remove", "rm", "drop"},
	"搜":  {"search", "find", "grep", "query"},
	"搜索": {"search", "find", "grep", "query"},
	"查找": {"search", "find", "lookup", "query"},
	"查":  {"query", "search", "get", "find"},
	"列":  {"list", "ls"},
	"列出": {"list", "ls"},
	"建":  {"create", "new", "add"},
	"创建": {"create", "new", "add", "make"},
	"新建": {"create", "new", "add"},
	"运行": {"run", "exec", "execute"},
	"执行": {"exec", "execute", "run"},
	"文件": {"file", "files", "path"},
	"目录": {"dir", "directory", "folder"},
	"分支": {"branch", "git"},
	"提交": {"commit", "git"},
}

var synonymIndex = buildSynonymIndex()

func buildSynonymIndex() map[string][]string {
	idx := make(map[string][]string, 64)
	addUnique := func(k, v string) {
		for _, existing := range idx[k] {
			if existing == v {
				return
			}
		}
		idx[k] = append(idx[k], v)
	}
	for _, grp := range devSynonymGroups {
		for _, w := range grp {
			for _, alt := range grp {
				if alt != w {
					addUnique(w, alt)
				}
			}
		}
	}
	for zh, alts := range zhTermSynonyms {
		for _, alt := range alts {
			addUnique(zh, alt)
		}
	}
	return idx
}

func synonymTerms(tok string) []string {
	return synonymIndex[tok]
}

// splitCamelParts splits camelCase / PascalCase / ACRONYMWord / digit-to-Upper identifiers into lowercase tokens.
func splitCamelParts(s string) []string {
	runes := []rune(s)
	if len(runes) == 0 {
		return nil
	}
	var out []string
	start := 0
	for i := 1; i < len(runes); i++ {
		prev := runes[i-1]
		cur := runes[i]
		isBoundary := false
		if (unicode.IsLower(prev) || unicode.IsDigit(prev)) && unicode.IsUpper(cur) {
			isBoundary = true
		} else if unicode.IsUpper(prev) && unicode.IsUpper(cur) && i+1 < len(runes) && unicode.IsLower(runes[i+1]) {
			isBoundary = true
		} else if unicode.Is(unicode.Han, prev) != unicode.Is(unicode.Han, cur) {
			isBoundary = true
		}
		if isBoundary {
			if part := strings.ToLower(string(runes[start:i])); part != "" {
				out = append(out, part)
			}
			start = i
		}
	}
	if part := strings.ToLower(string(runes[start:])); part != "" {
		out = append(out, part)
	}
	return out
}

func splitChineseCompound(tok string) []string {
	if _, ok := zhTermSynonyms[tok]; ok {
		return []string{tok}
	}
	runes := []rune(tok)
	if len(runes) <= 1 || !unicode.Is(unicode.Han, runes[0]) {
		return []string{tok}
	}
	var parts []string
	for i := 0; i < len(runes); {
		if i+2 <= len(runes) {
			two := string(runes[i : i+2])
			if _, ok := zhTermSynonyms[two]; ok {
				parts = append(parts, two)
				i += 2
				continue
			}
		}
		one := string(runes[i : i+1])
		parts = append(parts, one)
		i++
	}
	return parts
}

func tokenize(q string) []string {
	if q == "" {
		return nil
	}
	rawParts := strings.FieldsFunc(q, func(r rune) bool {
		return r == ' ' || r == '_' || r == '-' || r == '.' || r == '/' || r == ',' || r == ':' || r == '\t'
	})
	out := make([]string, 0, len(rawParts))
	for _, raw := range rawParts {
		for _, part := range splitCamelParts(raw) {
			out = append(out, splitChineseCompound(part)...)
		}
	}
	return out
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

func extractWordSet(s string) map[string]struct{} {
	if s == "" {
		return nil
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	if len(parts) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(parts))
	for _, raw := range parts {
		for _, w := range splitCamelParts(raw) {
			if w != "" {
				set[w] = struct{}{}
			}
		}
	}
	return set
}

func buildToolBaseHay(t Tool) string {
	nameLower := t.nameLower
	if nameLower == "" {
		nameLower = strings.ToLower(t.Name)
	}
	nameNorm := t.nameNorm
	if nameNorm == "" && t.Name != "" {
		nameNorm = strings.Join(splitCamelParts(t.Name), " ")
	}
	titleLower := t.titleLower
	if titleLower == "" && t.Title != "" {
		titleLower = strings.ToLower(t.Title)
	}
	titleSplit := strings.Join(splitCamelParts(t.Title), " ")
	descLower := t.descLower
	if descLower == "" && t.Description != "" {
		descLower = strings.ToLower(t.Description)
	}
	return nameLower + " " + nameNorm + " " + titleLower + " " + titleSplit + " " + descLower + " " + t.paramNames
}

func matchesAnyTerm(baseHay, srvTagStr string, toolWords, srvTagWords map[string]struct{}, tok string, alts []string) bool {
	if strings.Contains(baseHay, tok) || strings.Contains(srvTagStr, tok) {
		return true
	}
	for _, alt := range alts {
		if _, ok := toolWords[alt]; ok {
			return true
		}
		if _, ok := srvTagWords[alt]; ok {
			return true
		}
	}
	return false
}

func scoreSingleTerm(name, nameNorm, title, desc, srv, serverTags, params, tok string) float64 {
	tokScore := 0.0
	switch {
	case name == tok || nameNorm == tok:
		tokScore += 20
	case strings.HasPrefix(name, tok) || strings.HasPrefix(nameNorm, tok):
		tokScore += 14
	case strings.Contains(name, tok) || strings.Contains(nameNorm, tok):
		tokScore += 10
	}
	if title != "" && strings.Contains(title, tok) {
		tokScore += 6
	}
	if strings.Contains(desc, tok) {
		tokScore += 4
	}
	if strings.Contains(srv, tok) || strings.Contains(serverTags, tok) {
		tokScore += 3
	}
	if params != "" && strings.Contains(params, tok) {
		tokScore += 2
	}
	return tokScore
}

func scoreSynonymWord(nameWords, titleWords, descWords, srvTagWords, paramWords map[string]struct{}, alt string) float64 {
	tokScore := 0.0
	if _, ok := nameWords[alt]; ok {
		tokScore += 10
	}
	if _, ok := titleWords[alt]; ok {
		tokScore += 6
	}
	if _, ok := descWords[alt]; ok {
		tokScore += 4
	}
	if _, ok := srvTagWords[alt]; ok {
		tokScore += 3
	}
	if _, ok := paramWords[alt]; ok {
		tokScore += 2
	}
	return tokScore
}

func scoreTool(t Tool, serverTags string, srvTagWords map[string]struct{}, exactQuery string, tokens []string, idf map[string]float64) int {
	if len(tokens) == 0 {
		return 1
	}
	name := t.nameLower
	if name == "" {
		name = strings.ToLower(t.Name)
	}
	nameNorm := t.nameNorm
	if nameNorm == "" && t.Name != "" {
		nameNorm = strings.Join(splitCamelParts(t.Name), " ")
	}
	title := t.titleLower
	if title == "" && t.Title != "" {
		title = strings.ToLower(t.Title)
	}
	desc := t.descLower
	if desc == "" && t.Description != "" {
		desc = strings.ToLower(t.Description)
	}
	srv := strings.ToLower(t.Server)
	params := t.paramNames

	rawScore := 0.0
	if exactQuery != "" && name == exactQuery {
		rawScore += 30
	}

	nameWords := t.nameWords
	titleWords := t.titleWords
	descWords := t.descWords
	paramWords := t.paramWords
	var fallbackInit bool

	matchedTokens := 0
	for _, tok := range tokens {
		w := idf[tok]
		if w <= 0 {
			w = 1.0
		}
		tokScore := scoreSingleTerm(name, nameNorm, title, desc, srv, serverTags, params, tok)
		if tokScore == 0 {
			if alts := synonymTerms(tok); len(alts) > 0 {
				if !fallbackInit && nameWords == nil && t.Name != "" {
					nameWords = extractWordSet(t.Name)
					titleWords = extractWordSet(t.Title)
					descWords = extractWordSet(t.Description)
					paramWords = extractWordSet(t.paramNames)
					fallbackInit = true
				}
				bestAlt := 0.0
				for _, alt := range alts {
					if s := scoreSynonymWord(nameWords, titleWords, descWords, srvTagWords, paramWords, alt); s > bestAlt {
						bestAlt = s
					}
				}
				tokScore = bestAlt * 0.65
			}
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

func normalizeOptionalJSON(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	return trimmed
}

func normalizeTool(t *Tool, server string) {
	if server != "" {
		t.Server = server
	}
	t.InputSchema = normalizeOptionalJSON(t.InputSchema)
	t.OutputSchema = normalizeOptionalJSON(t.OutputSchema)
	t.Annotations = normalizeOptionalJSON(t.Annotations)
	t.SHA256 = ComputeToolSHA256(*t)
	t.Warnings = guard.ScanToolMetadata(t.Name, t.Title, t.Description, t.InputSchema, t.OutputSchema, t.Annotations)
	t.paramNames = extractSchemaParamNames(t.InputSchema)
	t.nameLower = strings.ToLower(t.Name)
	t.nameNorm = strings.Join(splitCamelParts(t.Name), " ")
	t.titleLower = strings.ToLower(t.Title)
	t.descLower = strings.ToLower(t.Description)
	t.baseHay = buildToolBaseHay(*t)
	t.nameWords = extractWordSet(t.Name)
	t.titleWords = extractWordSet(t.Title)
	t.descWords = extractWordSet(t.Description)
	t.paramWords = extractWordSet(t.paramNames)
	totalW := len(t.nameWords) + len(t.titleWords) + len(t.descWords) + len(t.paramWords)
	if totalW > 0 {
		allW := make(map[string]struct{}, totalW)
		for k := range t.nameWords {
			allW[k] = struct{}{}
		}
		for k := range t.titleWords {
			allW[k] = struct{}{}
		}
		for k := range t.descWords {
			allW[k] = struct{}{}
		}
		for k := range t.paramWords {
			allW[k] = struct{}{}
		}
		t.allWords = allW
	} else {
		t.allWords = nil
	}
}

// ComputeToolSHA256 computes a deterministic canonical SHA-256 fingerprint over a tool's complete definition.
func ComputeToolSHA256(t Tool) string {
	payload := struct {
		Name         string          `json:"name"`
		Title        string          `json:"title,omitempty"`
		Description  string          `json:"description,omitempty"`
		InputSchema  json.RawMessage `json:"inputSchema,omitempty"`
		OutputSchema json.RawMessage `json:"outputSchema,omitempty"`
		Annotations  json.RawMessage `json:"annotations,omitempty"`
	}{
		Name:         t.Name,
		Title:        t.Title,
		Description:  t.Description,
		InputSchema:  canonicalizeJSON(t.InputSchema),
		OutputSchema: canonicalizeJSON(t.OutputSchema),
		Annotations:  canonicalizeJSON(t.Annotations),
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
	sum := sha256.Sum256(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
	return hex.EncodeToString(sum[:])
}

func canonicalizeJSON(raw json.RawMessage) json.RawMessage {
	trimmed := normalizeOptionalJSON(raw)
	if len(trimmed) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return trimmed
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(parsed); err != nil {
		return trimmed
	}
	return json.RawMessage(bytes.TrimSuffix(buf.Bytes(), []byte("\n")))
}

func extractSchemaParamNames(schemaRaw json.RawMessage) string {
	if len(schemaRaw) < 16 || !bytes.Contains(schemaRaw, []byte(`"properties"`)) {
		return ""
	}
	var obj struct {
		Properties map[string]json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(schemaRaw, &obj); err != nil || len(obj.Properties) == 0 {
		return ""
	}
	keys := make([]string, 0, len(obj.Properties)*2)
	for k := range obj.Properties {
		low := strings.ToLower(k)
		keys = append(keys, low)
		if parts := splitCamelParts(k); len(parts) > 1 {
			keys = append(keys, strings.Join(parts, " "))
		}
	}
	return strings.Join(keys, " ")
}

// ListTools returns a sorted snapshot of cached tools (optionally filtered by server and predicate).
func (c *Catalog) ListTools(serverFilter string, allowFn func(server, tool string) bool) []Tool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Tool, 0)
	for srvName, sc := range c.servers {
		if serverFilter != "" && srvName != serverFilter {
			continue
		}
		for _, t := range sc.Tools {
			if allowFn != nil && !allowFn(srvName, t.Name) {
				continue
			}
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Server != out[j].Server {
			return out[i].Server < out[j].Server
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// UpdateServerExtras replaces cached resources, resourceTemplates, and prompts for server and persists to disk.
func (c *Catalog) UpdateServerExtras(server string, resources []Resource, templates []ResourceTemplate, prompts []Prompt) error {
	return c.UpdateServerExtrasPartial(server, resources, true, templates, true, prompts, true)
}

// UpdateServerExtrasPartial selectively updates only the extra catalogs whose downstream RPC succeeded,
// preventing a transient error or unimplemented method from wiping valid cached entries in another category.
func (c *Catalog) UpdateServerExtrasPartial(
	server string,
	resources []Resource, updateResources bool,
	templates []ResourceTemplate, updateTemplates bool,
	prompts []Prompt, updatePrompts bool,
) error {
	if !updateResources && !updateTemplates && !updatePrompts {
		return nil
	}
	var resClone []Resource
	if updateResources {
		resClone = make([]Resource, len(resources))
		copy(resClone, resources)
		for i := range resClone {
			resClone[i].Server = server
		}
	}
	var tplClone []ResourceTemplate
	if updateTemplates {
		tplClone = make([]ResourceTemplate, len(templates))
		copy(tplClone, templates)
		for i := range tplClone {
			tplClone[i].Server = server
		}
	}
	var prClone []Prompt
	if updatePrompts {
		prClone = make([]Prompt, len(prompts))
		copy(prClone, prompts)
		for i := range prClone {
			prClone[i].Server = server
		}
	}

	c.mu.Lock()
	sc := c.servers[server]
	sc.UpdatedAt = time.Now().UTC()
	if updateResources {
		sc.Resources = resClone
	}
	if updateTemplates {
		sc.ResourceTemplates = tplClone
	}
	if updatePrompts {
		sc.Prompts = prClone
	}
	c.servers[server] = sc
	c.mu.Unlock()
	return c.Save()
}

// ListResources returns sorted cached resources across servers passing serverAllow.
func (c *Catalog) ListResources(serverAllow func(server string) bool) []Resource {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Resource, 0)
	for srvName, sc := range c.servers {
		if serverAllow != nil && !serverAllow(srvName) {
			continue
		}
		for _, r := range sc.Resources {
			r.Server = srvName
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Server != out[j].Server {
			return out[i].Server < out[j].Server
		}
		return out[i].URI < out[j].URI
	})
	return out
}

// ListResourceTemplates returns sorted cached resource templates across servers passing serverAllow.
func (c *Catalog) ListResourceTemplates(serverAllow func(server string) bool) []ResourceTemplate {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]ResourceTemplate, 0)
	for srvName, sc := range c.servers {
		if serverAllow != nil && !serverAllow(srvName) {
			continue
		}
		for _, rt := range sc.ResourceTemplates {
			rt.Server = srvName
			out = append(out, rt)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Server != out[j].Server {
			return out[i].Server < out[j].Server
		}
		return out[i].URITemplate < out[j].URITemplate
	})
	return out
}

// ListPrompts returns sorted cached prompts across servers passing serverAllow.
func (c *Catalog) ListPrompts(serverAllow func(server string) bool) []Prompt {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]Prompt, 0)
	for srvName, sc := range c.servers {
		if serverAllow != nil && !serverAllow(srvName) {
			continue
		}
		for _, p := range sc.Prompts {
			p.Server = srvName
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Server != out[j].Server {
			return out[i].Server < out[j].Server
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// ResourceCount returns cached resource count for a server.
func (c *Catalog) ResourceCount(server string) int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.servers[server].Resources)
}

// PromptCount returns cached prompt count for a server.
func (c *Catalog) PromptCount(server string) int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.servers[server].Prompts)
}
