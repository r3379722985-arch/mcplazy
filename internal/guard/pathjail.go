package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// ValidateAllowedPaths inspects path-like arguments inside argsRaw and rejects any path
// that escapes all configured allowedRoots via traversal (../), file:// URIs, or symlink redirection.
func ValidateAllowedPaths(allowedRoots []string, baseDir string, argsRaw json.RawMessage) error {
	if len(allowedRoots) == 0 {
		return nil
	}
	trimmed := bytes.TrimSpace(argsRaw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	var parsed any
	if err := json.Unmarshal(trimmed, &parsed); err != nil {
		return errors.New("path jail rejected invalid arguments JSON")
	}

	resolvedRoots := make([]string, 0, len(allowedRoots))
	for _, r := range allowedRoots {
		if strings.TrimSpace(r) == "" || strings.ContainsRune(r, '\x00') {
			continue
		}
		rr, err := resolvePathWithSymlinks(r, baseDir)
		if err != nil {
			continue
		}
		resolvedRoots = append(resolvedRoots, rr)
	}
	if len(resolvedRoots) == 0 {
		return errors.New("path jail blocked call: no valid allowedPaths root could be resolved")
	}

	return walkPathArgs("$", parsed, false, resolvedRoots, baseDir)
}

// ValidateFileURI checks a single resource URI (typically file://) against allowedRoots.
func ValidateFileURI(allowedRoots []string, baseDir, rawURI string) error {
	if len(allowedRoots) == 0 {
		return nil
	}
	s := strings.TrimSpace(rawURI)
	if s == "" {
		return nil
	}
	if strings.ContainsRune(s, '\x00') {
		return errors.New("path jail rejected NUL byte in resource URI")
	}
	if hasNetworkScheme(s) {
		if isSafeNetworkURL(s) {
			return nil
		}
		return fmt.Errorf("path jail rejected unsafe network URL %q", s)
	}
	target := s
	if strings.HasPrefix(strings.ToLower(s), "file://") {
		p, err := fileURIPath(s)
		if err != nil {
			return fmt.Errorf("path jail rejected malformed file URI %q: %v", s, err)
		}
		target = p
	} else if !looksLikeFilesystemPath(s) {
		return nil
	}

	resolvedRoots := make([]string, 0, len(allowedRoots))
	for _, r := range allowedRoots {
		if strings.TrimSpace(r) == "" || strings.ContainsRune(r, '\x00') {
			continue
		}
		if rr, err := resolvePathWithSymlinks(r, baseDir); err == nil {
			resolvedRoots = append(resolvedRoots, rr)
		}
	}
	if len(resolvedRoots) == 0 {
		return errors.New("path jail blocked resource: no valid allowedPaths root could be resolved")
	}
	resolved, err := resolvePathWithSymlinks(target, baseDir)
	if err != nil {
		return fmt.Errorf("path jail rejected resource %q: %v", s, err)
	}
	for _, root := range resolvedRoots {
		if isPathWithinRoot(root, resolved) {
			return nil
		}
	}
	return fmt.Errorf("path jail blocked resource %q (%q): outside allowedPaths", s, resolved)
}

func looksLikeFilesystemPath(s string) bool {
	return strings.HasPrefix(s, "/") || strings.HasPrefix(s, "\\") || strings.HasPrefix(s, ".") ||
		(len(s) >= 2 && s[1] == ':' && ((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= 'A' && s[0] <= 'Z')))
}

func walkPathArgs(loc string, v any, forcePath bool, roots []string, baseDir string) error {
	switch cur := v.(type) {
	case string:
		if !forcePath {
			return nil
		}
		s := strings.TrimSpace(cur)
		if s == "" {
			return nil
		}
		if strings.ContainsRune(s, '\x00') {
			return fmt.Errorf("path jail rejected %s: contains NUL byte", loc)
		}
		if hasNetworkScheme(s) {
			if isSafeNetworkURL(s) {
				return nil
			}
			return fmt.Errorf("path jail rejected %s (%q): unsafe network URL", loc, s)
		}
		candidate := s
		if strings.HasPrefix(strings.ToLower(s), "file://") {
			p, err := fileURIPath(s)
			if err != nil {
				return fmt.Errorf("path jail rejected %s (%q): %v", loc, s, err)
			}
			candidate = p
		}
		resolved, err := resolvePathWithSymlinks(candidate, baseDir)
		if err != nil {
			return fmt.Errorf("path jail rejected %s (%q): %v", loc, s, err)
		}
		for _, root := range roots {
			if isPathWithinRoot(root, resolved) {
				return nil
			}
		}
		return fmt.Errorf("path jail blocked %s (%q -> %q): outside allowedPaths", loc, s, resolved)

	case []any:
		for i, item := range cur {
			if err := walkPathArgs(fmt.Sprintf("%s[%d]", loc, i), item, forcePath, roots, baseDir); err != nil {
				return err
			}
		}
		return nil

	case map[string]any:
		for k, val := range cur {
			isPathKey := forcePath || looksLikePathKey(k)
			if err := walkPathArgs(loc+"."+k, val, isPathKey, roots, baseDir); err != nil {
				return err
			}
		}
		return nil

	default:
		return nil
	}
}

func hasNetworkScheme(s string) bool {
	low := strings.ToLower(s)
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
}

func fromHexByte(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// unescapePercentOnce decodes valid %XX hex sequences once while leaving literal non-hex '%' intact.
func unescapePercentOnce(s string) (string, bool) {
	if !strings.ContainsRune(s, '%') {
		return s, false
	}
	var sb strings.Builder
	sb.Grow(len(s))
	changed := false
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := fromHexByte(s[i+1])
			lo, ok2 := fromHexByte(s[i+2])
			if ok1 && ok2 {
				sb.WriteByte(hi<<4 | lo)
				i += 2
				changed = true
				continue
			}
		}
		sb.WriteByte(s[i])
	}
	if !changed {
		return s, false
	}
	return sb.String(), true
}

// isSafeNetworkURL permits ONLY genuine http:// or https:// URLs without parent-directory traversal segments.
// Iteratively decodes nested percent-encoding until convergence (up to 8 passes; fails closed if still changing).
func isSafeNetworkURL(s string) bool {
	if !hasNetworkScheme(s) {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || strings.Contains(u.Host, "..") || strings.ContainsAny(u.Host, `/\`) {
		return false
	}
	checkSegments := func(p string) bool {
		norm := strings.ReplaceAll(p, "\\", "/")
		for _, seg := range strings.Split(norm, "/") {
			if seg == ".." {
				return false
			}
		}
		return true
	}
	if !checkSegments(u.Path) || !checkSegments(u.EscapedPath()) {
		return false
	}
	cur := u.EscapedPath()
	unesc, uErr := url.PathUnescape(cur)
	if uErr != nil || !checkSegments(unesc) {
		return false
	}
	if unesc == cur {
		return true
	}
	cur = unesc
	for pass := 1; pass < 8; pass++ {
		next, changed := unescapePercentOnce(cur)
		if !changed {
			return true
		}
		if !checkSegments(next) {
			return false
		}
		cur = next
	}
	if _, stillChanging := unescapePercentOnce(cur); stillChanging {
		return false
	}
	return true
}

// fileURIPath parses a file:// URI into a local OS filesystem path (handling percent-encoding,
// Windows drive letters like file:///C:/dir/file, UNC hosts like file://server/share, and Unix paths).
func fileURIPath(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if !strings.EqualFold(u.Scheme, "file") {
		return "", fmt.Errorf("not a file URI: %q", raw)
	}
	p, err := url.PathUnescape(u.Path)
	if err != nil {
		return "", err
	}
	if strings.ContainsRune(p, '\x00') {
		return "", errors.New("NUL byte in file URI path")
	}
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		if runtime.GOOS == "windows" {
			return `\\` + u.Host + filepath.FromSlash(p), nil
		}
		return "/" + u.Host + p, nil
	}
	// Strip leading "/" before Windows drive letters (e.g. "/C:/foo" -> "C:/foo").
	if len(p) >= 3 && p[0] == '/' && p[2] == ':' && ((p[1] >= 'a' && p[1] <= 'z') || (p[1] >= 'A' && p[1] <= 'Z')) {
		p = p[1:]
	}
	return filepath.FromSlash(p), nil
}

func looksLikePathKey(key string) bool {
	trimmed := strings.TrimSpace(key)
	low := strings.ToLower(trimmed)
	switch low {
	case "path", "paths", "file", "files", "filepath", "file_path", "filepaths", "file_paths",
		"filename", "file_name", "dir", "dirs", "directory", "directories", "folder", "folders",
		"root", "roots", "cwd", "workdir", "work_dir", "working_dir", "working_directory",
		"target", "source", "src", "dest", "dst", "destination", "from", "to",
		"input_path", "output_path", "input_file", "output_file", "uri", "uris", "location":
		return true
	}
	return strings.HasSuffix(low, "_path") ||
		strings.HasSuffix(low, "_paths") ||
		strings.HasSuffix(low, "_file") ||
		strings.HasSuffix(low, "_files") ||
		strings.HasSuffix(low, "_dir") ||
		strings.HasSuffix(low, "_dirs") ||
		strings.HasSuffix(low, "_directory") ||
		strings.HasSuffix(low, "_folder") ||
		strings.HasSuffix(trimmed, "Path") ||
		strings.HasSuffix(trimmed, "Paths") ||
		strings.HasSuffix(trimmed, "File") ||
		strings.HasSuffix(trimmed, "Files") ||
		strings.HasSuffix(trimmed, "Dir") ||
		strings.HasSuffix(trimmed, "Dirs") ||
		strings.HasSuffix(trimmed, "Directory") ||
		strings.HasSuffix(trimmed, "Folder")
}

// resolvePathWithSymlinks converts rawPath to an absolute cleaned path and resolves symlinks
// along the deepest existing ancestor so non-existent target files inside symlinked dirs are still caught.
func resolvePathWithSymlinks(rawPath, baseDir string) (string, error) {
	cleaned := filepath.Clean(rawPath)
	if !filepath.IsAbs(cleaned) {
		if runtime.GOOS == "windows" {
			if filepath.VolumeName(cleaned) != "" {
				// Drive-relative path like "C:secret.txt" depends on hidden per-drive cwd; fail closed.
				return "", fmt.Errorf("drive-relative path %q is not allowed", rawPath)
			}
			if strings.HasPrefix(cleaned, `\`) || strings.HasPrefix(cleaned, `/`) {
				// Root-relative path without drive letter (e.g. "\etc\passwd" or "file:///etc/passwd").
				// Windows resolves this against the drive root — NEVER join it onto baseDir!
				if baseVol := filepath.VolumeName(filepath.Clean(baseDir)); baseVol != "" {
					cleaned = baseVol + cleaned
				}
			} else if strings.TrimSpace(baseDir) != "" {
				cleaned = filepath.Join(baseDir, cleaned)
			} else if cwd, err := os.Getwd(); err == nil {
				cleaned = filepath.Join(cwd, cleaned)
			}
		} else if strings.TrimSpace(baseDir) != "" {
			cleaned = filepath.Join(baseDir, cleaned)
		} else if cwd, err := os.Getwd(); err == nil {
			cleaned = filepath.Join(cwd, cleaned)
		}
	}
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return "", err
	}

	if realPath, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(realPath), nil
	}

	cur := abs
	var suffix []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return abs, nil
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
		if realAncestor, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(suffix)+1)
			parts = append(parts, realAncestor)
			for i := len(suffix) - 1; i >= 0; i-- {
				parts = append(parts, suffix[i])
			}
			return filepath.Clean(filepath.Join(parts...)), nil
		}
	}
}

func isPathWithinRoot(root, target string) bool {
	r := filepath.Clean(root)
	t := filepath.Clean(target)
	if runtime.GOOS == "windows" {
		r = strings.ToLower(r)
		t = strings.ToLower(t)
	}
	rel, err := filepath.Rel(r, t)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return false
	}
	return true
}
