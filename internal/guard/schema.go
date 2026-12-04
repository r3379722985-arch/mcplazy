package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	maxSchemaErrors = 8
	maxSchemaDepth  = 32
)

// ValidateArguments validates tool arguments JSON against a cached JSON Schema without starting any server.
// Malformed or empty schemas fail open (return nil) so broken third-party schemas never block calls.
func ValidateArguments(schemaRaw, argsRaw json.RawMessage) error {
	sTrim := bytes.TrimSpace(schemaRaw)
	if len(sTrim) == 0 || bytes.Equal(sTrim, []byte("null")) {
		return nil
	}

	schemaVal, err := decodeWithNumber(sTrim)
	if err != nil {
		return nil
	}
	schemaObj, ok := schemaVal.(map[string]any)
	if !ok {
		return nil
	}

	aTrim := bytes.TrimSpace(argsRaw)
	if len(aTrim) == 0 {
		aTrim = []byte("{}")
	}
	if !json.Valid(aTrim) {
		return errors.New("invalid arguments JSON")
	}
	argsVal, err := decodeWithNumber(aTrim)
	if err != nil {
		return fmt.Errorf("invalid arguments JSON: %w", err)
	}

	var errs []string
	validateNode("$", schemaObj, schemaObj, argsVal, 0, &errs)
	if len(errs) == 0 {
		return nil
	}
	return errors.New("argument validation failed: " + strings.Join(errs, "; "))
}

func decodeWithNumber(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func addErr(errs *[]string, msg string) {
	if len(*errs) < maxSchemaErrors {
		*errs = append(*errs, msg)
	}
}

func formatJSONVal(v any) string {
	b, err := marshalNoEscape(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	return string(b)
}

func resolveLocalRef(root map[string]any, ref string) (map[string]any, bool) {
	if !strings.HasPrefix(ref, "#/") {
		return nil, false
	}
	parts := strings.Split(ref[2:], "/")
	var cur any = root
	for _, rawPart := range parts {
		// Unescape RFC 6901 JSON Pointer tokens.
		part := strings.ReplaceAll(strings.ReplaceAll(rawPart, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[part]
		if !exists {
			return nil, false
		}
		cur = next
	}
	target, ok := cur.(map[string]any)
	return target, ok
}

func validateNode(path string, root, schema map[string]any, val any, depth int, errs *[]string) {
	if len(*errs) >= maxSchemaErrors || depth > maxSchemaDepth {
		return
	}

	// OpenAPI / Zod nullable: true allows null directly (must run before $ref).
	if val == nil {
		if nullable, ok := schema["nullable"].(bool); ok && nullable {
			return
		}
	}

	// Resolve local JSON Pointer $ref (e.g. #/$defs/Foo or #/definitions/Foo).
	if ref, ok := schema["$ref"].(string); ok && ref != "" {
		if target, found := resolveLocalRef(root, ref); found {
			validateNode(path, root, target, val, depth+1, errs)
		} else {
			// External or unresolvable $ref fails open.
			return
		}
	}

	// Combinators: allOf / anyOf / oneOf.
	if rawAll, ok := schema["allOf"].([]any); ok && len(rawAll) > 0 {
		for _, sub := range rawAll {
			if subMap, ok := sub.(map[string]any); ok {
				validateNode(path, root, subMap, val, depth+1, errs)
			}
		}
	}
	if rawAny, ok := schema["anyOf"].([]any); ok && len(rawAny) > 0 {
		matched := false
		for _, sub := range rawAny {
			if subMap, ok := sub.(map[string]any); ok {
				var subErrs []string
				validateNode(path, root, subMap, val, depth+1, &subErrs)
				if len(subErrs) == 0 {
					matched = true
					break
				}
			}
		}
		if !matched {
			addErr(errs, fmt.Sprintf("%s: value does not match any schema in anyOf", path))
			return
		}
	}
	if rawOne, ok := schema["oneOf"].([]any); ok && len(rawOne) > 0 {
		matches := 0
		for _, sub := range rawOne {
			if subMap, ok := sub.(map[string]any); ok {
				var subErrs []string
				validateNode(path, root, subMap, val, depth+1, &subErrs)
				if len(subErrs) == 0 {
					matches++
				}
			}
		}
		if matches != 1 {
			addErr(errs, fmt.Sprintf("%s: value must match exactly 1 schema in oneOf (matched %d)", path, matches))
			return
		}
	}

	// 1. Type check (string or array of allowed type names).
	if rawType, ok := schema["type"]; ok {
		allowed := extractStringList(rawType)
		if len(allowed) > 0 && !matchesAnyType(val, allowed) {
			addErr(errs, fmt.Sprintf("%s: expected type %s, got %s", path, strings.Join(allowed, "|"), jsonTypeName(val)))
			return
		}
	}

	// 2. Const check.
	if constVal, ok := schema["const"]; ok {
		if !jsonValuesEqual(val, constVal) {
			addErr(errs, fmt.Sprintf("%s: value %s must equal %s", path, formatJSONVal(val), formatJSONVal(constVal)))
			return
		}
	}

	// 3. Enum check.
	if rawEnum, ok := schema["enum"]; ok {
		if list, ok := rawEnum.([]any); ok && len(list) > 0 {
			matched := false
			for _, candidate := range list {
				if jsonValuesEqual(val, candidate) {
					matched = true
					break
				}
			}
			if !matched {
				addErr(errs, fmt.Sprintf("%s: value %s is not one of allowed enum values %s", path, formatJSONVal(val), formatJSONVal(list)))
				return
			}
		}
	}

	switch v := val.(type) {
	case string:
		runeLen := utf8.RuneCountInString(v)
		if minL, ok := toFloat(schema["minLength"]); ok && float64(runeLen) < minL {
			addErr(errs, fmt.Sprintf("%s: length %d is less than minLength %g", path, runeLen, minL))
		}
		if maxL, ok := toFloat(schema["maxLength"]); ok && float64(runeLen) > maxL {
			addErr(errs, fmt.Sprintf("%s: length %d exceeds maxLength %g", path, runeLen, maxL))
		}

	case json.Number:
		f, err := v.Float64()
		if err == nil {
			if minV, ok := toFloat(schema["minimum"]); ok && f < minV {
				addErr(errs, fmt.Sprintf("%s: %s is less than minimum %g", path, v.String(), minV))
			}
			if maxV, ok := toFloat(schema["maximum"]); ok && f > maxV {
				addErr(errs, fmt.Sprintf("%s: %s exceeds maximum %g", path, v.String(), maxV))
			}
			if exMin, ok := toFloat(schema["exclusiveMinimum"]); ok && f <= exMin {
				addErr(errs, fmt.Sprintf("%s: %s must be > %g", path, v.String(), exMin))
			}
			if exMax, ok := toFloat(schema["exclusiveMaximum"]); ok && f >= exMax {
				addErr(errs, fmt.Sprintf("%s: %s must be < %g", path, v.String(), exMax))
			}
		}

	case map[string]any:
		if minP, ok := toFloat(schema["minProperties"]); ok && float64(len(v)) < minP {
			addErr(errs, fmt.Sprintf("%s: property count %d is less than minProperties %g", path, len(v), minP))
		}
		if maxP, ok := toFloat(schema["maxProperties"]); ok && float64(len(v)) > maxP {
			addErr(errs, fmt.Sprintf("%s: property count %d exceeds maxProperties %g", path, len(v), maxP))
		}
		if rawReq, ok := schema["required"]; ok {
			if reqList, ok := rawReq.([]any); ok {
				for _, r := range reqList {
					if key, ok := r.(string); ok {
						if _, exists := v[key]; !exists {
							addErr(errs, fmt.Sprintf("%s: missing required property %q", path, key))
						}
					}
				}
			}
		}

		props, _ := schema["properties"].(map[string]any)
		type compiledPattern struct {
			re       *regexp.Regexp
			schema   map[string]any
			disallow bool
		}
		var compiledPats []compiledPattern
		if patProps, ok := schema["patternProperties"].(map[string]any); ok && len(patProps) > 0 {
			patKeys := make([]string, 0, len(patProps))
			for pk := range patProps {
				patKeys = append(patKeys, pk)
			}
			sort.Strings(patKeys)
			for _, pat := range patKeys {
				re, err := regexp.Compile(pat)
				if err != nil {
					continue
				}
				switch ps := patProps[pat].(type) {
				case map[string]any:
					compiledPats = append(compiledPats, compiledPattern{re: re, schema: ps})
				case bool:
					compiledPats = append(compiledPats, compiledPattern{re: re, disallow: !ps})
				default:
					compiledPats = append(compiledPats, compiledPattern{re: re})
				}
			}
		}

		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if len(*errs) >= maxSchemaErrors {
				return
			}
			propVal := v[k]
			childPath := path + "." + k
			matchedKnown := false
			if propSchema, exists := props[k]; exists {
				matchedKnown = true
				switch ps := propSchema.(type) {
				case map[string]any:
					validateNode(childPath, root, ps, propVal, depth+1, errs)
				case bool:
					if !ps {
						addErr(errs, fmt.Sprintf("%s: property %q is disallowed by schema", path, k))
					}
				}
			}
			for _, cp := range compiledPats {
				if cp.re.MatchString(k) {
					matchedKnown = true
					if cp.disallow {
						addErr(errs, fmt.Sprintf("%s: property %q is disallowed by schema", path, k))
					} else if cp.schema != nil {
						validateNode(childPath, root, cp.schema, propVal, depth+1, errs)
					}
				}
			}
			if !matchedKnown {
				switch addProp := schema["additionalProperties"].(type) {
				case bool:
					if !addProp {
						addErr(errs, fmt.Sprintf("%s: unexpected additional property %q", path, k))
					}
				case map[string]any:
					validateNode(childPath, root, addProp, propVal, depth+1, errs)
				}
			}
		}

	case []any:
		if minI, ok := toFloat(schema["minItems"]); ok && float64(len(v)) < minI {
			addErr(errs, fmt.Sprintf("%s: array length %d is less than minItems %g", path, len(v), minI))
		}
		if maxI, ok := toFloat(schema["maxItems"]); ok && float64(len(v)) > maxI {
			addErr(errs, fmt.Sprintf("%s: array length %d exceeds maxItems %g", path, len(v), maxI))
		}
		switch itemSchema := schema["items"].(type) {
		case map[string]any:
			for idx, elem := range v {
				if len(*errs) >= maxSchemaErrors {
					return
				}
				validateNode(fmt.Sprintf("%s[%d]", path, idx), root, itemSchema, elem, depth+1, errs)
			}
		case bool:
			if !itemSchema && len(v) > 0 {
				addErr(errs, fmt.Sprintf("%s: array items are disallowed by schema", path))
			}
		}
	}
}

func extractStringList(raw any) []string {
	switch v := raw.(type) {
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func matchesAnyType(val any, allowed []string) bool {
	for _, t := range allowed {
		switch t {
		case "null":
			if val == nil {
				return true
			}
		case "boolean":
			if _, ok := val.(bool); ok {
				return true
			}
		case "string":
			if _, ok := val.(string); ok {
				return true
			}
		case "object":
			if _, ok := val.(map[string]any); ok {
				return true
			}
		case "array":
			if _, ok := val.([]any); ok {
				return true
			}
		case "number":
			if n, ok := val.(json.Number); ok {
				if f, err := n.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
					return true
				}
			}
		case "integer":
			if n, ok := val.(json.Number); ok {
				if _, err := n.Int64(); err == nil {
					return true
				}
				if f, err := n.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && math.Trunc(f) == f {
					return true
				}
			}
		}
	}
	return false
}

func jsonTypeName(val any) string {
	switch v := val.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	case json.Number:
		if _, err := v.Int64(); err == nil {
			return "integer"
		}
		return "number"
	default:
		return fmt.Sprintf("%T", val)
	}
}

func toFloat(raw any) (float64, bool) {
	switch v := raw.(type) {
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	case float64:
		return v, true
	case int:
		return float64(v), true
	default:
		return 0, false
	}
}

func jsonValuesEqual(a, b any) bool {
	na, aIsNum := a.(json.Number)
	nb, bIsNum := b.(json.Number)
	if aIsNum && bIsNum {
		fa, errA := na.Float64()
		fb, errB := nb.Float64()
		return errA == nil && errB == nil && fa == fb
	}
	if aIsNum || bIsNum {
		return false
	}
	return reflect.DeepEqual(a, b)
}
