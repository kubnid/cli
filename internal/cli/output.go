package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"text/tabwriter"
)

// printJSON writes a value as indented JSON.
func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// render prints an answer for a person: a table for a list of objects (or an object holding one such list),
// key: value lines for an object, the value itself otherwise.
func render(w io.Writer, v any) {
	switch t := v.(type) {
	case nil:
		fmt.Fprintln(w, "Done.")
	case []any:
		if rows, ok := objects(t); ok {
			table(w, rows)
			return
		}
		for _, x := range t {
			fmt.Fprintln(w, scalar(x))
		}
	case map[string]any:
		if key, rows, ok := soleList(t); ok {
			table(w, rows)
			rest := map[string]any{}
			for k, x := range t {
				if k != key {
					rest[k] = x
				}
			}
			if len(rest) > 0 {
				fmt.Fprintln(w)
				keyValues(w, rest)
			}
			return
		}
		keyValues(w, t)
	default:
		fmt.Fprintln(w, scalar(t))
	}
}

func objects(list []any) ([]map[string]any, bool) {
	if len(list) == 0 {
		return nil, false
	}
	rows := make([]map[string]any, 0, len(list))
	for _, x := range list {
		m, ok := x.(map[string]any)
		if !ok {
			return nil, false
		}
		rows = append(rows, m)
	}
	return rows, true
}

// soleList finds the only field that is a non-empty list of objects.
func soleList(m map[string]any) (string, []map[string]any, bool) {
	found := ""
	var rows []map[string]any
	for k, v := range m {
		if l, ok := v.([]any); ok {
			if r, ok := objects(l); ok {
				if found != "" {
					return "", nil, false
				}
				found, rows = k, r
			}
		}
	}
	return found, rows, found != ""
}

func table(w io.Writer, rows []map[string]any) {
	var cols []string
	seen := map[string]bool{}
	for _, r := range rows {
		keys := make([]string, 0, len(r))
		for k := range r {
			keys = append(keys, k)
		}
		sort.SliceStable(keys, func(i, j int) bool {
			return rank(keys[i]) < rank(keys[j]) || (rank(keys[i]) == rank(keys[j]) && keys[i] < keys[j])
		})
		for _, k := range keys {
			if !seen[k] && isScalar(r[k]) {
				seen[k] = true
				cols = append(cols, k)
			}
		}
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	head := make([]string, len(cols))
	for i, c := range cols {
		head[i] = strings.ToUpper(c)
	}
	fmt.Fprintln(tw, strings.Join(head, "\t"))
	for _, r := range rows {
		cells := make([]string, len(cols))
		for i, c := range cols {
			cells[i] = clip(scalar(r[c]), 60)
		}
		fmt.Fprintln(tw, strings.Join(cells, "\t"))
	}
	tw.Flush()
}

// rank puts identifying columns first.
func rank(k string) int {
	switch k {
	case "name", "slug", "id":
		return 0
	case "role", "state", "kind", "template", "workspace":
		return 1
	case "url", "email":
		return 2
	}
	return 3
}

func keyValues(w io.Writer, m map[string]any) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.SliceStable(keys, func(i, j int) bool {
		return rank(keys[i]) < rank(keys[j]) || (rank(keys[i]) == rank(keys[j]) && keys[i] < keys[j])
	})
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, k := range keys {
		v := m[k]
		if s, ok := v.(string); ok && strings.Contains(s, "\n") {
			tw.Flush()
			fmt.Fprintf(w, "%s:\n%s\n", k, strings.TrimRight(s, "\n"))
			continue
		}
		fmt.Fprintf(tw, "%s:\t%s\n", k, scalar(v))
	}
	tw.Flush()
}

func isScalar(v any) bool {
	switch v.(type) {
	case nil, string, float64, bool:
		return true
	case []any:
		for _, x := range v.([]any) {
			if !isScalar(x) {
				return false
			}
		}
		return true
	}
	return false
}

func scalar(v any) string {
	switch t := v.(type) {
	case nil:
		return "-"
	case string:
		return t
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%g", t)
	case bool:
		if t {
			return "yes"
		}
		return "no"
	case []any:
		if isScalar(t) {
			parts := make([]string, len(t))
			for i, x := range t {
				parts[i] = scalar(x)
			}
			return strings.Join(parts, ", ")
		}
	}
	var buf strings.Builder
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	return strings.TrimSpace(buf.String())
}

func clip(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len([]rune(s)) > n {
		return string([]rune(s)[:n-1]) + "..."
	}
	return s
}
