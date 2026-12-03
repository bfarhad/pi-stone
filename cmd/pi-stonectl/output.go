package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"

	"gopkg.in/yaml.v3"
)

// print writes a response body in the chosen format. cols are the JSON paths shown as table
// columns for list responses ("items" or "jobs"); single objects print every key.
func (c *cli) print(body []byte, cols ...string) error {
	if len(bytes.TrimSpace(body)) == 0 {
		if c.output == "table" {
			fmt.Fprintln(c.out, "ok")
		}
		return nil
	}
	switch c.output {
	case "json":
		var b bytes.Buffer
		if err := json.Indent(&b, body, "", "  "); err != nil {
			return fmt.Errorf("response is not JSON: %w", err)
		}
		fmt.Fprintln(c.out, b.String())
	case "yaml":
		var v any
		if err := yaml.Unmarshal(body, &v); err != nil { // YAML is a superset of JSON
			return fmt.Errorf("response is not JSON: %w", err)
		}
		b, err := yaml.Marshal(v)
		if err != nil {
			return err
		}
		fmt.Fprint(c.out, string(b))
	case "table":
		return c.table(body, cols)
	default:
		return usageErr(fmt.Sprintf("-o must be json, yaml or table, got %q", c.output))
	}
	return nil
}

func (c *cli) table(body []byte, cols []string) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return fmt.Errorf("response is not a JSON object: %w", err)
	}
	w := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	defer w.Flush()

	for _, k := range []string{"items", "jobs"} {
		rows, ok := obj[k].([]any)
		if !ok {
			continue
		}
		heads := make([]string, len(cols))
		for i, col := range cols {
			heads[i] = strings.ToUpper(col)
		}
		fmt.Fprintln(w, strings.Join(heads, "\t"))
		for _, r := range rows {
			cells := make([]string, len(cols))
			for i, col := range cols {
				cells[i] = cell(lookup(r, col))
			}
			fmt.Fprintln(w, strings.Join(cells, "\t"))
		}
		if nc, _ := obj["next_cursor"].(string); nc != "" {
			w.Flush()
			fmt.Fprintf(c.out, "next_cursor: %s\n", nc)
		}
		return nil
	}

	var long []string
	for _, k := range sortedKeys(obj) {
		s := cell(obj[k])
		if str, ok := obj[k].(string); ok && strings.Contains(str, "\n") {
			long = append(long, k)
			continue
		}
		fmt.Fprintf(w, "%s\t%s\n", k, s)
	}
	w.Flush()
	for _, k := range long {
		fmt.Fprintf(c.out, "\n%s:\n%s", k, obj[k].(string))
		if !strings.HasSuffix(obj[k].(string), "\n") {
			fmt.Fprintln(c.out)
		}
	}
	return nil
}

func lookup(v any, path string) any {
	for _, p := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[p]
	}
	return v
}

func cell(v any) string {
	switch x := v.(type) {
	case nil:
		return "-"
	case string:
		if x == "" {
			return "-"
		}
		return x
	case json.Number:
		return x.String()
	case bool:
		return fmt.Sprint(x)
	}
	b, _ := json.Marshal(v)
	return string(b)
}
