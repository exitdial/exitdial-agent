package engine

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Format is how a rules file is written.
type Format int

const (
	FormatJSON Format = iota
	FormatYAML
)

func (f Format) String() string {
	if f == FormatYAML {
		return "YAML"
	}
	return "JSON"
}

// FormatOf picks the format by extension: .yaml and .yml are YAML, .json is JSON. A file without either (the
// systemd credential "rules") is JSON when it starts with "{", otherwise YAML.
func FormatOf(path string, data []byte) Format {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".yaml", ".yml":
		return FormatYAML
	case ".json":
		return FormatJSON
	}
	if t := bytes.TrimLeft(data, " \t\r\n\uFEFF"); len(t) > 0 && t[0] == '{' {
		return FormatJSON
	}
	return FormatYAML
}

// ParseYAML decodes rules written in YAML and validates them like Parse: the same fields, and unknown fields are
// errors. The YAML is turned into the equivalent JSON first, so both formats share one struct and one set of checks.
// Anchors, aliases, merge keys and custom tags are refused: a rules file is plain data.
func ParseYAML(data []byte) ([]Def, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("rules: the file is empty")
		}
		return nil, fmt.Errorf("rules are not valid YAML: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err == nil {
		return nil, errors.New("rules: put everything in one YAML document (found a second one after ---)")
	} else if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("rules are not valid YAML: %w", err)
	}
	v, err := plain(&doc)
	if err != nil {
		return nil, err
	}
	js, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}
	return parseJSON(js, "YAML")
}

// plain turns a YAML node into JSON-compatible values (map[string]any, []any, string, int64, float64, bool, nil).
func plain(n *yaml.Node) (any, error) {
	at := func(format string, a ...any) error {
		return fmt.Errorf("rules: line %d: %s", n.Line, fmt.Sprintf(format, a...))
	}
	if n.Anchor != "" {
		return nil, at("anchors (&%s) are not supported; write the value out", n.Anchor)
	}
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) != 1 {
			return nil, errors.New("rules: the file is empty")
		}
		return plain(n.Content[0])
	case yaml.AliasNode:
		return nil, at("aliases (*%s) are not supported; write the value out", n.Value)
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, c := range n.Content {
			v, err := plain(c)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, val := n.Content[i], n.Content[i+1]
			if k.Kind != yaml.ScalarNode || k.ShortTag() == "!!merge" {
				return nil, fmt.Errorf("rules: line %d: keys must be plain names (no merge keys or complex keys)", k.Line)
			}
			if k.ShortTag() != "!!str" {
				return nil, fmt.Errorf("rules: line %d: key %q must be a name; quote it", k.Line, k.Value)
			}
			if _, dup := out[k.Value]; dup {
				return nil, fmt.Errorf("rules: line %d: %q is set twice", k.Line, k.Value)
			}
			v, err := plain(val)
			if err != nil {
				return nil, err
			}
			out[k.Value] = v
		}
		return out, nil
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!str":
			return n.Value, nil
		case "!!null":
			return nil, nil
		case "!!bool":
			var b bool
			if err := n.Decode(&b); err != nil {
				return nil, at("%v", err)
			}
			return b, nil
		case "!!int":
			var i int64
			if err := n.Decode(&i); err != nil {
				return nil, at("%q is not a usable number", n.Value)
			}
			return i, nil
		case "!!float":
			var f float64
			if err := n.Decode(&f); err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
				return nil, at("%q is not a usable number", n.Value)
			}
			return f, nil
		case "!!timestamp":
			return n.Value, nil // a date-looking value is text here
		default:
			return nil, at("tag %s is not supported", n.Tag)
		}
	}
	return nil, at("unexpected YAML node")
}

// YAMLToJSON turns one plain YAML document into JSON under the same rules as a rules file (no anchors, aliases,
// merge keys or custom tags), for other files the program reads (expectation profiles).
func YAMLToJSON(data []byte) ([]byte, error) {
	strip := func(err error) error { return errors.New(strings.TrimPrefix(err.Error(), "rules: ")) }
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("the file is empty")
		}
		return nil, fmt.Errorf("not valid YAML: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("put everything in one YAML document")
	}
	v, err := plain(&doc)
	if err != nil {
		return nil, strip(err)
	}
	return json.Marshal(v)
}
