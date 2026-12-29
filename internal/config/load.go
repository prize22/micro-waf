package config

import (
	"bytes"
	"fmt"
	"io"
	"os"

	"gopkg.in/yaml.v3"
)

// Load reads the YAML configuration at path, strictly decodes it, and
// validates it. It returns an error unless the whole document is valid.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config: %w", err)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

// Parse strictly decodes a YAML configuration document and validates it.
//
// Strictness: unknown fields (at any depth) and trailing content after the
// root document are decode errors; after decoding, the full semantic
// validator runs (see validate.go). The returned configuration has every
// rule regex compiled.
func Parse(data []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)

	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decoding YAML: %w", err)
	}

	// Reject trailing content (a second document, or junk after the root).
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("decoding YAML: unexpected trailing content after the root document")
		}
		return nil, fmt.Errorf("decoding YAML: %w", err)
	}

	if err := Validate(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}
