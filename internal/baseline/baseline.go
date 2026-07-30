// Package baseline persists an approved set of listeners so future scans
// can be diffed against "what's supposed to be running here."
package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/sarbojitrana/portwarden/internal/scanner"
)

// Entry is one approved listener, keyed by protocol+port for comparison.
type Entry struct {
	Proto   string `json:"proto"`
	Port    uint16 `json:"port"`
	Process string `json:"process,omitempty"`
}

func (e Entry) Key() string {
	proto := e.Proto
	if proto == "tcp6" {
		proto = "tcp"
	} else if proto == "udp6" {
		proto = "udp"
	}
	return fmt.Sprintf("%s:%d", proto, e.Port)
}

// Default returns the standard baseline location: $XDG_CONFIG_HOME/portwarden/baseline.json,
// falling back to ~/.config/portwarden/baseline.json.
func Default() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "portwarden", "baseline.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "portwarden", "baseline.json"), nil
}

// FromListeners collapses live scan results into deduplicated baseline entries.
func FromListeners(listeners []scanner.Listener) []Entry {
	seen := make(map[string]Entry)
	for _, l := range listeners {
		e := Entry{Proto: l.Proto, Port: l.Port, Process: l.Process}
		seen[e.Key()] = e
	}
	entries := make([]Entry, 0, len(seen))
	for _, e := range seen {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Key() < entries[j].Key() })
	return entries
}

// Save writes entries as indented JSON, creating parent directories as needed.
func Save(path string, entries []Entry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// Load reads a baseline file into a lookup keyed by proto:port.
func Load(path string) (map[string]Entry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var entries []Entry
	if err := json.Unmarshal(b, &entries); err != nil {
		return nil, fmt.Errorf("parsing baseline %s: %w", path, err)
	}
	index := make(map[string]Entry, len(entries))
	for _, e := range entries {
		index[e.Key()] = e
	}
	return index, nil
}
