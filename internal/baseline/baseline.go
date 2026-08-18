// Package baseline persists approved listeners and diffs scans against them.
package baseline

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sarbojitrana/portwarden/internal/scanner"
)

// FormatVersion is the schema version written by Save.
const FormatVersion = 2

// Entry is one approved listener; an empty Process or User matches anything.
type Entry struct {
	Proto   string `json:"proto"`
	Port    uint16 `json:"port"`
	Process string `json:"process,omitempty"`
	User    string `json:"user,omitempty"`
	Note    string `json:"note,omitempty"`
}

func (e Entry) Key() string { return fmt.Sprintf("%s:%d", scanner.BaseProto(e.Proto), e.Port) }

type File struct {
	Version int       `json:"version"`
	Updated time.Time `json:"updated"`
	Entries []Entry   `json:"entries"`
	Ignore  []string  `json:"ignore,omitempty"`
}

// Default resolves the path: $PORTWARDEN_BASELINE, /etc/portwarden for root,
// else the XDG config dir.
func Default() (string, error) {
	if p := os.Getenv("PORTWARDEN_BASELINE"); p != "" {
		return p, nil
	}
	if os.Geteuid() == 0 {
		return "/etc/portwarden/baseline.json", nil
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return filepath.Join(xdg, "portwarden", "baseline.json"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "portwarden", "baseline.json"), nil
}

// FromListeners collapses a scan into unique entries. A port held by several
// owners records none, approving the port itself rather than drifting forever.
func FromListeners(listeners []scanner.Listener) []Entry {
	seen := make(map[string]Entry)
	for _, l := range listeners {
		e := Entry{Proto: scanner.BaseProto(l.Proto), Port: l.Port, Process: l.Process, User: l.User}
		if prev, ok := seen[e.Key()]; ok {
			if prev.Process != e.Process {
				e.Process = ""
			}
			if prev.User != e.User {
				e.User = ""
			}
		}
		seen[e.Key()] = e
	}
	return sortedEntries(seen)
}

func sortedEntries(m map[string]Entry) []Entry {
	entries := make([]Entry, 0, len(m))
	for _, e := range m {
		entries = append(entries, e)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Proto != entries[j].Proto {
			return entries[i].Proto < entries[j].Proto
		}
		return entries[i].Port < entries[j].Port
	})
	return entries
}

// Save writes the baseline as indented JSON, creating parent directories.
func Save(path string, f *File) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f.Version = FormatVersion
	f.Updated = time.Now().UTC().Truncate(time.Second)
	f.Entries = sortedEntries(f.Index())
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Load reads a baseline, accepting both the v2 object and the v1 bare array.
func Load(path string) (*File, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	f := &File{}
	trimmed := bytes.TrimSpace(b)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &f.Entries); err != nil {
			return nil, fmt.Errorf("parsing baseline %s: %w", path, err)
		}
		f.Version = 1
		return f, nil
	}
	if err := json.Unmarshal(trimmed, f); err != nil {
		return nil, fmt.Errorf("parsing baseline %s: %w", path, err)
	}
	return f, nil
}

func (f *File) Index() map[string]Entry {
	index := make(map[string]Entry, len(f.Entries))
	for _, e := range f.Entries {
		index[e.Key()] = e
	}
	return index
}

// Add inserts or replaces an entry, reporting whether it was new.
func (f *File) Add(e Entry) bool {
	e.Proto = scanner.BaseProto(e.Proto)
	index := f.Index()
	_, existed := index[e.Key()]
	index[e.Key()] = e
	f.Entries = sortedEntries(index)
	return !existed
}

func (f *File) Remove(key string) bool {
	index := f.Index()
	if _, ok := index[key]; !ok {
		return false
	}
	delete(index, key)
	f.Entries = sortedEntries(index)
	return true
}

// Ignored reports whether any ignore rule covers this proto/port.
func (f *File) Ignored(proto string, port uint16) bool {
	for _, raw := range f.Ignore {
		r, err := ParseRule(raw)
		if err != nil {
			continue
		}
		if r.Matches(proto, port) {
			return true
		}
	}
	return false
}

// Rule matches a protocol and port range, e.g. "tcp:8000-8100" or "udp:*".
type Rule struct {
	Proto string // "tcp", "udp", or "" for any
	Lo    uint16
	Hi    uint16
}

// ParseRule accepts "PORT", "LO-HI", "PROTO:PORT", "PROTO:LO-HI" and "PROTO:*".
func ParseRule(s string) (Rule, error) {
	r := Rule{}
	spec := strings.TrimSpace(s)
	if proto, rest, ok := strings.Cut(spec, ":"); ok {
		proto = scanner.BaseProto(strings.ToLower(proto))
		if proto != "tcp" && proto != "udp" && proto != "any" && proto != "*" {
			return r, fmt.Errorf("bad protocol %q in rule %q", proto, s)
		}
		if proto == "tcp" || proto == "udp" {
			r.Proto = proto
		}
		spec = rest
	}
	if spec == "*" || spec == "" {
		r.Lo, r.Hi = 0, 65535
		return r, nil
	}
	lo, hi, isRange := strings.Cut(spec, "-")
	loN, err := strconv.ParseUint(strings.TrimSpace(lo), 10, 16)
	if err != nil {
		return r, fmt.Errorf("bad port in rule %q", s)
	}
	r.Lo, r.Hi = uint16(loN), uint16(loN)
	if isRange {
		hiN, err := strconv.ParseUint(strings.TrimSpace(hi), 10, 16)
		if err != nil {
			return r, fmt.Errorf("bad port range in rule %q", s)
		}
		r.Hi = uint16(hiN)
	}
	if r.Lo > r.Hi {
		r.Lo, r.Hi = r.Hi, r.Lo
	}
	return r, nil
}

func (r Rule) Matches(proto string, port uint16) bool {
	if r.Proto != "" && r.Proto != scanner.BaseProto(proto) {
		return false
	}
	return port >= r.Lo && port <= r.Hi
}

// Change is a baselined port now owned by a different process or user.
type Change struct {
	Key   string `json:"key"`
	Field string `json:"field"`
	Was   string `json:"was"`
	Now   string `json:"now"`
}

type Report struct {
	New     []scanner.Listener `json:"new"`
	Changed []Change           `json:"changed"`
	Missing []Entry            `json:"missing"`
}

func (r Report) Clean() bool {
	return len(r.New) == 0 && len(r.Changed) == 0 && len(r.Missing) == 0
}

// Diff compares listeners against the baseline, skipping ignored ports.
func Diff(listeners []scanner.Listener, f *File) Report {
	index := f.Index()
	rep := Report{New: []scanner.Listener{}, Changed: []Change{}, Missing: []Entry{}}
	live := make(map[string]bool)
	reported := make(map[string]bool)

	for _, l := range listeners {
		if f.Ignored(l.Proto, l.Port) {
			continue
		}
		live[l.Key()] = true
		entry, ok := index[l.Key()]
		if !ok {
			if !reported[l.Key()] {
				reported[l.Key()] = true
				rep.New = append(rep.New, l)
			}
			continue
		}
		for _, c := range []Change{
			{Key: l.Key(), Field: "process", Was: entry.Process, Now: l.Process},
			{Key: l.Key(), Field: "user", Was: entry.User, Now: l.User},
		} {
			if c.Was == "" || c.Now == "" || c.Was == c.Now || reported[c.Key+c.Field] {
				continue
			}
			reported[c.Key+c.Field] = true
			rep.Changed = append(rep.Changed, c)
		}
	}

	for _, e := range f.Entries {
		if !live[e.Key()] && !f.Ignored(e.Proto, e.Port) {
			rep.Missing = append(rep.Missing, e)
		}
	}
	return rep
}
