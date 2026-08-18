package baseline

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/sarbojitrana/portwarden/internal/scanner"
)

func TestFromListenersDedupesAddressFamilies(t *testing.T) {
	entries := FromListeners([]scanner.Listener{
		{Proto: "tcp6", Port: 443, Process: "nginx", User: "root"},
		{Proto: "tcp", Port: 443, Process: "nginx", User: "root"},
		{Proto: "udp", Port: 53, Process: "dnsmasq"},
	})
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(entries), entries)
	}
	if entries[0].Proto != "tcp" || entries[0].Port != 443 {
		t.Errorf("entries[0] = %+v; want tcp:443", entries[0])
	}
	if entries[1].Proto != "udp" || entries[1].Port != 53 {
		t.Errorf("entries[1] = %+v; want udp:53", entries[1])
	}
}

func TestParseRule(t *testing.T) {
	tests := []struct {
		in    string
		proto string
		lo    uint16
		hi    uint16
		bad   bool
	}{
		{in: "8080", lo: 8080, hi: 8080},
		{in: "8000-8100", lo: 8000, hi: 8100},
		{in: "tcp:8080", proto: "tcp", lo: 8080, hi: 8080},
		{in: "udp6:53", proto: "udp", lo: 53, hi: 53},
		{in: "udp:*", proto: "udp", lo: 0, hi: 65535},
		{in: "any:1-2", lo: 1, hi: 2},
		{in: "tcp:9100-9000", proto: "tcp", lo: 9000, hi: 9100},
		{in: "sctp:80", bad: true},
		{in: "tcp:http", bad: true},
		{in: "tcp:1-x", bad: true},
		{in: "70000", bad: true},
	}
	for _, tc := range tests {
		r, err := ParseRule(tc.in)
		if tc.bad {
			if err == nil {
				t.Errorf("ParseRule(%q) = %+v; want error", tc.in, r)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseRule(%q): %v", tc.in, err)
			continue
		}
		if r.Proto != tc.proto || r.Lo != tc.lo || r.Hi != tc.hi {
			t.Errorf("ParseRule(%q) = %+v; want {%s %d %d}", tc.in, r, tc.proto, tc.lo, tc.hi)
		}
	}
}

func TestRuleMatches(t *testing.T) {
	r, err := ParseRule("tcp:8000-8100")
	if err != nil {
		t.Fatal(err)
	}
	if !r.Matches("tcp6", 8080) {
		t.Error("tcp rule must match the tcp6 family")
	}
	if r.Matches("udp", 8080) {
		t.Error("tcp rule must not match udp")
	}
	if r.Matches("tcp", 7999) || r.Matches("tcp", 8101) {
		t.Error("rule matched outside its range")
	}
}

func TestDiff(t *testing.T) {
	file := &File{
		Entries: []Entry{
			{Proto: "tcp", Port: 22, Process: "sshd", User: "root"},
			{Proto: "tcp", Port: 443, Process: "nginx"},
			{Proto: "tcp", Port: 5432, Process: "postgres"},
		},
		Ignore: []string{"udp:*"},
	}
	live := []scanner.Listener{
		{Proto: "tcp", Port: 22, Process: "sshd", User: "root"},
		{Proto: "tcp", Port: 443, Process: "python3"},
		{Proto: "tcp6", Port: 443, Process: "python3"},
		{Proto: "tcp", Port: 31337, Process: "nc"},
		{Proto: "udp", Port: 68, Process: "dhcpcd"},
	}

	rep := Diff(live, file)
	if len(rep.New) != 1 || rep.New[0].Port != 31337 {
		t.Errorf("New = %+v; want just tcp:31337 (udp is ignored)", rep.New)
	}
	if len(rep.Changed) != 1 {
		t.Fatalf("Changed = %+v; want one entry deduped across tcp/tcp6", rep.Changed)
	}
	if c := rep.Changed[0]; c.Key != "tcp:443" || c.Field != "process" || c.Was != "nginx" || c.Now != "python3" {
		t.Errorf("Changed[0] = %+v", c)
	}
	if len(rep.Missing) != 1 || rep.Missing[0].Port != 5432 {
		t.Errorf("Missing = %+v; want tcp:5432", rep.Missing)
	}
	if rep.Clean() {
		t.Error("Clean() must be false when drift exists")
	}
}

func TestDiffUserChange(t *testing.T) {
	file := &File{Entries: []Entry{{Proto: "tcp", Port: 8080, Process: "app", User: "app"}}}
	rep := Diff([]scanner.Listener{{Proto: "tcp", Port: 8080, Process: "app", User: "root"}}, file)
	if len(rep.Changed) != 1 || rep.Changed[0].Field != "user" || rep.Changed[0].Now != "root" {
		t.Fatalf("Changed = %+v; want a user change to root", rep.Changed)
	}
}

func TestDiffCleanIgnoresUnknownProcess(t *testing.T) {
	file := &File{Entries: []Entry{{Proto: "tcp", Port: 80, Process: "nginx"}}}
	// An unprivileged scan cannot see the process name; that is not drift.
	rep := Diff([]scanner.Listener{{Proto: "tcp", Port: 80}}, file)
	if !rep.Clean() {
		t.Errorf("report = %+v; want clean", rep)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "baseline.json")
	in := &File{
		Entries: []Entry{{Proto: "tcp", Port: 443, Process: "nginx"}},
		Ignore:  []string{"udp:*"},
	}
	if err := Save(path, in); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.Version != FormatVersion || len(out.Entries) != 1 || out.Entries[0].Port != 443 {
		t.Errorf("loaded = %+v", out)
	}
	if !out.Ignored("udp6", 5353) || out.Ignored("tcp", 5353) {
		t.Error("ignore rules did not survive the round trip")
	}
	if out.Updated.IsZero() {
		t.Error("Save must stamp Updated")
	}
}

func TestLoadLegacyArray(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, []byte(`[{"proto":"tcp","port":22,"process":"sshd"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if f.Version != 1 || len(f.Entries) != 1 || f.Entries[0].Process != "sshd" {
		t.Errorf("loaded = %+v; want the v1 array parsed", f)
	}
}

func TestLoadBadJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "baseline.json")
	if err := os.WriteFile(path, []byte("{nope}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Error("want a parse error")
	}
}

func TestAddRemove(t *testing.T) {
	f := &File{}
	if !f.Add(Entry{Proto: "tcp6", Port: 8080}) {
		t.Error("first Add should report a new entry")
	}
	if f.Add(Entry{Proto: "tcp", Port: 8080, Process: "app"}) {
		t.Error("re-adding the same key should report an update, not an insert")
	}
	if len(f.Entries) != 1 || f.Entries[0].Proto != "tcp" || f.Entries[0].Process != "app" {
		t.Errorf("entries = %+v; want one folded tcp:8080 entry", f.Entries)
	}
	if !f.Remove("tcp:8080") || f.Remove("tcp:8080") {
		t.Error("Remove should succeed once, then report nothing to remove")
	}
	if len(f.Entries) != 0 {
		t.Errorf("entries = %+v; want empty", f.Entries)
	}
}

func TestDefaultHonoursEnv(t *testing.T) {
	t.Setenv("PORTWARDEN_BASELINE", "/custom/base.json")
	got, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	if got != "/custom/base.json" {
		t.Errorf("Default() = %q; want the env override", got)
	}
}
