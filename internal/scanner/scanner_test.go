package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseHexAddr(t *testing.T) {
	tests := []struct {
		field string
		addr  string
		port  uint16
		bad   bool
	}{
		{field: "0100007F:0050", addr: "127.0.0.1", port: 80},
		{field: "00000000:1F90", addr: "0.0.0.0", port: 8080},
		{field: "0101A8C0:0016", addr: "192.168.1.1", port: 22},
		{field: "00000000000000000000000001000000:0035", addr: "::1", port: 53},
		{field: "00000000000000000000000000000000:14E9", addr: "::", port: 5353},
		{field: "nonsense", bad: true},
		{field: "0100007F:ZZ", bad: true},
		{field: "001122:0050", bad: true},
	}
	for _, tc := range tests {
		addr, port, err := parseHexAddr(tc.field)
		if tc.bad {
			if err == nil {
				t.Errorf("parseHexAddr(%q) = %q,%d; want error", tc.field, addr, port)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseHexAddr(%q): %v", tc.field, err)
			continue
		}
		if addr != tc.addr || port != tc.port {
			t.Errorf("parseHexAddr(%q) = %q,%d; want %q,%d", tc.field, addr, port, tc.addr, tc.port)
		}
	}
}

func TestScopeOf(t *testing.T) {
	tests := map[string]string{
		"127.0.0.1":   ScopeLoopback,
		"::1":         ScopeLoopback,
		"0.0.0.0":     ScopeWorld,
		"::":          ScopeWorld,
		"192.168.1.5": ScopePrivate,
		"10.2.3.4":    ScopePrivate,
		"169.254.1.1": ScopePrivate,
		"fd00::1":     ScopePrivate,
		"1.1.1.1":     ScopeWorld,
	}
	for addr, want := range tests {
		if got := scopeOf(parseIP(t, addr)); got != want {
			t.Errorf("scopeOf(%s) = %s; want %s", addr, got, want)
		}
	}
}

func TestKeyFoldsAddressFamily(t *testing.T) {
	v4 := Listener{Proto: "tcp", Port: 443}
	v6 := Listener{Proto: "tcp6", Port: 443}
	if v4.Key() != v6.Key() {
		t.Errorf("tcp/tcp6 keys differ: %s vs %s", v4.Key(), v6.Key())
	}
	if got := v4.Key(); got != "tcp:443" {
		t.Errorf("Key() = %s; want tcp:443", got)
	}
	if (Listener{Proto: "udp6", Port: 53}).Key() != "udp:53" {
		t.Error("udp6 key should fold to udp")
	}
}

func TestExposed(t *testing.T) {
	if (Listener{Scope: ScopeLoopback}).Exposed() {
		t.Error("loopback must not count as exposed")
	}
	for _, s := range []string{ScopePrivate, ScopeWorld} {
		if !(Listener{Scope: s}).Exposed() {
			t.Errorf("%s must count as exposed", s)
		}
	}
}

func TestParseProcNet(t *testing.T) {
	content := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 24680 1 0000 100 0 0 10 0
   1: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 13579 1 0000 100 0 0 10 0
   2: 0100007F:8AE6 0100007F:0277 01 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0000 100 0 0 10 0
   3: garbage
`
	path := filepath.Join(t.TempDir(), "tcp")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := parseProcNet(path, "tcp", tcpListenState)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d listeners, want 2 (established and malformed rows must be skipped): %+v", len(got), got)
	}
	if got[0].Addr != "127.0.0.1" || got[0].Port != 631 || got[0].UID != 1000 || got[0].Inode != 24680 {
		t.Errorf("row 0 = %+v", got[0])
	}
	if got[0].Scope != ScopeLoopback {
		t.Errorf("row 0 scope = %s; want %s", got[0].Scope, ScopeLoopback)
	}
	if got[1].Port != 8080 || got[1].UID != 0 || got[1].Scope != ScopeWorld {
		t.Errorf("row 1 = %+v", got[1])
	}
}

func TestParseProcNetMissingFile(t *testing.T) {
	_, err := parseProcNet(filepath.Join(t.TempDir(), "absent"), "tcp", tcpListenState)
	if !os.IsNotExist(err) {
		t.Errorf("err = %v; want not-exist", err)
	}
}

func TestServiceName(t *testing.T) {
	if got := ServiceName(22, "tcp6"); got != "ssh" {
		t.Errorf("ServiceName(22, tcp6) = %q; want ssh", got)
	}
	if commonServices["5432/tcp"] != "postgresql" {
		t.Error("built-in table must cover 5432/tcp for hosts without /etc/services")
	}
}
