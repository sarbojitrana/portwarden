package main

import (
	"testing"

	"github.com/sarbojitrana/portwarden/internal/baseline"
	"github.com/sarbojitrana/portwarden/internal/scanner"
)

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in    string
		proto string
		port  uint16
		bad   bool
	}{
		{in: "8080", proto: "tcp", port: 8080},
		{in: "tcp:443", proto: "tcp", port: 443},
		{in: "udp:53", proto: "udp", port: 53},
		{in: "TCP6:22", proto: "tcp", port: 22},
		{in: "sctp:80", bad: true},
		{in: "tcp:http", bad: true},
		{in: "", bad: true},
	}
	for _, tc := range tests {
		proto, port, err := parseTarget(tc.in)
		if tc.bad {
			if err == nil {
				t.Errorf("parseTarget(%q) = %s,%d; want error", tc.in, proto, port)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseTarget(%q): %v", tc.in, err)
			continue
		}
		if proto != tc.proto || port != tc.port {
			t.Errorf("parseTarget(%q) = %s,%d; want %s,%d", tc.in, proto, port, tc.proto, tc.port)
		}
	}
}

func TestFilterCompileRejectsBadValues(t *testing.T) {
	for _, f := range []filter{{proto: "icmp"}, {scope: "everywhere"}, {port: "80-x"}} {
		if err := f.compile(); err == nil {
			t.Errorf("compile() accepted %+v", f)
		}
	}
}

func TestFilterApply(t *testing.T) {
	listeners := []scanner.Listener{
		{Proto: "tcp", Port: 22, Scope: scanner.ScopeWorld, User: "root"},
		{Proto: "tcp", Port: 631, Scope: scanner.ScopeLoopback, User: "root"},
		{Proto: "udp6", Port: 5353, Scope: scanner.ScopePrivate, User: "avahi"},
	}
	tests := []struct {
		name string
		f    filter
		want int
	}{
		{name: "no filter", want: 3},
		{name: "exposed", f: filter{exposed: true}, want: 2},
		{name: "proto folds v6", f: filter{proto: "udp"}, want: 1},
		{name: "scope", f: filter{scope: scanner.ScopeLoopback}, want: 1},
		{name: "user", f: filter{user: "avahi"}, want: 1},
		{name: "port range", f: filter{port: "1-1000"}, want: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.f.compile(); err != nil {
				t.Fatal(err)
			}
			if got := len(tc.f.apply(listeners)); got != tc.want {
				t.Errorf("kept %d listeners; want %d", got, tc.want)
			}
		})
	}
}

func TestApplyReportFiltersMissing(t *testing.T) {
	rep := baseline.Report{Missing: []baseline.Entry{
		{Proto: "tcp", Port: 22, User: "root"},
		{Proto: "tcp", Port: 8080, User: "app"},
		{Proto: "udp", Port: 53, User: "root"},
	}}
	tests := []struct {
		name string
		f    filter
		want int
	}{
		{name: "no filter keeps all", want: 3},
		{name: "port range", f: filter{port: "8000-9000"}, want: 1},
		{name: "proto", f: filter{proto: "udp"}, want: 1},
		{name: "user", f: filter{user: "root"}, want: 2},
		{name: "scope suppresses missing", f: filter{scope: scanner.ScopeWorld}, want: 0},
		{name: "exposed suppresses missing", f: filter{exposed: true}, want: 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.f.compile(); err != nil {
				t.Fatal(err)
			}
			if got := len(tc.f.applyReport(rep).Missing); got != tc.want {
				t.Errorf("kept %d missing entries; want %d", got, tc.want)
			}
		})
	}
}

func TestRunUnknownCommand(t *testing.T) {
	if err := run([]string{"bogus"}); err == nil {
		t.Error("want a usage error for an unknown command")
	}
	if err := run(nil); err == nil {
		t.Error("want a usage error with no arguments")
	}
}
