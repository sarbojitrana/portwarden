package main

import (
	"encoding/json"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/sarbojitrana/portwarden/internal/baseline"
	"github.com/sarbojitrana/portwarden/internal/scanner"
)

// color is enabled only on a terminal, and never when NO_COLOR is set.
var color = func() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}()

func colorFor(event string) string {
	if !color {
		return ""
	}
	switch event {
	case "new":
		return "\033[31m" // red
	case "changed":
		return "\033[33m" // yellow
	default:
		return "\033[36m" // cyan
	}
}

func colorReset() string {
	if !color {
		return ""
	}
	return "\033[0m"
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func newTabWriter() *tabwriter.Writer {
	return tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
}

func printTable(listeners []scanner.Listener) {
	if len(listeners) == 0 {
		fmt.Println("(no listeners found)")
		return
	}
	w := newTabWriter()
	fmt.Fprintln(w, "PROTO\tADDRESS\tSCOPE\tSERVICE\tPID\tUSER\tPROCESS")
	for _, l := range listeners {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			l.Proto, fmt.Sprintf("%s:%d", l.Addr, l.Port), l.Scope,
			dash(l.Service), dash(pidString(l.PID)), dash(l.User), dash(l.Process))
	}
	w.Flush()
}

func printEntries(entries []baseline.Entry) {
	if len(entries) == 0 {
		fmt.Println("(baseline is empty)")
		return
	}
	w := newTabWriter()
	fmt.Fprintln(w, "PROTO\tPORT\tSERVICE\tUSER\tPROCESS\tNOTE")
	for _, e := range entries {
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s\n", e.Proto, e.Port,
			dash(scanner.ServiceName(e.Port, e.Proto)), dash(e.User), dash(e.Process), dash(e.Note))
	}
	w.Flush()
}

func printReport(rep baseline.Report) {
	if rep.Clean() {
		fmt.Println("no drift: all listeners match baseline")
		return
	}
	first := true
	section := func(event, title string) {
		if !first {
			fmt.Println()
		}
		first = false
		fmt.Println(colorFor(event) + title + colorReset())
	}
	if len(rep.New) > 0 {
		section("new", "NEW listeners not in baseline:")
		printTable(rep.New)
	}
	if len(rep.Changed) > 0 {
		section("changed", "CHANGED owner on baselined port:")
		for _, c := range rep.Changed {
			fmt.Printf("  %s  %s %q -> %q\n", c.Key, c.Field, c.Was, c.Now)
		}
	}
	if len(rep.Missing) > 0 {
		section("missing", "MISSING baselined listeners:")
		for _, e := range rep.Missing {
			fmt.Printf("  %s  %s\n", e.Key(), dash(e.Process))
		}
	}
	fmt.Printf("\n%d new, %d changed, %d missing\n", len(rep.New), len(rep.Changed), len(rep.Missing))
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
