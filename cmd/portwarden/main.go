// Command portwarden watches this machine's listening sockets and flags
// any that weren't present in a saved baseline.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/sarbojitrana/portwarden/internal/baseline"
	"github.com/sarbojitrana/portwarden/internal/scanner"
)

const version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "scan":
		err = runScan(os.Args[2:])
	case "baseline":
		err = runBaseline(os.Args[2:])
	case "diff":
		err = runDiff(os.Args[2:])
	case "watch":
		err = runWatch(os.Args[2:])
	case "version", "-v", "--version":
		fmt.Println("portwarden " + version)
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "portwarden: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "portwarden: "+err.Error())
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `portwarden - watch listening ports and flag anything new

Usage:
  portwarden scan                    list current listeners
  portwarden baseline save [--out F] save current listeners as the approved baseline
  portwarden diff [--baseline F]     compare current listeners against baseline
  portwarden watch [--interval D]    poll and print alerts as new listeners appear
  portwarden version                 print version

Most listener details require root to resolve PID/process (raw port/proto
still show without it). Run with sudo for full visibility.
`)
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "output JSON")
	fs.Parse(args)

	listeners, err := scanner.Scan()
	if err != nil {
		return err
	}
	sortListeners(listeners)

	if *jsonOut {
		return printJSON(listeners)
	}
	printTable(listeners)
	return nil
}

func runBaseline(args []string) error {
	if len(args) == 0 || args[0] != "save" {
		return fmt.Errorf(`expected "portwarden baseline save"`)
	}
	fs := flag.NewFlagSet("baseline save", flag.ExitOnError)
	out := fs.String("out", "", "baseline file path (default: XDG config dir)")
	fs.Parse(args[1:])

	path := *out
	if path == "" {
		var err error
		path, err = baseline.Default()
		if err != nil {
			return err
		}
	}

	listeners, err := scanner.Scan()
	if err != nil {
		return err
	}
	entries := baseline.FromListeners(listeners)
	if err := baseline.Save(path, entries); err != nil {
		return err
	}
	fmt.Printf("saved %d listener(s) to %s\n", len(entries), path)
	return nil
}

func runDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	baselinePath := fs.String("baseline", "", "baseline file path (default: XDG config dir)")
	jsonOut := fs.Bool("json", false, "output JSON")
	fs.Parse(args)

	path := *baselinePath
	if path == "" {
		var err error
		path, err = baseline.Default()
		if err != nil {
			return err
		}
	}

	base, err := baseline.Load(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no baseline at %s (run `portwarden baseline save` first)", path)
		}
		return err
	}

	listeners, err := scanner.Scan()
	if err != nil {
		return err
	}

	novel, changed := diffAgainstBaseline(listeners, base)
	sortListeners(novel)

	if *jsonOut {
		return printJSON(map[string]any{"new": novel, "changed": changed})
	}

	if len(novel) == 0 && len(changed) == 0 {
		fmt.Println("no drift: all listeners match baseline")
		return nil
	}
	if len(novel) > 0 {
		fmt.Println("NEW listeners not in baseline:")
		printTable(novel)
	}
	if len(changed) > 0 {
		fmt.Println("\nPROCESS CHANGED for baselined port:")
		for _, c := range changed {
			fmt.Printf("  %s  baseline=%q now=%q\n", c.key, c.was, c.now)
		}
	}
	return nil
}

func runWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	baselinePath := fs.String("baseline", "", "baseline file path (default: XDG config dir)")
	interval := fs.Duration("interval", 5*time.Second, "poll interval")
	fs.Parse(args)

	path := *baselinePath
	if path == "" {
		var err error
		path, err = baseline.Default()
		if err != nil {
			return err
		}
	}

	base, err := baseline.Load(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("no baseline at %s (run `portwarden baseline save` first)", path)
		}
		return err
	}

	fmt.Printf("watching against baseline %s (interval %s, ctrl-c to stop)\n", path, *interval)
	seen := make(map[string]bool)
	for {
		listeners, err := scanner.Scan()
		if err != nil {
			fmt.Fprintln(os.Stderr, "portwarden: scan error: "+err.Error())
		} else {
			novel, changed := diffAgainstBaseline(listeners, base)
			for _, l := range novel {
				if !seen[l.Key()] {
					seen[l.Key()] = true
					fmt.Printf("[%s] NEW listener: %s\n", time.Now().Format(time.RFC3339), formatListener(l))
				}
			}
			for _, c := range changed {
				alertKey := c.key + "|" + c.now
				if !seen[alertKey] {
					seen[alertKey] = true
					fmt.Printf("[%s] PROCESS CHANGED on %s: baseline=%q now=%q\n",
						time.Now().Format(time.RFC3339), c.key, c.was, c.now)
				}
			}
		}
		time.Sleep(*interval)
	}
}

type processChange struct {
	key      string
	was, now string
}

func diffAgainstBaseline(listeners []scanner.Listener, base map[string]baseline.Entry) ([]scanner.Listener, []processChange) {
	var novel []scanner.Listener
	var changed []processChange
	for _, l := range listeners {
		entry, ok := base[l.Key()]
		if !ok {
			novel = append(novel, l)
			continue
		}
		if entry.Process != "" && l.Process != "" && entry.Process != l.Process {
			changed = append(changed, processChange{key: l.Key(), was: entry.Process, now: l.Process})
		}
	}
	return novel, changed
}

func sortListeners(l []scanner.Listener) {
	sort.Slice(l, func(i, j int) bool {
		if l[i].Proto != l[j].Proto {
			return l[i].Proto < l[j].Proto
		}
		return l[i].Port < l[j].Port
	})
}

func formatListener(l scanner.Listener) string {
	proc := l.Process
	if proc == "" {
		proc = "?"
	}
	pid := "-"
	if l.PID != 0 {
		pid = fmt.Sprintf("%d", l.PID)
	}
	return fmt.Sprintf("%-5s %21s  pid=%-6s proc=%s", l.Proto, fmt.Sprintf("%s:%d", l.Addr, l.Port), pid, proc)
}

func printTable(listeners []scanner.Listener) {
	if len(listeners) == 0 {
		fmt.Println("(no listeners found)")
		return
	}
	fmt.Printf("%-5s %-22s %-8s %s\n", "PROTO", "ADDRESS", "PID", "PROCESS")
	for _, l := range listeners {
		pid := "-"
		if l.PID != 0 {
			pid = fmt.Sprintf("%d", l.PID)
		}
		proc := l.Process
		if proc == "" {
			proc = "-"
		}
		fmt.Printf("%-5s %-22s %-8s %s\n", l.Proto, fmt.Sprintf("%s:%d", l.Addr, l.Port), pid, proc)
	}
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
