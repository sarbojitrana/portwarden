// Command portwarden flags listening sockets that drift from a baseline.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/sarbojitrana/portwarden/internal/baseline"
	"github.com/sarbojitrana/portwarden/internal/scanner"
)

// version is overridden at build time with -X main.version=...
var version = "0.2.0"

// Exit codes: 1 error, 2 usage, 3 drift found.
const (
	exitError = 1
	exitUsage = 2
	exitDrift = 3
)

var (
	errDrift = errors.New("drift detected")
	errUsage = errors.New("usage")
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		switch {
		case errors.Is(err, errDrift):
			os.Exit(exitDrift)
		case errors.Is(err, errUsage):
			if err != errUsage {
				fmt.Fprintf(os.Stderr, "portwarden: %s\n\n", strings.TrimPrefix(err.Error(), "usage: "))
			}
			usage()
			os.Exit(exitUsage)
		default:
			fmt.Fprintln(os.Stderr, "portwarden: "+err.Error())
			os.Exit(exitError)
		}
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:])
	case "baseline":
		return runBaseline(args[1:])
	case "diff":
		return runDiff(args[1:])
	case "watch":
		return runWatch(args[1:])
	case "version", "-v", "--version":
		fmt.Println("portwarden " + version)
		return nil
	case "-h", "--help", "help":
		usage()
		return nil
	default:
		return fmt.Errorf("%w: unknown command %q", errUsage, args[0])
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `portwarden - watch listening ports and flag anything new

Usage:
  portwarden scan [filters]              list current listeners
  portwarden baseline save [--out F]     save current listeners as the baseline
  portwarden baseline show               print the baseline
  portwarden baseline add PROTO:PORT...  approve a port
  portwarden baseline rm PROTO:PORT...   unapprove a port
  portwarden baseline ignore RULE...     never report a port (--rm to undo)
  portwarden diff [--json]               compare current listeners against baseline
  portwarden watch [--interval D]        poll and alert on drift
  portwarden version                     print version

Filters (scan, diff, watch, baseline save):
  --proto tcp|udp   --port 8080 | 8000-8100   --scope loopback|private|world
  --exposed         only sockets reachable off this machine
  --user NAME       only sockets owned by NAME

Ignore rules: PORT, LO-HI, PROTO:PORT, PROTO:LO-HI, PROTO:*

Exit codes: 0 clean, 1 error, 2 usage, 3 drift found (diff).

Baseline path: $PORTWARDEN_BASELINE, /etc/portwarden/baseline.json when root,
else ~/.config/portwarden/baseline.json. PID/process need root; without it
proto/port/scope still resolve.
`)
}

type filter struct {
	proto   string
	port    string
	scope   string
	user    string
	exposed bool
	rule    *baseline.Rule
}

func (f *filter) register(fs *flag.FlagSet) {
	fs.StringVar(&f.proto, "proto", "", "only this protocol (tcp|udp)")
	fs.StringVar(&f.port, "port", "", "only this port or range (e.g. 8080, 8000-8100)")
	fs.StringVar(&f.scope, "scope", "", "only this scope (loopback|private|world)")
	fs.StringVar(&f.user, "user", "", "only sockets owned by this user")
	fs.BoolVar(&f.exposed, "exposed", false, "only sockets reachable off this machine")
}

func (f *filter) compile() error {
	if f.proto != "" {
		f.proto = scanner.BaseProto(strings.ToLower(f.proto))
		if f.proto != "tcp" && f.proto != "udp" {
			return fmt.Errorf("bad --proto %q (want tcp or udp)", f.proto)
		}
	}
	switch f.scope {
	case "", scanner.ScopeLoopback, scanner.ScopePrivate, scanner.ScopeWorld:
	default:
		return fmt.Errorf("bad --scope %q (want loopback, private or world)", f.scope)
	}
	if f.port != "" {
		r, err := baseline.ParseRule(f.port)
		if err != nil {
			return err
		}
		f.rule = &r
	}
	return nil
}

func (f *filter) keep(l scanner.Listener) bool {
	switch {
	case f.proto != "" && scanner.BaseProto(l.Proto) != f.proto:
		return false
	case f.scope != "" && l.Scope != f.scope:
		return false
	case f.user != "" && l.User != f.user:
		return false
	case f.exposed && !l.Exposed():
		return false
	case f.rule != nil && !f.rule.Matches(l.Proto, l.Port):
		return false
	}
	return true
}

// keepEntry reports whether a baseline entry is in scope. An absent socket has
// no address, so scope filters drop missing reporting entirely.
func (f *filter) keepEntry(e baseline.Entry) bool {
	switch {
	case f.scope != "" || f.exposed:
		return false
	case f.user != "" && e.User != f.user:
		return false
	case f.proto != "" && scanner.BaseProto(e.Proto) != f.proto:
		return false
	case f.rule != nil && !f.rule.Matches(e.Proto, e.Port):
		return false
	}
	return true
}

// applyReport drops missing entries the filter excludes; new and changed come
// from listeners already filtered.
func (f *filter) applyReport(rep baseline.Report) baseline.Report {
	missing := rep.Missing[:0:0]
	for _, e := range rep.Missing {
		if f.keepEntry(e) {
			missing = append(missing, e)
		}
	}
	rep.Missing = missing
	return rep
}

func (f *filter) apply(listeners []scanner.Listener) []scanner.Listener {
	out := listeners[:0:0]
	for _, l := range listeners {
		if f.keep(l) {
			out = append(out, l)
		}
	}
	return out
}

func scanFiltered(f *filter) ([]scanner.Listener, error) {
	listeners, err := scanner.Scan()
	if err != nil {
		return nil, err
	}
	listeners = f.apply(listeners)
	sortListeners(listeners)
	return listeners, nil
}

func runScan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	jsonOut := fs.Bool("json", false, "output JSON")
	var f filter
	f.register(fs)
	fs.Parse(args)
	if err := f.compile(); err != nil {
		return err
	}

	listeners, err := scanFiltered(&f)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(listeners)
	}
	printTable(listeners)
	return nil
}

func runBaseline(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: baseline needs a subcommand (save, show, add, rm, ignore)", errUsage)
	}
	switch args[0] {
	case "save":
		return runBaselineSave(args[1:])
	case "show":
		return runBaselineShow(args[1:])
	case "add", "rm":
		return runBaselineEdit(args[0], args[1:])
	case "ignore":
		return runBaselineIgnore(args[1:])
	default:
		return fmt.Errorf("%w: unknown baseline subcommand %q", errUsage, args[0])
	}
}

func runBaselineSave(args []string) error {
	fs := flag.NewFlagSet("baseline save", flag.ExitOnError)
	out := fs.String("out", "", "baseline file path")
	keepIgnore := fs.Bool("keep-ignore", true, "preserve existing ignore rules")
	var f filter
	f.register(fs)
	fs.Parse(args)
	if err := f.compile(); err != nil {
		return err
	}

	path, err := resolvePath(*out)
	if err != nil {
		return err
	}
	listeners, err := scanFiltered(&f)
	if err != nil {
		return err
	}

	file := &baseline.File{Entries: baseline.FromListeners(listeners)}
	if *keepIgnore {
		if old, err := baseline.Load(path); err == nil {
			file.Ignore = old.Ignore
		}
	}
	if err := baseline.Save(path, file); err != nil {
		return err
	}
	fmt.Printf("saved %d listener(s) to %s\n", len(file.Entries), path)
	return nil
}

func runBaselineShow(args []string) error {
	fs := flag.NewFlagSet("baseline show", flag.ExitOnError)
	path := fs.String("baseline", "", "baseline file path")
	jsonOut := fs.Bool("json", false, "output JSON")
	fs.Parse(args)

	file, _, err := loadBaseline(*path)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(file)
	}
	printEntries(file.Entries)
	if len(file.Ignore) > 0 {
		fmt.Printf("\nignored: %s\n", strings.Join(file.Ignore, ", "))
	}
	return nil
}

func runBaselineEdit(action string, args []string) error {
	fs := flag.NewFlagSet("baseline "+action, flag.ExitOnError)
	path := fs.String("baseline", "", "baseline file path")
	process := fs.String("process", "", "pin the approved process name (add only)")
	note := fs.String("note", "", "note stored with the entry (add only)")

	targets := parseArgs(fs, args)
	if len(targets) == 0 {
		return fmt.Errorf("%w: %s needs at least one PROTO:PORT", errUsage, action)
	}
	file, resolved, err := loadBaseline(*path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || action == "rm" {
			return err
		}
		file = &baseline.File{}
	}

	changes := 0
	for _, t := range targets {
		proto, port, err := parseTarget(t)
		if err != nil {
			return err
		}
		if action == "add" {
			if file.Add(baseline.Entry{Proto: proto, Port: port, Process: *process, Note: *note}) {
				changes++
			}
			continue
		}
		if file.Remove(fmt.Sprintf("%s:%d", proto, port)) {
			changes++
		}
	}
	if changes == 0 {
		fmt.Println("baseline unchanged")
		return nil
	}
	if err := baseline.Save(resolved, file); err != nil {
		return err
	}
	verb := "added"
	if action == "rm" {
		verb = "removed"
	}
	fmt.Printf("%s %d %s in %s\n", verb, changes, plural(changes, "entry", "entries"), resolved)
	return nil
}

func runBaselineIgnore(args []string) error {
	fs := flag.NewFlagSet("baseline ignore", flag.ExitOnError)
	path := fs.String("baseline", "", "baseline file path")
	remove := fs.Bool("rm", false, "remove the rules instead of adding them")

	rules := parseArgs(fs, args)
	file, resolved, err := loadBaseline(*path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		file = &baseline.File{}
	}
	if len(rules) == 0 {
		if len(file.Ignore) == 0 {
			fmt.Println("(no ignore rules)")
			return nil
		}
		for _, r := range file.Ignore {
			fmt.Println(r)
		}
		return nil
	}

	keep := make([]string, 0, len(file.Ignore))
	drop := make(map[string]bool, len(rules))
	for _, r := range rules {
		if _, err := baseline.ParseRule(r); err != nil {
			return err
		}
		drop[r] = true
	}
	for _, existing := range file.Ignore {
		if !drop[existing] {
			keep = append(keep, existing)
		}
	}
	file.Ignore = keep
	if !*remove {
		file.Ignore = append(file.Ignore, rules...)
		sort.Strings(file.Ignore)
	}
	if err := baseline.Save(resolved, file); err != nil {
		return err
	}
	fmt.Printf("ignore rules: %d\n", len(file.Ignore))
	return nil
}

func runDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	path := fs.String("baseline", "", "baseline file path")
	jsonOut := fs.Bool("json", false, "output JSON")
	exitZero := fs.Bool("exit-zero", false, "exit 0 even when drift is found")
	var f filter
	f.register(fs)
	fs.Parse(args)
	if err := f.compile(); err != nil {
		return err
	}

	file, _, err := loadBaseline(*path)
	if err != nil {
		return err
	}
	listeners, err := scanFiltered(&f)
	if err != nil {
		return err
	}

	rep := f.applyReport(baseline.Diff(listeners, file))
	if *jsonOut {
		if err := printJSON(rep); err != nil {
			return err
		}
	} else {
		printReport(rep)
	}
	if rep.Clean() || *exitZero {
		return nil
	}
	return errDrift
}

func resolvePath(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	return baseline.Default()
}

// missingBaselineError keeps fs.ErrNotExist matchable behind a hint that
// tells the user how to create the baseline.
type missingBaselineError struct {
	path string
	err  error
}

func (e *missingBaselineError) Error() string {
	return fmt.Sprintf("no baseline at %s (run `portwarden baseline save` first)", e.path)
}

func (e *missingBaselineError) Unwrap() error { return e.err }

// loadBaseline reads the baseline and returns its resolved path.
func loadBaseline(explicit string) (*baseline.File, string, error) {
	path, err := resolvePath(explicit)
	if err != nil {
		return nil, "", err
	}
	file, err := baseline.Load(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, path, &missingBaselineError{path: path, err: err}
		}
		return nil, path, err
	}
	return file, path, nil
}

// parseTarget parses "tcp:8080", "udp:53" or a bare "8080" (defaults to tcp).
func parseTarget(s string) (string, uint16, error) {
	proto, portStr := "tcp", s
	if p, rest, ok := strings.Cut(s, ":"); ok {
		proto, portStr = scanner.BaseProto(strings.ToLower(p)), rest
	}
	if proto != "tcp" && proto != "udp" {
		return "", 0, fmt.Errorf("bad protocol in %q (want tcp or udp)", s)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", 0, fmt.Errorf("bad port in %q", s)
	}
	return proto, uint16(port), nil
}

// parseArgs accepts flags after positional arguments, which flag does not.
func parseArgs(fs *flag.FlagSet, args []string) []string {
	var positional []string
	for {
		fs.Parse(args)
		if fs.NArg() == 0 {
			return positional
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func sortListeners(l []scanner.Listener) {
	sort.Slice(l, func(i, j int) bool {
		if l[i].Proto != l[j].Proto {
			return l[i].Proto < l[j].Proto
		}
		if l[i].Port != l[j].Port {
			return l[i].Port < l[j].Port
		}
		return l[i].Addr < l[j].Addr
	})
}
