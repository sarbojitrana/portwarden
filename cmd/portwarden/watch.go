package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/sarbojitrana/portwarden/internal/baseline"
)

type alert struct {
	Time    time.Time `json:"time"`
	Event   string    `json:"event"` // new, changed, missing
	Key     string    `json:"key"`
	Addr    string    `json:"addr,omitempty"`
	Scope   string    `json:"scope,omitempty"`
	Service string    `json:"service,omitempty"`
	PID     int       `json:"pid,omitempty"`
	Process string    `json:"process,omitempty"`
	User    string    `json:"user,omitempty"`
	Field   string    `json:"field,omitempty"`
	Was     string    `json:"was,omitempty"`
	Now     string    `json:"now,omitempty"`
}

func (a alert) id() string {
	return a.Event + "|" + a.Key + "|" + a.Field + "|" + a.Now + "|" + a.Process
}

func (a alert) line() string {
	switch a.Event {
	case "changed":
		return fmt.Sprintf("%s CHANGED on %s: %s %q -> %q", a.Time.Format(time.RFC3339), a.Key, a.Field, a.Was, a.Now)
	case "missing":
		return fmt.Sprintf("%s MISSING: %s no longer listening", a.Time.Format(time.RFC3339), a.Key)
	default:
		return fmt.Sprintf("%s NEW: %s %s scope=%s pid=%s proc=%s user=%s",
			a.Time.Format(time.RFC3339), a.Key, a.Addr, a.Scope, dash(pidString(a.PID)), dash(a.Process), dash(a.User))
	}
}

func (a alert) env() []string {
	return append(os.Environ(),
		"PORTWARDEN_EVENT="+a.Event,
		"PORTWARDEN_KEY="+a.Key,
		"PORTWARDEN_ADDR="+a.Addr,
		"PORTWARDEN_SCOPE="+a.Scope,
		"PORTWARDEN_PID="+pidString(a.PID),
		"PORTWARDEN_PROCESS="+a.Process,
		"PORTWARDEN_USER="+a.User,
		"PORTWARDEN_FIELD="+a.Field,
		"PORTWARDEN_WAS="+a.Was,
		"PORTWARDEN_NOW="+a.Now,
	)
}

func pidString(pid int) string {
	if pid == 0 {
		return ""
	}
	return strconv.Itoa(pid)
}

func runWatch(args []string) error {
	fs := flag.NewFlagSet("watch", flag.ExitOnError)
	path := fs.String("baseline", "", "baseline file path")
	interval := fs.Duration("interval", 5*time.Second, "poll interval")
	jsonOut := fs.Bool("json", false, "emit one JSON object per alert")
	hook := fs.String("exec", "", "shell command to run per alert (details in $PORTWARDEN_* env vars)")
	once := fs.Bool("once", false, "run a single poll and exit")
	quiet := fs.Bool("quiet", false, "suppress the startup banner")
	var f filter
	f.register(fs)
	fs.Parse(args)
	if err := f.compile(); err != nil {
		return err
	}
	if *interval <= 0 {
		return fmt.Errorf("--interval must be positive")
	}

	file, resolved, err := loadBaseline(*path)
	if err != nil {
		return err
	}
	loadedAt := modTime(resolved)

	if !*quiet && !*jsonOut {
		fmt.Printf("watching against %s (interval %s, ctrl-c to stop)\n", resolved, *interval)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ticker := time.NewTicker(*interval)
	defer ticker.Stop()

	active := make(map[string]bool)
	for {
		// Pick up baseline edits made while watching.
		if ts := modTime(resolved); !ts.Equal(loadedAt) {
			if reloaded, err := baseline.Load(resolved); err == nil {
				file, loadedAt = reloaded, ts
			}
		}

		listeners, err := scanFiltered(&f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "portwarden: scan error: "+err.Error())
		} else {
			active = emitAlerts(f.applyReport(baseline.Diff(listeners, file)), active, *jsonOut, *hook)
		}
		if *once {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// emitAlerts reports drift not already active and returns the new active set,
// so a condition that clears and recurs alerts again.
func emitAlerts(rep baseline.Report, active map[string]bool, jsonOut bool, hook string) map[string]bool {
	now := time.Now()
	current := make(map[string]bool)
	for _, a := range alertsFor(rep, now) {
		current[a.id()] = true
		if active[a.id()] {
			continue
		}
		if jsonOut {
			printJSON(a)
		} else {
			fmt.Println(colorFor(a.Event) + a.line() + colorReset())
		}
		runHook(hook, a)
	}
	return current
}

func alertsFor(rep baseline.Report, now time.Time) []alert {
	var out []alert
	for _, l := range rep.New {
		out = append(out, alert{
			Time: now, Event: "new", Key: l.Key(),
			Addr:    fmt.Sprintf("%s:%d", l.Addr, l.Port),
			Scope:   l.Scope,
			Service: l.Service,
			PID:     l.PID, Process: l.Process, User: l.User,
		})
	}
	for _, c := range rep.Changed {
		out = append(out, alert{Time: now, Event: "changed", Key: c.Key, Field: c.Field, Was: c.Was, Now: c.Now})
	}
	for _, e := range rep.Missing {
		out = append(out, alert{Time: now, Event: "missing", Key: e.Key(), Process: e.Process, User: e.User})
	}
	return out
}

func runHook(hook string, a alert) {
	if hook == "" {
		return
	}
	cmd := exec.Command("sh", "-c", hook)
	cmd.Env = a.env()
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "portwarden: exec hook: "+err.Error())
	}
}

func modTime(path string) time.Time {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}
