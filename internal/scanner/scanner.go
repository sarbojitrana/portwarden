// Package scanner enumerates listening sockets from /proc/net.
package scanner

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Socket exposure, from least to most reachable.
const (
	ScopeLoopback = "loopback"
	ScopePrivate  = "private"
	ScopeWorld    = "world"
)

type Listener struct {
	Proto   string `json:"proto"`
	Addr    string `json:"addr"`
	Port    uint16 `json:"port"`
	Scope   string `json:"scope"`
	Service string `json:"service,omitempty"`
	Inode   uint64 `json:"inode"`
	UID     uint32 `json:"uid"`
	User    string `json:"user,omitempty"`
	PID     int    `json:"pid,omitempty"`
	Process string `json:"process,omitempty"`
	Exe     string `json:"exe,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
}

// BaseProto folds tcp6/udp6 into tcp/udp so both families compare equal.
func BaseProto(proto string) string { return strings.TrimSuffix(proto, "6") }

// Key is the diff identity: protocol + port.
func (l Listener) Key() string { return fmt.Sprintf("%s:%d", BaseProto(l.Proto), l.Port) }

// Exposed reports whether the socket is reachable from off the machine.
func (l Listener) Exposed() bool { return l.Scope != ScopeLoopback }

// /proc/net "st" values: TCP_LISTEN, and the state a bound UDP socket sits in.
const (
	tcpListenState = "0A"
	udpBoundState  = "07"
)

var procFiles = []struct {
	path   string
	proto  string
	wantSt string
}{
	{"/proc/net/tcp", "tcp", tcpListenState},
	{"/proc/net/tcp6", "tcp6", tcpListenState},
	{"/proc/net/udp", "udp", udpBoundState},
	{"/proc/net/udp6", "udp6", udpBoundState},
}

// Scan lists listening TCP and bound UDP sockets, with owners where readable.
func Scan() ([]Listener, error) {
	inodeToPID := buildInodeIndex()

	var out []Listener
	for _, pf := range procFiles {
		entries, err := parseProcNet(pf.path, pf.proto, pf.wantSt)
		if err != nil {
			if os.IsNotExist(err) {
				continue // no IPv6 support: tcp6/udp6 absent
			}
			return nil, fmt.Errorf("reading %s: %w", pf.path, err)
		}
		for i := range entries {
			l := &entries[i]
			l.User = userName(l.UID)
			l.Service = ServiceName(l.Port, l.Proto)
			if pid, ok := inodeToPID[l.Inode]; ok {
				l.PID = pid
				l.Process = processName(pid)
				l.Exe = processExe(pid)
				l.Cmdline = processCmdline(pid)
			}
		}
		out = append(out, entries...)
	}
	return out, nil
}

func parseProcNet(path, proto, wantState string) ([]Listener, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []Listener
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 || fields[3] != wantState {
			continue
		}
		addr, port, err := parseHexAddr(fields[1])
		if err != nil {
			continue
		}
		inode, err := strconv.ParseUint(fields[9], 10, 64)
		if err != nil {
			continue
		}
		uid, _ := strconv.ParseUint(fields[7], 10, 32)
		out = append(out, Listener{
			Proto: proto,
			Addr:  addr,
			Port:  port,
			Scope: scopeOf(net.ParseIP(addr)),
			Inode: inode,
			UID:   uint32(uid),
		})
	}
	return out, sc.Err()
}

// parseHexAddr decodes a "IP:PORT" hex pair, e.g. "0100007F:0050" -> 127.0.0.1:80.
func parseHexAddr(field string) (string, uint16, error) {
	ipHex, portHex, ok := strings.Cut(field, ":")
	if !ok {
		return "", 0, fmt.Errorf("bad addr field %q", field)
	}

	portBytes, err := hex.DecodeString(portHex)
	if err != nil || len(portBytes) != 2 {
		return "", 0, fmt.Errorf("bad port %q", portHex)
	}
	port := uint16(portBytes[0])<<8 | uint16(portBytes[1])

	ipBytes, err := hex.DecodeString(ipHex)
	if err != nil {
		return "", 0, fmt.Errorf("bad ip %q", ipHex)
	}

	var ip net.IP
	switch len(ipBytes) {
	case 4: // one little-endian 32-bit word
		ip = net.IPv4(ipBytes[3], ipBytes[2], ipBytes[1], ipBytes[0])
	case 16: // four little-endian 32-bit words
		b := make([]byte, 16)
		for w := 0; w < 4; w++ {
			for i := 0; i < 4; i++ {
				b[w*4+i] = ipBytes[w*4+(3-i)]
			}
		}
		ip = net.IP(b)
	default:
		return "", 0, fmt.Errorf("unexpected ip length %d", len(ipBytes))
	}
	return ip.String(), port, nil
}

func scopeOf(ip net.IP) string {
	switch {
	case ip == nil:
		return ScopeWorld
	case ip.IsLoopback():
		return ScopeLoopback
	case ip.IsUnspecified(): // 0.0.0.0 / :: binds every interface
		return ScopeWorld
	case ip.IsPrivate(), ip.IsLinkLocalUnicast():
		return ScopePrivate
	default:
		return ScopeWorld
	}
}

// buildInodeIndex maps socket inodes to PIDs via /proc/[pid]/fd, skipping
// processes whose fds we cannot read.
func buildInodeIndex() map[uint64]int {
	index := make(map[uint64]int)

	procEntries, err := os.ReadDir("/proc")
	if err != nil {
		return index
	}
	for _, e := range procEntries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		fdDir := filepath.Join("/proc", e.Name(), "fd")
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil || !strings.HasPrefix(link, "socket:[") {
				continue
			}
			inodeStr := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
			inode, err := strconv.ParseUint(inodeStr, 10, 64)
			if err != nil {
				continue
			}
			index[inode] = pid
		}
	}
	return index
}

func processName(pid int) string {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "comm"))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func processExe(pid int) string {
	exe, err := os.Readlink(filepath.Join("/proc", strconv.Itoa(pid), "exe"))
	if err != nil {
		return ""
	}
	return exe
}

func processCmdline(pid int) string {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "cmdline"))
	if err != nil {
		return ""
	}
	args := strings.FieldsFunc(string(b), func(r rune) bool { return r == 0 })
	return strings.Join(args, " ")
}

var userCache sync.Map

func userName(uid uint32) string {
	id := strconv.FormatUint(uint64(uid), 10)
	if name, ok := userCache.Load(id); ok {
		return name.(string)
	}
	name := id
	if u, err := user.LookupId(id); err == nil {
		name = u.Username
	}
	userCache.Store(id, name)
	return name
}

var (
	servicesOnce sync.Once
	services     map[string]string
)

// commonServices names ports when /etc/services is absent (minimal images).
var commonServices = map[string]string{
	"22/tcp": "ssh", "25/tcp": "smtp", "53/tcp": "domain", "53/udp": "domain",
	"67/udp": "bootps", "68/udp": "bootpc", "80/tcp": "http", "110/tcp": "pop3",
	"123/udp": "ntp", "143/tcp": "imap", "443/tcp": "https", "445/tcp": "microsoft-ds",
	"587/tcp": "submission", "631/tcp": "ipp", "993/tcp": "imaps", "995/tcp": "pop3s",
	"3000/tcp": "dev-http", "3306/tcp": "mysql", "3389/tcp": "rdp", "5432/tcp": "postgresql",
	"5353/udp": "mdns", "5900/tcp": "vnc", "6379/tcp": "redis", "8000/tcp": "dev-http",
	"8080/tcp": "http-alt", "8443/tcp": "https-alt", "9090/tcp": "prometheus",
	"9200/tcp": "elasticsearch", "11211/tcp": "memcached", "27017/tcp": "mongodb",
}

// ServiceName resolves a port name from /etc/services, else commonServices.
func ServiceName(port uint16, proto string) string {
	servicesOnce.Do(loadServices)
	key := fmt.Sprintf("%d/%s", port, BaseProto(proto))
	if name, ok := services[key]; ok {
		return name
	}
	return commonServices[key]
}

func loadServices() {
	services = make(map[string]string)
	f, err := os.Open("/etc/services")
	if err != nil {
		return
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if _, _, ok := strings.Cut(fields[1], "/"); !ok {
			continue
		}
		if _, exists := services[fields[1]]; !exists {
			services[fields[1]] = fields[0]
		}
	}
}
