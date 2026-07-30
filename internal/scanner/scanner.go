// Package scanner reads Linux's /proc/net tables to enumerate listening
// sockets and resolves them back to owning processes via /proc/[pid]/fd.
package scanner

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Listener describes a single bound socket found on the system.
type Listener struct {
	Proto   string `json:"proto"`
	Addr    string `json:"addr"`
	Port    uint16 `json:"port"`
	Inode   uint64 `json:"inode"`
	PID     int    `json:"pid,omitempty"`
	Process string `json:"process,omitempty"`
	Exe     string `json:"exe,omitempty"`
}

// Key returns a stable identity for diffing across scans: protocol + port.
// Address is deliberately excluded so 0.0.0.0:8080 and :::8080 are treated
// the same as the "v4"/"v6" variant of one logical listener.
func (l Listener) Key() string {
	proto := l.Proto
	if proto == "tcp6" {
		proto = "tcp"
	} else if proto == "udp6" {
		proto = "udp"
	}
	return fmt.Sprintf("%s:%d", proto, l.Port)
}

// tcpListenState is the /proc/net/tcp "st" value for TCP_LISTEN.
const tcpListenState = "0A"

// udpBoundState is the st value udp sockets sit in once bound (no LISTEN
// state exists for UDP; this is what "listening" means for a datagram socket).
const udpBoundState = "07"

var procFiles = []struct {
	path    string
	proto   string
	wantSt  string
	isTCP   bool
}{
	{"/proc/net/tcp", "tcp", tcpListenState, true},
	{"/proc/net/tcp6", "tcp6", tcpListenState, true},
	{"/proc/net/udp", "udp", udpBoundState, false},
	{"/proc/net/udp6", "udp6", udpBoundState, false},
}

// Scan enumerates all listening TCP and bound UDP sockets and, where
// permissions allow, the process that owns each one.
func Scan() ([]Listener, error) {
	inodeToPID := buildInodeIndex()

	var out []Listener
	for _, pf := range procFiles {
		entries, err := parseProcNet(pf.path, pf.proto, pf.wantSt)
		if err != nil {
			if os.IsNotExist(err) {
				continue // e.g. no IPv6 support: tcp6/udp6 absent
			}
			return nil, fmt.Errorf("reading %s: %w", pf.path, err)
		}
		for i := range entries {
			if pid, ok := inodeToPID[entries[i].Inode]; ok {
				entries[i].PID = pid
				entries[i].Process = processName(pid)
				entries[i].Exe = processExe(pid)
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
		if first { // header line
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		state := fields[3]
		if state != wantState {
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
		out = append(out, Listener{
			Proto: proto,
			Addr:  addr,
			Port:  port,
			Inode: inode,
		})
	}
	return out, sc.Err()
}

// parseHexAddr decodes the "IP:PORT" hex pair used by /proc/net/{tcp,udp}*,
// e.g. "0100007F:0050" -> 127.0.0.1:80.
func parseHexAddr(field string) (string, uint16, error) {
	parts := strings.SplitN(field, ":", 2)
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("bad addr field %q", field)
	}
	ipHex, portHex := parts[0], parts[1]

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
	case 4:
		// Stored as a little-endian 32-bit word: reverse the 4 bytes.
		ip = net.IPv4(ipBytes[3], ipBytes[2], ipBytes[1], ipBytes[0])
	case 16:
		// Stored as four little-endian 32-bit words; reverse each word.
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

// buildInodeIndex walks /proc/[pid]/fd, mapping each "socket:[N]" symlink
// target back to the owning PID. Sockets owned by other users are skipped
// silently when the calling process lacks permission to read their fds.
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
			continue // permission denied or process exited
		}
		for _, fd := range fds {
			link, err := os.Readlink(filepath.Join(fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if !strings.HasPrefix(link, "socket:[") {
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
