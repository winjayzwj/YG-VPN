package engine

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

func TestPropertySelectionBoundary(t *testing.T) {
	for i := 1; i <= 128; i++ {
		x := strconv.Itoa(i)
		token := func(k, v string) string {
			return selectedCacheOwnerToken("profile", "main", "digest", map[string]string{k: v})
		}
		legacy := func(record string) string {
			return fmt.Sprintf("%x", sha256.Sum256([]byte("profile\nmain\ndigest\n"+record)))
		}
		a, b := token("group="+x, "node"), token("group", x+"=node")
		old := legacy("group=" + x + "=node")
		if a == b || a == old || b == old {
			t.Fatalf("ambiguous group/member boundary %d", i)
		}
		if token("group", x) != legacy("group="+x) {
			t.Fatal("ordinary selection lost its compatible cache")
		}
	}
}
func TestPropertyOwnershipTables(t *testing.T) {
	rng := rand.New(rand.NewPCG(417, 9))
	for trial := 0; trial < 768; trial++ {
		n := 2 + rng.IntN(65)
		ports := make([]int, n)
		for i := range ports {
			ports[i] = 1 + (i*991+trial*103)%65535
		}
		target := ports[rng.IntN(n)]
		for _, tcp := range []bool{false, true} {
			width, off := 12, 0
			if tcp {
				width, off = 24, 4
			}
			data := make([]byte, 4+width*(n+1))
			binary.LittleEndian.PutUint32(data, uint32(n+1))
			order := rng.Perm(n + 1)
			mode := trial % 8
			for i, j := range order {
				r := data[4+j*width:]
				port := target
				ip, pid := uint32(0x7f000001), uint32(12)
				if i < n {
					port = ports[i]
					if port == target && mode == 4 {
						ip++
					}
				} else {
					switch mode {
					case 1:
						pid++
					case 2:
						ip, pid = 0, 29
					case 3:
						ip, pid = 0xc0000201, 29
					case 4:
						ip++
					case 5:
						ip = 0
					}
				}
				if tcp {
					binary.LittleEndian.PutUint32(r, 2)
				}
				binary.BigEndian.PutUint32(r[off:], ip)
				binary.BigEndian.PutUint16(r[off+4:], uint16(port))
				binary.LittleEndian.PutUint32(r[width-4:], pid)
			}
			if mode == 6 {
				data = data[:len(data)-1]
			}
			if mode == 7 {
				binary.LittleEndian.PutUint32(data, 0xffffffff)
			}
			ok, _ := ownsListeners(data, ports, 12, tcp)
			want := mode == 0 || mode == 3 || tcp && mode == 5
			if ok != want {
				t.Fatalf("trial %d tcp=%v got %v", trial, tcp, ok)
			}
		}
	}
}
func TestPropertyControllerTuple(t *testing.T) {
	client := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51000}
	server := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 3128}
	raw := make([]byte, 28)
	binary.LittleEndian.PutUint32(raw, 1)
	r := raw[4:]
	binary.LittleEndian.PutUint32(r, 5)
	copy(r[4:], server.IP.To4())
	copy(r[12:], client.IP.To4())
	binary.BigEndian.PutUint16(r[8:], uint16(server.Port))
	binary.BigEndian.PutUint16(r[16:], uint16(client.Port))
	binary.LittleEndian.PutUint32(r[20:], 13)
	for state := range uint32(256) {
		binary.LittleEndian.PutUint32(r, state)
		if ownsEstablished(raw, server, client, 13) != (state == 5) {
			t.Fatal("non-established TCP owner", state)
		}
	}
	binary.LittleEndian.PutUint32(r, 5)
	for i := range raw {
		for bit := range 8 {
			mutated := slices.Clone(raw)
			mutated[i] ^= 1 << bit
			padding := i == 14 || i == 15 || i == 22 || i == 23
			if ownsEstablished(mutated, server, client, 13) != padding {
				t.Fatalf("byte %d bit %d", i, bit)
			}
		}
	}
	for n := 0; n <= len(raw); n++ {
		if ownsEstablished(raw[:n], server, client, 13) != (n == len(raw)) {
			t.Fatalf("length %d", n)
		}
	}
}

func TestPropertyProbeFreshness(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	for age := -65; age <= 65; age++ {
		at := now.Add(-time.Duration(age) * time.Second)
		for mask := 0; mask < 16; mask++ {
			st := Status{StartedAt: now.Add(-time.Minute), Health: HealthHealthy, ExitIP: "1.1.1.1", LastVerifiedAt: at, Evidence: ProbeEvidence{CheckedAt: at, Exit: "verified"}}
			if mask&1 != 0 {
				st.LastVerifiedAt = at.Add(-time.Nanosecond)
			}
			if mask&2 != 0 {
				st.Evidence.Exit = "unknown"
			}
			if mask&4 != 0 {
				st.ExitIP = ""
			}
			if mask&8 != 0 {
				st.StartedAt = at.Add(time.Nanosecond)
			}
			if st.freshProbe(now) != (age >= 0 && age < 60 && mask == 0) {
				t.Fatalf("age %d mask %d", age, mask)
			}
			h := http.Header{"Date": {at.Format(http.TimeFormat)}}
			if mask&1 != 0 {
				h.Add("Age", "1")
			}
			if mask&2 != 0 {
				h.Add("Date", h.Get("Date"))
			}
			if mask&4 != 0 {
				h.Set("Content-Type", "text/html")
			}
			if mask&8 != 0 {
				h["Age"] = []string{"0", "0"}
			}
			if freshExitHeaders(h, now) != (age >= -60 && age < 60 && mask == 0) {
				t.Fatalf("headers %d mask %d", age, mask)
			}
		}
	}
}

func TestPropertyIncompleteCacheNeverChangesOwner(t *testing.T) {
	for _, block := range []bool{true, false} {
		shared, sessionDir := t.TempDir(), t.TempDir()
		marker := filepath.Join(shared, selectedCacheOwnerFile)
		target := filepath.Join(shared, mihomoCacheDBFile)
		if err := reconcileSelectedCache(shared, "old"); err != nil {
			t.Fatal(err)
		}
		if block {
			if err := os.Mkdir(target, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(sessionDir, mihomoCacheDBFile), []byte("payload"), 0600); err != nil {
			t.Fatal(err)
		}
		s := session{dir: sessionDir, cacheDir: shared, cacheOwner: "new"}
		s.persistSelectedCache()
		data, err := os.ReadFile(marker)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if (string(data) == "new") == block {
			t.Fatal("cache marker and database diverged")
		}
		if !block {
			if payload, err := os.ReadFile(target); err != nil || string(payload) != "payload" {
				t.Fatal("wrong payload")
			}
		}
	}
}

func TestPropertyReservedPortsNeverBound(t *testing.T) {
	blocked := make(map[int]bool, 1<<14)
	for i := 49152; i <= 65535; i++ {
		blocked[i] = true
	}
	called := 0
	bind := func(network, address string) (net.Listener, error) {
		ep := netip.MustParseAddrPort(address)
		port := int(ep.Port())
		if network != "tcp4" || ep.Addr() != netip.MustParseAddr("127.0.0.1") || port < 49152 || blocked[port] {
			t.Fatalf("attempted to bind an excluded endpoint %q", address)
		}
		called++
		if called%3 != 0 {
			return nil, fmt.Errorf("busy")
		}
		return &net.TCPListener{}, nil
	}
	if _, err := privateListener(blocked, bind); err == nil || called != 0 {
		t.Fatal("occupied a reserved port")
	}
	clear(blocked)
	for i := 1; i <= 128; i++ {
		if _, err := privateListener(blocked, bind); err != nil || len(blocked) != i || called != 3*i {
			t.Fatal("private reservation failed", i, err)
		}
	}
}

func TestPropertyProxyCoverageRequiresNewEvidence(t *testing.T) {
	for i := range 60 {
		observed := time.Now().UTC().Add(-time.Duration(i) * time.Second)
		// Simulate an outstanding check so no external probe is started.
		s := &session{ctx: t.Context(), probeDone: make(chan struct{})}
		e := &Engine{active: s, status: Status{Running: true, SystemProxy: true, Health: HealthHealthy, LastVerifiedAt: observed, ExitIP: "8.8.8.8", Evidence: ProbeEvidence{CheckedAt: observed, Exit: "verified"}}}
		if !e.Status().ExitVerified {
			t.Fatal("invalid control", i)
		}
		e.showProxy(s, true, true)
		if st := e.Status(); !st.SystemProxy || st.ExitVerified || st.ExitIP != "" || st.Evidence.Reason != "route_unknown" {
			t.Fatal("bypassed protocol certified", i)
		}
		e.showProxy(s, true, false)
		if st := e.Status(); !st.SystemProxy || st.ExitVerified || st.ExitIP != "" || st.Health != HealthChecking {
			t.Fatal("reused evidence after bypass removal", i)
		}
	}
}
