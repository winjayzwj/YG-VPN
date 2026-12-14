//go:build windows

package engine

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Neither check requires elevation, an account, or an installed VPN core.
func TestWindowsLoopbackOwner(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	pid := uint32(os.Getpid())
	if !ownedSocket(client, pid) || ownedSocket(client, 0) {
		t.Fatal("TCP endpoint owner mismatch")
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	port := udp.LocalAddr().(*net.UDPAddr).Port
	data, err := readUDPTable()
	if err != nil {
		t.Fatal(err)
	}
	ok, err := ownsUDP(data, []int{port}, pid)
	wrong, _ := ownsUDP(data, []int{port}, pid+1)
	if !ok || wrong || err != nil {
		t.Fatal("UDP endpoint owner mismatch")
	}
}
func TestWindowsKillOnClose(t *testing.T) {
	if os.Args[len(os.Args)-1] == "engine-child-wait" {
		time.Sleep(10 * time.Second)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	p, err := startChild(exe, []string{"-test.run=^TestWindowsKillOnClose$", "engine-child-wait"}, [3]*os.File{})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.done:
		t.Fatal("child exited before job handle closed")
	case <-time.After(100 * time.Millisecond):
	}
	p.stop()
	p.stop()
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
		t.Fatal("child outlived its job")
	}
}
func TestWindowsSealedSelectionReplacement(t *testing.T) {
	dir := t.TempDir()
	if err := protectDirectory(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "selection.bin")
	for _, name := range []string{"old", "new"} {
		if err := writeSealed(path, map[string]string{"GLOBAL": name}); err != nil {
			t.Fatal(err)
		}
	}
	var value map[string]string
	if err := readSealed(path, &value); err != nil {
		t.Fatal(err)
	}
	if value["GLOBAL"] != "new" {
		t.Fatal("did not replace selection")
	}
}

func TestWindowsOfflineChoicesSurviveAndStayProfileScoped(t *testing.T) {
	e := &Engine{dir: t.TempDir()}
	if err := e.SaveOfflineSelection("subscription A", "Main", "East"); err != nil {
		t.Fatal(err)
	}
	if err := e.SaveOfflineSelection("subscription A", "AI", "West"); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"subscription A", "subscription B"} {
		items, err := e.OfflineSelections(id)
		if err != nil {
			t.Fatal(err)
		}
		if id == "subscription A" && (items["Main"] != "East" || items["AI"] != "West") {
			t.Fatal(items)
		}
		if id == "subscription B" && len(items) != 0 {
			t.Fatal("choice leaked across subscriptions")
		}
	}
}
