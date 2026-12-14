package engine

import (
	"encoding/binary"
	"testing"
)

func TestUDPOwnershipAllPorts(t *testing.T) {
	row := func(ip uint32, port uint16, pid uint32) []byte {
		b := make([]byte, 12)
		binary.BigEndian.PutUint32(b, ip)
		binary.BigEndian.PutUint16(b[4:], port)
		binary.LittleEndian.PutUint32(b[8:], pid)
		return b
	}
	const local = 0x7f000001
	rows := make([]byte, 4)
	for _, p := range []uint16{12001, 12002, 12003} {
		rows = append(rows, row(local, p, 7)...)
	}
	ports := []int{12001, 12002, 12003}
	for _, test := range []struct {
		n              int
		extra          []byte
		want, conflict bool
	}{
		{3, nil, true, false}, {2, nil, false, false}, {4, nil, false, true},
		{4, row(local, 12003, 8), false, true}, {4, row(0, 12002, 8), false, true},
		{4, row(0xc0000201, 12003, 8), true, false}, {4, row(local, 12004, 8), true, false},
	} {
		data := append(rows, test.extra...)
		binary.LittleEndian.PutUint32(data, uint32(test.n))
		if ok, e := ownsUDP(data, ports, 7); ok != test.want || (e != nil) != test.conflict {
			t.Fatalf("%+v => %t %v", test, ok, e)
		}
	}
}

func TestTCPListenerSnapshot(t *testing.T) {
	b := make([]byte, 28)
	binary.LittleEndian.PutUint32(b, 1)
	binary.LittleEndian.PutUint32(b[4:], 2)
	binary.BigEndian.PutUint32(b[8:], 0x7f000001)
	binary.BigEndian.PutUint16(b[12:], 7897)
	binary.LittleEndian.PutUint32(b[24:], 9)
	for _, tc := range []struct {
		port int
		pid  uint32
		want bool
	}{{7897, 9, true}, {7897, 10, false}, {7890, 9, false}} {
		if ok, err := ownsTCPListener(b, tc.port, tc.pid); err != nil || ok != tc.want {
			t.Fatalf("%v: %t %v", tc, ok, err)
		}
	}
	if _, err := ownsTCPListener(b[:24], 7897, 9); err == nil {
		t.Fatal("truncated snapshot counted as missing")
	}
}

func TestLiveTUNEndpointOwnership(t *testing.T) {
	const local = 0x7f000001
	udp, tcp := make([]byte, 28), make([]byte, 52)
	binary.LittleEndian.PutUint32(udp, 2)
	binary.LittleEndian.PutUint32(tcp, 2)
	ports := []int{11001, 11002}
	for i, port := range ports {
		u, v := udp[4+i*12:], tcp[4+i*24:]
		binary.BigEndian.PutUint32(u, local)
		binary.BigEndian.PutUint16(u[4:], uint16(port))
		binary.LittleEndian.PutUint32(u[8:], 45)
		binary.LittleEndian.PutUint32(v, 2)
		binary.BigEndian.PutUint32(v[4:], local)
		binary.BigEndian.PutUint16(v[8:], uint16(port))
		binary.LittleEndian.PutUint32(v[20:], 45)
	}
	if !ownsTUNEndpoints(tcp, udp, ports, 45) {
		t.Fatal("lost intact ports")
	}
	for _, index := range []int{0, 1} {
		t2 := append([]byte(nil), tcp...)
		binary.LittleEndian.PutUint32(t2[24+index*24:], 46)
		if ownsTUNEndpoints(t2, udp, ports, 45) {
			t.Fatal("TCP replaced", index)
		}
		u2 := append([]byte(nil), udp...)
		binary.LittleEndian.PutUint32(u2[12+index*12:], 46)
		if ownsTUNEndpoints(tcp, u2, ports, 45) {
			t.Fatal("UDP replaced", index)
		}
	}
}
