//go:build windows

package engine

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var ipHelper = windows.NewLazySystemDLL("iphlpapi.dll")
var tcpTable = ipHelper.NewProc("GetExtendedTcpTable")
var udpTable = ipHelper.NewProc("GetExtendedUdpTable")

// Verify the server side of the established socket before sending the controller
// bearer. Merely testing the listening port leaves a race during child startup.
func ownedSocket(conn net.Conn, pid uint32) bool {
	client := conn.LocalAddr().(*net.TCPAddr)
	server := conn.RemoteAddr().(*net.TCPAddr)
	if !client.IP.IsLoopback() || !server.IP.IsLoopback() {
		return false
	}
	buf := make([]byte, 16<<10)
	for attempt := 0; attempt < 3; attempt++ {
		size := uint32(len(buf))
		code, _, _ := tcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, 5, 0)
		if errors.Is(syscall.Errno(code), windows.ERROR_INSUFFICIENT_BUFFER) && size <= 16<<20 {
			buf = make([]byte, size)
			continue
		}
		if code != 0 || size < 4 || size > uint32(len(buf)) {
			return false
		}
		n := binary.LittleEndian.Uint32(buf)
		rows := buf[4:size]
		for i := uint32(0); i < n && len(rows) >= 24; i++ {
			if binary.LittleEndian.Uint32(rows[20:]) == pid && net.IP(rows[4:8]).Equal(server.IP) && net.IP(rows[12:16]).Equal(client.IP) && int(binary.BigEndian.Uint16(rows[8:])) == server.Port && int(binary.BigEndian.Uint16(rows[16:])) == client.Port {
				return true
			}
			rows = rows[24:]
		}
		break
	}
	return false
}

// Only the core's loopback DNS socket may receive the broker's captured DNS.
func ownedDNS(port int, pid uint32) bool {
	buf := make([]byte, 16<<10)
	for attempt := 0; attempt < 3; attempt++ {
		size := uint32(len(buf))
		code, _, _ := udpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, 1, 0)
		if syscall.Errno(code) == windows.ERROR_INSUFFICIENT_BUFFER && size <= 16<<20 {
			buf = make([]byte, size)
			continue
		}
		if code != 0 || size < 4 || size > uint32(len(buf)) {
			return false
		}
		rows := buf[4:size]
		n := binary.LittleEndian.Uint32(buf)
		for i := uint32(0); i < n && len(rows) >= 12; i++ {
			if binary.LittleEndian.Uint32(rows[8:]) == pid && net.IP(rows[:4]).Equal(net.IPv4(127, 0, 0, 1)) && int(binary.BigEndian.Uint16(rows[4:])) == port {
				return true
			}
			rows = rows[12:]
		}
		break
	}
	return false
}
