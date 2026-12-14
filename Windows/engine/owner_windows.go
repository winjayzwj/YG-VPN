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

func readTCPListeners() ([]byte, error) { return readOwnerTable(tcpTable, 3) }
func readUDPTable() ([]byte, error)     { return readOwnerTable(udpTable, 1) }
func ownsListener(port int, pid uint32) (bool, error) {
	data, err := readTCPListeners() // TCP_TABLE_OWNER_PID_LISTENER
	if err != nil {
		return false, err
	}
	return ownsTCPListener(data, port, pid)
}
func readOwnerTable(table *windows.LazyProc, class uintptr) ([]byte, error) {
	buf := make([]byte, 16<<10)
	for attempt := 0; attempt < 3; attempt++ {
		size := uint32(len(buf))
		code, _, _ := table.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, windows.AF_INET, class, 0)
		if syscall.Errno(code) == windows.ERROR_INSUFFICIENT_BUFFER && size <= 16<<20 {
			buf = make([]byte, size)
			continue
		}
		if code != 0 {
			return nil, syscall.Errno(code)
		}
		if size < 4 || size > uint32(len(buf)) {
			return nil, errors.New("端口表长度无效")
		}
		return buf[:size], nil
	}
	return nil, errors.New("端口表持续变化")
}
