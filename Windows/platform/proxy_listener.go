package platform

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// TCP_TABLE_OWNER_PID_LISTENER has different row layouts for IPv4 and IPv6.
// The port is in network byte order; count, state and owner PID are DWORDs.
func proxyListenerPID(data []byte, endpoint netip.AddrPort) (uint32, error) {
	size, state, address, port := 24, 0, 4, 8
	if endpoint.Addr().Is6() {
		size, state, address, port = 56, 48, 0, 20
	}
	if len(data) < 4 || binary.LittleEndian.Uint32(data) > uint32((len(data)-4)/size) {
		return 0, errors.New("incomplete TCP listener table")
	}
	var pid uint32
	count := binary.LittleEndian.Uint32(data)
	for row := data[4:]; count > 0; row, count = row[size:], count-1 {
		if binary.LittleEndian.Uint32(row[state:]) != 2 || binary.BigEndian.Uint16(row[port:]) != endpoint.Port() {
			continue
		}
		addr, _ := netip.AddrFromSlice(row[address : address+endpoint.Addr().BitLen()/8])
		if !addr.IsUnspecified() && addr != endpoint.Addr() {
			continue
		}
		next := binary.LittleEndian.Uint32(row[size-4:])
		if next == 0 || pid != 0 && next != pid {
			return 0, errors.New("ambiguous proxy listener")
		}
		pid = next
	}
	return pid, nil
}
