package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// GetExtendedUdpTable(AF_INET, UDP_TABLE_OWNER_PID): count and 12-byte rows.
// Match the entire set in a single snapshot. A wildcard bind also covers loopback.
func ownsUDP(data []byte, ports []int, pid uint32) (bool, error) {
	if len(data) < 4 || int(binary.LittleEndian.Uint32(data)) > (len(data)-4)/12 {
		return false, errors.New("UDP 端口表不完整")
	}
	need := make(map[int]bool, len(ports))
	for _, port := range ports {
		need[port] = false
	}
	n := binary.LittleEndian.Uint32(data)
	for row := data[4:]; n > 0; n-- {
		port := int(binary.BigEndian.Uint16(row[4:]))
		if _, needed := need[port]; needed {
			addr := binary.BigEndian.Uint32(row)
			if addr == 0 || (addr == 0x7f000001 && binary.LittleEndian.Uint32(row[8:]) != pid) {
				return false, fmt.Errorf("UDP 端口 %d 存在冲突", port)
			}
			if addr == 0x7f000001 {
				need[port] = true
			}
		}
		row = row[12:]
	}
	for _, found := range need {
		if !found {
			return false, nil
		}
	}
	return true, nil
}
func awaitUDP(ctx context.Context, proc *child, ports []int) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for {
		data, err := readUDPTable()
		if err != nil {
			return fmt.Errorf("查询本地 UDP 端口归属: %w", err)
		}
		ok, err := ownsUDP(data, ports, proc.pid)
		if err != nil || ok {
			return err
		}
		select {
		case <-proc.done:
			return errors.New("Mihomo 已退出")
		case <-ctx.Done():
			return errors.New("Mihomo 的 DNS 或 SOCKS UDP 端口未就绪")
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func ownsTCPListener(data []byte, port int, pid uint32) (bool, error) {
	if len(data) < 4 || int(binary.LittleEndian.Uint32(data)) > (len(data)-4)/24 {
		return false, errors.New("TCP 端口表不完整")
	}
	n := binary.LittleEndian.Uint32(data)
	found := false
	for row := data[4:]; n > 0; n, row = n-1, row[24:] {
		if binary.LittleEndian.Uint32(row) != 2 || int(binary.BigEndian.Uint16(row[8:])) != port {
			continue
		}
		addr := binary.BigEndian.Uint32(row[4:])
		if addr != 0 && addr != 0x7f000001 {
			continue
		}
		if pid == 0 || binary.LittleEndian.Uint32(row[20:]) != pid {
			return false, nil
		}
		found = found || addr == 0x7f000001
	}
	return found, nil
}

// Query the two tables once per sample, regardless of the number of
// process-specific SOCKS listeners. The dedicated exit port proves neither.
func ownsTUNEndpoints(tcp, udp []byte, ports []int, pid uint32) bool {
	if ok, err := ownsUDP(udp, ports, pid); err != nil || !ok {
		return false
	}
	for _, port := range ports {
		if ok, err := ownsTCPListener(tcp, port, pid); err != nil || !ok {
			return false
		}
	}
	return true
}

func (s *session) ownsTUNPorts() bool {
	tcp, tErr := readTCPListeners()
	udp, uErr := readUDPTable()
	return tErr == nil && uErr == nil && ownsTUNEndpoints(tcp, udp, s.tunPorts, s.process.pid)
}

func (e *Engine) checkTUNPorts(s *session) bool {
	ok := s.ownsTUNPorts()
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.active == s && s.tunPortsLost == ok {
		s.tunPortsLost = !ok
		if ok {
			e.requestProbeLocked(s, probeSelection)
		}
	}
	return ok
}
