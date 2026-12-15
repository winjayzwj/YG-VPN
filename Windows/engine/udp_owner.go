package engine

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// Never authenticate the controller using a stale row or a truncated table.
func ownsEstablished(data []byte, server, client *net.TCPAddr, pid uint32) bool {
	if pid == 0 || len(data) < 4 || binary.LittleEndian.Uint32(data) > uint32((len(data)-4)/24) {
		return false
	}
	for n, row := binary.LittleEndian.Uint32(data), data[4:]; n > 0; n, row = n-1, row[24:] {
		if binary.LittleEndian.Uint32(row) == 5 && binary.LittleEndian.Uint32(row[20:]) == pid &&
			int(binary.BigEndian.Uint16(row[8:])) == server.Port && int(binary.BigEndian.Uint16(row[16:])) == client.Port &&
			net.IP(row[4:8]).Equal(server.IP) && net.IP(row[12:16]).Equal(client.IP) {
			return true
		}
	}
	return false
}

// Windows returns a count followed by 12-byte UDP or 24-byte TCP rows.
// Scan each snapshot once, including conflicts after an apparent match.
func ownsListeners(data []byte, ports []int, pid uint32, tcp bool) (bool, error) {
	stride, offset := 12, 0
	if tcp {
		stride, offset = 24, 4
	}
	if len(data) < 4 || binary.LittleEndian.Uint32(data) > uint32((len(data)-4)/stride) {
		return false, errors.New("端口表不完整")
	}
	if pid == 0 || len(ports) == 0 {
		return false, nil
	}
	// Two bits per port are enough to record demand and coverage.
	var want, seen [1 << 10]uint64
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return false, nil
		}
		want[p>>6] |= uint64(1) << (p & 63)
	}
	for n, row := binary.LittleEndian.Uint32(data), data[4:]; n > 0; n, row = n-1, row[stride:] {
		if tcp && binary.LittleEndian.Uint32(row) != 2 {
			continue
		}
		port := binary.BigEndian.Uint16(row[offset+4:])
		bit := uint64(1) << (port & 63)
		if want[port>>6]&bit == 0 {
			continue
		}
		ip := binary.BigEndian.Uint32(row[offset:])
		if ip != 0 && ip != 0x7f000001 {
			continue
		}
		if binary.LittleEndian.Uint32(row[stride-4:]) != pid || (!tcp && ip == 0) {
			if tcp {
				return false, nil
			}
			return false, fmt.Errorf("UDP 端口 %d 存在冲突", port)
		}
		if ip != 0 {
			seen[port>>6] |= bit
		}
	}
	return seen == want, nil
}

func ownsUDP(data []byte, ports []int, pid uint32) (bool, error) {
	return ownsListeners(data, ports, pid, false)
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
	return ownsListeners(data, []int{port}, pid, true)
}

func ownsTUNEndpoints(tcp, udp []byte, ports []int, pid uint32) bool {
	if ok, _ := ownsUDP(udp, ports, pid); !ok {
		return false
	}
	ok, _ := ownsListeners(tcp, ports, pid, true)
	return ok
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
