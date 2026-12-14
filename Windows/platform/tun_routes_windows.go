package platform

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// Capture the identity even if address configuration failed partway through.
func readTUNLink() (tunLink, error) {
	head, err := adapters()
	if err != nil {
		return tunLink{}, err
	}
	var link tunLink
	for a := head; a != nil; a = a.Next {
		own := strings.EqualFold(windows.UTF16PtrToString(a.FriendlyName), tunDevice)
		if own {
			if link.luid != 0 || a.Luid == 0 {
				return tunLink{}, errors.New("ambiguous TUN adapter identity")
			}
			link.luid = a.Luid
			link.up = a.OperStatus == windows.IfOperStatusUp
		}
		if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		for u := a.FirstUnicastAddress; u != nil; u = u.Next {
			if u.DadState != windows.IpDadStatePreferred {
				continue
			}
			addr, ok := netip.AddrFromSlice(u.Address.IP())
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if own {
				if addr.String() == tunIPv4 {
					link.index4 = a.IfIndex
				}
				if addr.String() == tunIPv6 {
					link.index6 = a.Ipv6IfIndex
				}
			} else if addr.Is6() && addr.IsGlobalUnicast() {
				link.require6 = true
			}
		}
	}
	return link, nil
}

func bestTUNRoute(addr netip.Addr) (uint32, error) {
	var index uint32
	var err error
	if addr.Is4() {
		err = windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: addr.As4()}, &index)
	} else {
		err = windows.GetBestInterfaceEx(&windows.SockaddrInet6{Addr: addr.As16()}, &index)
	}
	return index, err
}

func tunReleased(owner uint64, l tunLink) (bool, error) {
	if owner == 0 {
		return !l.up, nil
	}
	table, err := forwardRoutes()
	if err != nil {
		return false, err
	}
	defer table.release()
	for _, row := range table.rows() {
		if tunnelRouteRemains(owner, row.luid, row.protocol, row.valid, row.loopback != 0) {
			return false, nil
		}
	}
	return l.released(owner, false), nil
}

func waitTUNDown(owner uint64) error {
	deadline := time.Now().Add(3 * time.Second)
	for {
		link, err := readTUNLink()
		if err == nil {
			if owner == 0 {
				owner = link.luid
			}
			var down bool
			down, err = tunReleased(owner, link)
			if err == nil && down {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return errors.Join(errors.New("TUN adapter or route cleanup unconfirmed"), err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
