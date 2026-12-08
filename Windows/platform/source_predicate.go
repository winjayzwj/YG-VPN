package platform

import (
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

type portInterval struct{ first, last int }

func sourcePorts(value string) ([]portInterval, error) {
	if value == "*" {
		return []portInterval{{0, 65535}}, nil
	}
	parts := strings.Split(strings.ReplaceAll(value, ",", "/"), "/")
	if len(parts) > 28 {
		return nil, errors.New("Mihomo supports at most 28 source port ranges")
	}
	ranges := make([]portInterval, 0, len(parts))
	for _, part := range parts {
		lo, hi, pair := strings.Cut(strings.TrimSpace(part), "-")
		if !pair {
			hi = lo
		}
		first, e1 := strconv.ParseUint(strings.Trim(lo, "[ ]"), 10, 16)
		last, e2 := strconv.ParseUint(strings.Trim(hi, "[ ]"), 10, 16)
		if e1 != nil || e2 != nil {
			return nil, errors.New("invalid TUN source port or range")
		}
		ranges = append(ranges, portInterval{int(min(first, last)), int(max(first, last))})
	}
	return ranges, nil
}

// Port membership changes only at an interval start or immediately after its end.
// Keep the empty class first to share the existing unmatched listener.
func portClasses(sets *[64][]portInterval) []uint64 {
	classes := []uint64{0}
	for _, ranges := range sets {
		for _, r := range ranges {
			for _, port := range [...]int{r.first, r.last + 1} {
				if port > 65535 {
					continue
				}
				var mask uint64
				for i, others := range sets {
					for _, other := range others {
						if port >= other.first && port <= other.last {
							mask |= uint64(1) << i
							break
						}
					}
				}
				if !slices.Contains(classes, mask) {
					classes = append(classes, mask)
				}
				if len(classes) > 65 {
					return classes
				}
			}
		}
	}
	return classes
}

// Prefixes matching one address form a containment chain. Each possible
// nonempty class has a most-specific prefix and contains all its ancestors.
func cidrClasses(prefixes *[64]netip.Prefix) []uint64 {
	classes := []uint64{0}
	for _, prefix := range prefixes {
		if !prefix.IsValid() {
			continue
		}
		var mask uint64
		for i, ancestor := range prefixes {
			if ancestor.IsValid() && ancestor.Bits() <= prefix.Bits() && ancestor.Contains(prefix.Addr()) {
				mask |= uint64(1) << i
			}
		}
		if !slices.Contains(classes, mask) {
			classes = append(classes, mask)
		}
	}
	return classes
}
