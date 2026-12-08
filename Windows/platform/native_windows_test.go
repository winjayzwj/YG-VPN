package platform

import (
	"bytes"
	"testing"

	"golang.org/x/sys/windows"
)

func TestDPAPIRoundTrip(t *testing.T) {
	input := []byte("YG VPN offline credential test")
	sealed, err := Seal(input)
	if err != nil {
		t.Fatal(err)
	}
	if len(sealed) == 0 || bytes.Contains(sealed, input) {
		t.Fatal("plaintext escaped DPAPI")
	}
	got, err := Unseal(sealed)
	if err != nil || !bytes.Equal(got, input) {
		t.Fatalf("DPAPI round trip failed: %v", err)
	}
	if _, err = Unseal([]byte("not a DPAPI blob")); err == nil {
		t.Fatal("accepted unprotected credentials")
	}
}

func TestTUNServiceACL(t *testing.T) {
	for _, tc := range []struct {
		extra string
		allow bool
	}{
		{"(A;;CCLCRC;;;IU)", true},
		{"(A;;RP;;;IU)", false}, // SERVICE_START
		{"(A;;WD;;;BU)", false}, // WRITE_DAC
		{"(A;;DC;;;WD)", false}, // SERVICE_CHANGE_CONFIG
	} {
		sd, e := windows.SecurityDescriptorFromString("O:BAD:P(A;;GA;;;SY)(A;;GA;;;BA)" + tc.extra)
		if e != nil {
			t.Fatal(e)
		}
		e = protectedACL(sd, serviceName, windows.SERVICE_CHANGE_CONFIG|windows.SERVICE_START|windows.GENERIC_EXECUTE)
		if (e == nil) != tc.allow {
			t.Fatalf("ACL %s: %v", tc.extra, e)
		}
	}
}
