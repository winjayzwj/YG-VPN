package platform

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type failedTail struct{}

func (failedTail) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestPropertyPrivateReplacementIsAllOrNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings")
	if err := WritePrivate(path, strings.NewReader("old")); err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 4095, 4096, 65537} {
		prefix := strings.NewReader(strings.Repeat("x", size))
		if err := WritePrivate(path, io.MultiReader(prefix, failedTail{})); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatal("failed write acknowledged", err)
		}
		if err := WriteSealedJSON(path, size, func([]byte) ([]byte, error) { return nil, io.ErrClosedPipe }); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 1 {
			t.Fatal("temporary file remained")
		}
		if data, err := os.ReadFile(path); err != nil || string(data) != "old" {
			t.Fatal("previous file changed", size)
		}
	}
}
