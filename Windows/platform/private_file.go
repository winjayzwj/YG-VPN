package platform

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
)

// WritePrivate replaces a private file only after the complete new contents
// have been flushed. The temporary file stays in the protected parent.
func WritePrivate(path string, data io.Reader) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = io.Copy(f, data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func WriteSealedJSON(path string, value any, seal func([]byte) ([]byte, error)) error {
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	defer clear(b)
	sealed, err := seal(b)
	if err != nil {
		return err
	}
	return WritePrivate(path, bytes.NewReader(sealed))
}
