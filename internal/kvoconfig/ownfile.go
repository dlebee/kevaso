package kvoconfig

import (
	"errors"
	"fmt"
	"io"
	"os"
)

// maxOwnFile is the most a file of another program's (config.d, kvoadm's clusters.d) may hold.
const maxOwnFile = 1 << 20

// ReadOwnFile reads a file another program put in a folder kvo or kvoadm reads: opened once, then
// checked on what was opened (a regular file, the person's own, not writable by other accounts, at
// most 1 MiB). A FIFO or device never blocks the read: it is opened without waiting, and refused.
func ReadOwnFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|openNoWait, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if err := OwnedFile(fi); err != nil {
		return nil, err
	}
	if fi.Size() > maxOwnFile {
		return nil, fmt.Errorf("larger than %d bytes", maxOwnFile)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxOwnFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxOwnFile {
		return nil, fmt.Errorf("larger than %d bytes", maxOwnFile)
	}
	return b, nil
}

// OwnedDir is why a folder of other programs' files (config.d, clusters.d) isn't read: another
// account owns it or can write in it, or it isn't a folder.
func OwnedDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return errors.New("not a folder")
	}
	return OwnedFile(fi)
}
