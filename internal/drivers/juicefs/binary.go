package juicefs

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
)

// Version is the JuiceFS release the driver runs. The worker fetches it the first time a JuiceFS
// class exists, checked against the pinned digests below; nothing else is ever run as juicefs.
const Version = "1.4.2"

// DefaultBinary is where the worker keeps it.
const DefaultBinary = "/usr/local/lib/kevaso/juicefs/juicefs"

// Release is one CPU's pinned build: the archive's digest (GitHub's published one) and the
// juicefs binary's inside it.
type Release struct {
	URL, SHA256, BinarySHA256 string
}

// Releases are Version's Linux builds, by GOARCH.
var Releases = map[string]Release{
	"amd64": {URL: "https://github.com/juicedata/juicefs/releases/download/v1.4.2/juicefs-1.4.2-linux-amd64.tar.gz",
		SHA256: "79648a0a67145bf42ca4e8336578c13a5bbc9a0bd34df340b3b93dac1e975247", BinarySHA256: "6d450d3c151b6affede364d9a198d2505111b0612a5fb4d31613444c635174cc"},
	"arm64": {URL: "https://github.com/juicedata/juicefs/releases/download/v1.4.2/juicefs-1.4.2-linux-arm64.tar.gz",
		SHA256: "19f72a30d3642a2f7971c8c4a31d2647de62f19520716e85c3a777de5f4c9036", BinarySHA256: "3c1d7c2d15b4d65949cc809552401e6a01ddb6f5ef313f9df96b8989435b2bd8"},
}

// maxArchive caps the download (the builds are ~40 MB), maxBinary the file kept.
const (
	maxArchive = 128 << 20
	maxBinary  = 256 << 20
)

// EnsureBinary puts this CPU's pinned juicefs at dst, once: a file already there with the right
// digest is kept. The archive is checked before it is opened, the binary before it is renamed
// into place.
func EnsureBinary(ctx context.Context, dst string, get func(ctx context.Context, url string) (io.ReadCloser, error)) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("the JuiceFS driver runs on Linux workers only")
	}
	r, ok := Releases[runtime.GOARCH]
	if !ok {
		return fmt.Errorf("no pinned JuiceFS %s build for %s", Version, runtime.GOARCH)
	}
	return ensureBinary(ctx, r, dst, get)
}

func ensureBinary(ctx context.Context, r Release, dst string, get func(ctx context.Context, url string) (io.ReadCloser, error)) error {
	if got, err := fileDigest(dst); err == nil && got == r.BinarySHA256 {
		return nil
	}
	if get == nil {
		get = httpGet
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	archive := dst + ".tar.gz.download"
	defer func() { _ = os.Remove(archive) }()
	body, err := get(ctx, r.URL)
	if err != nil {
		return fmt.Errorf("fetch %s: %w", r.URL, err)
	}
	f, err := os.OpenFile(archive, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		_ = body.Close()
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, maxArchive+1))
	_ = body.Close()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("fetch %s: %w", r.URL, err)
	}
	if n > maxArchive {
		return fmt.Errorf("%s: bigger than %d bytes", r.URL, maxArchive)
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != r.SHA256 {
		return fmt.Errorf("%s: digest %s, want %s", r.URL, got, r.SHA256)
	}
	tmp := dst + ".download"
	defer func() { _ = os.Remove(tmp) }()
	if err := extract(archive, "juicefs", tmp); err != nil {
		return fmt.Errorf("%s: %w", r.URL, err)
	}
	if got, err := fileDigest(tmp); err != nil || got != r.BinarySHA256 {
		return fmt.Errorf("juicefs in %s: digest %s, want %s (%v)", r.URL, got, r.BinarySHA256, err)
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// extract writes the archive's regular file member to dst.
func extract(archive, member, dst string) error {
	f, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	for {
		hd, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("no %s in the archive", member)
		}
		if err != nil {
			return err
		}
		if hd.Name != member || hd.Typeflag != tar.TypeReg {
			continue
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o700)
		if err != nil {
			return err
		}
		n, err := io.Copy(out, io.LimitReader(tr, maxBinary+1))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err == nil && n > maxBinary {
			err = fmt.Errorf("%s is bigger than %d bytes", member, maxBinary)
		}
		return err
	}
}

func fileDigest(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func httpGet(ctx context.Context, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	return resp.Body, nil
}
