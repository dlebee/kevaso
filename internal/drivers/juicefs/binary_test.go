package juicefs

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func tarball(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, b := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(b)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write(b)
	}
	_ = tw.Close()
	_ = gz.Close()
	return buf.Bytes()
}

func TestEnsureBinaryChecksBothDigests(t *testing.T) {
	bin := []byte("#!juicefs build")
	arch := tarball(t, map[string][]byte{"README.md": []byte("x"), "juicefs": bin})
	serve := func(b []byte) func(context.Context, string) (io.ReadCloser, error) {
		return func(context.Context, string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b)), nil }
	}
	dst := filepath.Join(t.TempDir(), "lib", "juicefs")
	good := Release{URL: "https://example.test/j.tgz", SHA256: sum(arch), BinarySHA256: sum(bin)}
	if err := ensureBinary(context.Background(), good, dst, serve(arch)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); !bytes.Equal(b, bin) {
		t.Fatalf("installed %q", b)
	}
	if fi, _ := os.Stat(dst); fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// Already there with the right digest: nothing is fetched.
	if err := ensureBinary(context.Background(), good, dst, func(context.Context, string) (io.ReadCloser, error) {
		t.Fatal("fetched again")
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	for name, r := range map[string]Release{
		"archive digest": {URL: good.URL, SHA256: sum([]byte("other")), BinarySHA256: good.BinarySHA256},
		"binary digest":  {URL: good.URL, SHA256: good.SHA256, BinarySHA256: sum([]byte("other"))},
	} {
		d := filepath.Join(t.TempDir(), "juicefs")
		if err := ensureBinary(context.Background(), r, d, serve(arch)); err == nil || !strings.Contains(err.Error(), "digest") {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(d); err == nil {
			t.Errorf("%s: a binary that failed its check was installed", name)
		}
	}
	noBin := tarball(t, map[string][]byte{"README.md": []byte("x")})
	if err := ensureBinary(context.Background(), Release{URL: good.URL, SHA256: sum(noBin), BinarySHA256: good.BinarySHA256}, filepath.Join(t.TempDir(), "j"), serve(noBin)); err == nil || !strings.Contains(err.Error(), "no juicefs") {
		t.Fatalf("no member: %v", err)
	}
}

func TestReleasesArePinned(t *testing.T) {
	for arch, r := range Releases {
		if len(r.SHA256) != 64 || len(r.BinarySHA256) != 64 || !strings.Contains(r.URL, "/v"+Version+"/") || !strings.Contains(r.URL, "linux-"+arch) {
			t.Errorf("%s: %+v", arch, r)
		}
	}
}
