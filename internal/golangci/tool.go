package golangci

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const (
	version  = "2.16.0"
	releases = "https://github.com/golangci/golangci-lint/releases/download/v" + version + "/"
)

// Archive SHA-256 from golangci-lint-2.16.0-checksums.txt, then SHA-256 of
// golangci-lint extracted from that verified archive for offline cache hits.
type digests struct{ archive, binary string }

var platforms = map[string]digests{
	"linux-amd64":  {"9bb2f6f4a1d527a30f4dbf185efcb6435e86578f3bef62eb0a476467ca15e758", "604edcaed6c6bcd19557b8d438852be9193526e82aec13bcc27307db7f101aaa"},
	"linux-arm64":  {"528fd13315d32c624407cbd1f8e0193cbb469c3911ff5c998fbc5a40091e1066", "9200b1d90cbad0d253cb16afb5496e531e6fcbfc22cc32c107d99a6e1142f14d"},
	"darwin-amd64": {"7710ab59de86192b35ec8426689c2f872a76ee4bd9bb32d1b5250a46bcdbe073", "a913f0569ee059a3addc892b8fb13761f4dc32dbad144495e6754548dad7399b"},
	"darwin-arm64": {"8f3104e0d219eab74e020263cc3b7a19f5b8868bbf4778ccce2eaaa86bfe5bcf", "aba30098b60b72d4ea7d4567e9116eefb2d4691b85cb5ecd275d13bb37063de9"},
}

func executable(ctx context.Context) (string, error) {
	platform := runtime.GOOS + "-" + runtime.GOARCH
	pin, ok := platforms[platform]
	if !ok {
		return "", fmt.Errorf("unsupported platform %s", platform)
	}
	root, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	name := "golangci-lint-" + version + "-" + platform
	dir := filepath.Join(root, "lintyrant", name)
	path := filepath.Join(dir, "golangci-lint")
	f, err := os.Open(path)
	if err == nil {
		defer func() { _ = f.Close() }()
		return path, verify(f, pin.binary)
	}
	if !os.IsNotExist(err) {
		return "", err
	}
	if err = os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releases+name+".tar.gz", nil)
	if err != nil {
		return "", err
	}
	client := http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: %s", req.URL, resp.Status)
	}
	return path, install(resp.Body, path, name, pin)
}

func verify(r io.Reader, want string) error {
	h := sha256.New()
	if _, err := io.Copy(h, r); err != nil {
		return err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != want {
		return fmt.Errorf("SHA-256 mismatch (expected %s)", want)
	}
	return nil
}

func install(body io.Reader, path, name string, pin digests) error {
	archive, err := io.ReadAll(io.LimitReader(body, 64<<20))
	if err != nil {
		return err
	}
	if err = verify(bytes.NewReader(archive), pin.archive); err != nil {
		return err
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err != nil {
			return fmt.Errorf("extract golangci-lint: %w", err)
		}
		if hdr.Name == name+"/golangci-lint" && hdr.Typeflag == tar.TypeReg {
			break
		}
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".download-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	err = verify(io.TeeReader(tr, f), pin.binary)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Chmod(f.Name(), 0o700); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
