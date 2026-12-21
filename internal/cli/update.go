package cli

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

type release struct {
	Tag    string `json:"tag_name"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

// addUpdate adds "update": the latest release of kubnid/cli, checked against its checksums file (ACC-073).
func (a *App) addUpdate(root *cobra.Command) {
	var check bool
	cmd := &cobra.Command{
		Use:     "update",
		Short:   "Update kubnid to the latest version (checksum verified)",
		GroupID: "session",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(c.Context(), 5*time.Minute)
			defer cancel()
			rel, err := a.latest(ctx)
			if err != nil {
				return err
			}
			latest := strings.TrimPrefix(rel.Tag, "v")
			current := strings.TrimPrefix(a.Version, "v")
			if latest == current {
				fmt.Fprintf(a.Err, "kubnid %s is the latest version.\n", current)
				return nil
			}
			if check {
				fmt.Fprintf(a.Out, "kubnid %s is available (this is %s).\n", latest, current)
				return nil
			}
			if a.Version == "dev" {
				return fail("this is a development build: install a release instead")
			}
			self, err := os.Executable()
			if err != nil {
				return err
			}
			if self, err = filepath.EvalSymlinks(self); err != nil {
				return err
			}
			if err := a.install(ctx, rel, latest, self); err != nil {
				return err
			}
			fmt.Fprintf(a.Err, "kubnid %s installed (checksum verified).\n", latest)
			return nil
		},
	}
	cmd.Flags().BoolVar(&check, "check", false, "only say whether a newer version exists")
	root.AddCommand(cmd)
}

func (a *App) latest(ctx context.Context) (*release, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.E.Releases, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	res, err := a.HTTP.Do(req)
	if err != nil {
		return nil, fail("cannot reach the releases: %v", unwrapURL(err))
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fail("the releases answered %d", res.StatusCode)
	}
	var r release
	if err := json.NewDecoder(res.Body).Decode(&r); err != nil || r.Tag == "" {
		return nil, fail("the latest release is unreadable")
	}
	return &r, nil
}

func (a *App) download(ctx context.Context, u string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	res, err := a.HTTP.Do(req)
	if err != nil {
		return nil, fail("download failed: %v", unwrapURL(err))
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fail("download answered %d", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, limit))
}

// install downloads the release's archive for this platform, checks it against checksums.txt and replaces target.
func (a *App) install(ctx context.Context, rel *release, version, target string) error {
	ext := "tar.gz"
	if runtime.GOOS == "windows" {
		ext = "zip"
	}
	archive := fmt.Sprintf("kubnid_%s_%s_%s.%s", version, runtime.GOOS, runtime.GOARCH, ext)
	var archiveURL, sumsURL string
	for _, as := range rel.Assets {
		switch as.Name {
		case archive:
			archiveURL = as.URL
		case "checksums.txt":
			sumsURL = as.URL
		}
	}
	if archiveURL == "" || sumsURL == "" {
		return fail("release %s has no %s or no checksums.txt", rel.Tag, archive)
	}
	sums, err := a.download(ctx, sumsURL, 1<<20)
	if err != nil {
		return err
	}
	want := ""
	sc := bufio.NewScanner(bytes.NewReader(sums))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && f[1] == archive {
			want = f[0]
		}
	}
	if want == "" {
		return fail("checksums.txt does not list %s", archive)
	}
	data, err := a.download(ctx, archiveURL, 200<<20)
	if err != nil {
		return err
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != want {
		return fail("the checksum of %s does not match: nothing installed", archive)
	}
	bin, err := extract(data, ext)
	if err != nil {
		return err
	}
	if err := replaceExecutable(target, bin); err != nil {
		return fail("cannot replace %s: %v (installed by a package manager? update it there)", target, err)
	}
	return nil
}

func extract(data []byte, ext string) ([]byte, error) {
	name := "kubnid"
	if runtime.GOOS == "windows" {
		name = "kubnid.exe"
	}
	if ext == "zip" {
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			return nil, err
		}
		for _, f := range zr.File {
			if filepath.Base(f.Name) == name {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, 200<<20))
			}
		}
		return nil, errors.New("the archive has no kubnid binary")
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil, errors.New("the archive has no kubnid binary")
		}
		if err != nil {
			return nil, err
		}
		if filepath.Base(h.Name) == name && h.Typeflag == tar.TypeReg {
			return io.ReadAll(io.LimitReader(tr, 200<<20))
		}
	}
}

// replaceExecutable writes the new binary next to the old one and renames it over it (on Windows, the running
// binary is moved aside first).
func replaceExecutable(path string, bin []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".kubnid-new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(bin); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil && runtime.GOOS != "windows" {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		old := path + ".old"
		_ = os.Remove(old)
		if err := os.Rename(path, old); err != nil {
			return err
		}
	}
	return os.Rename(tmp.Name(), path)
}

// removeOldBinary deletes the binary a Windows update moved aside (it cannot be deleted while it runs).
func removeOldBinary() {
	if runtime.GOOS != "windows" {
		return
	}
	if self, err := os.Executable(); err == nil {
		_ = os.Remove(self + ".old")
	}
}
