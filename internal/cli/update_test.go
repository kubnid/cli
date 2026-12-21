package cli

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func archiveOf(t *testing.T, content string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	if runtime.GOOS == "windows" {
		zw := zip.NewWriter(&buf)
		w, _ := zw.Create("kubnid.exe")
		io.WriteString(w, content)
		zw.Close()
		return buf.Bytes(), "zip"
	}
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range []struct{ name, body string }{{"LICENSE", "license"}, {"kubnid", content}} {
		tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o755, Size: int64(len(f.body)), Typeflag: tar.TypeReg})
		io.WriteString(tw, f.body)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes(), "tar.gz"
}

func TestUpdateChecksSumsBeforeReplacing(t *testing.T) {
	data, ext := archiveOf(t, "new binary")
	name := fmt.Sprintf("kubnid_1.2.0_%s_%s.%s", runtime.GOOS, runtime.GOARCH, ext)
	sum := sha256.Sum256(data)
	sums := hex.EncodeToString(sum[:]) + "  " + name + "\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + name:
			w.Write(data)
		case "/checksums.txt":
			io.WriteString(w, sums)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	rel := &release{Tag: "v1.2.0"}
	rel.Assets = append(rel.Assets, struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	}{name, srv.URL + "/" + name}, struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	}{"checksums.txt", srv.URL + "/checksums.txt"})

	target := filepath.Join(t.TempDir(), "kubnid")
	os.WriteFile(target, []byte("old binary"), 0o755)
	a := &App{HTTP: srv.Client(), Err: io.Discard}

	sums = strings.Repeat("0", 64) + "  " + name + "\n" // a tampered archive
	if err := a.install(context.Background(), rel, "1.2.0", target); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("tampered archive: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "old binary" {
		t.Fatal("the binary was replaced despite a bad checksum")
	}

	sums = hex.EncodeToString(sum[:]) + "  " + name + "\n"
	if err := a.install(context.Background(), rel, "1.2.0", target); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "new binary" {
		t.Fatalf("binary: %q", b)
	}
	if st, _ := os.Stat(target); runtime.GOOS != "windows" && st.Mode().Perm()&0o100 == 0 {
		t.Fatal("not executable")
	}
}
