package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestCompareVersion(t *testing.T) {
	cases := []struct {
		cur, latest string
		want        int
	}{
		{"0.2.0", "v0.3.0", -1},
		{"v0.3.0", "0.3.0", 0},
		{"0.3.1", "v0.3.0", 1},
		{"0.2.9", "v0.3.0", -1},
		{"0.10.0", "v0.9.9", 1},
		{"dev", "v0.3.0", -1},
		{"0.2.0", "v0.2.0-rc1", 0},
	}
	for _, c := range cases {
		got, err := CompareVersion(c.cur, c.latest)
		if err != nil {
			t.Fatalf("CompareVersion(%q, %q) 报错: %v", c.cur, c.latest, err)
		}
		if got != c.want {
			t.Fatalf("CompareVersion(%q, %q) = %d，期望 %d", c.cur, c.latest, got, c.want)
		}
	}
	if _, err := CompareVersion("", "v0.3.0"); err == nil {
		t.Fatal("空版本号应报错")
	}
}

// fakeRelease 起一个假 GitHub：/releases/latest 返回 JSON，资产走独立路径。
func fakeRelease(t *testing.T, tag, binary string, sums string) (*Client, func()) {
	t.Helper()
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/releases/latest", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "" {
			t.Error("请求必须带 User-Agent")
		}
		fmt.Fprintf(w, `{"tag_name":%q,"name":%q,"html_url":"https://example.test/rel","published_at":"2026-12-01T00:00:00Z","assets":[
			{"name":"reality-one-linux-amd64","browser_download_url":"%s/bin"},
			{"name":"reality-one-linux-arm64","browser_download_url":"%s/bin-arm"},
			{"name":"checksums.txt","browser_download_url":"%s/sums"}]}`,
			tag, tag, srv.URL, srv.URL, srv.URL)
	})
	mux.HandleFunc("/bin", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, binary) })
	mux.HandleFunc("/bin-arm", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "arm-binary") })
	mux.HandleFunc("/sums", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, sums) })

	srv = httptest.NewServer(mux)
	c := &Client{
		HTTP:    srv.Client(),
		APIBase: srv.URL,
		GOOS:    "linux",
		GOARCH:  "amd64",
		Timeout: 5 * time.Second,
	}
	return c, srv.Close
}

func sha256Of(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestLatestParsesRelease(t *testing.T) {
	c, done := fakeRelease(t, "v0.3.0", "new-binary", "x  reality-one-linux-amd64\n")
	defer done()

	rel, err := c.Latest(context.Background())
	if err != nil {
		t.Fatalf("Latest 不应报错: %v", err)
	}
	if rel.Tag != "v0.3.0" || rel.URL != "https://example.test/rel" {
		t.Fatalf("release 解析不对: %+v", rel)
	}
	if rel.Published.IsZero() {
		t.Fatal("发布日期应被解析")
	}
	if len(rel.Assets) != 3 {
		t.Fatalf("应解析出 3 个资产，实际 %d", len(rel.Assets))
	}
	if c.AssetName() != "reality-one-linux-amd64" {
		t.Fatalf("资产名不对: %s", c.AssetName())
	}
}

func TestLatestReportsRateLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	c := &Client{HTTP: srv.Client(), APIBase: srv.URL, GOOS: "linux", GOARCH: "amd64"}
	_, err := c.Latest(context.Background())
	if err == nil || !strings.Contains(err.Error(), "限流") {
		t.Fatalf("403 应提示限流，实际 %v", err)
	}
}

func TestInstallWritesVerifiedBinary(t *testing.T) {
	const binary = "#!/bin/sh\necho v0.3.0\n"
	c, done := fakeRelease(t, "v0.3.0", binary,
		sha256Of(binary)+"  reality-one-linux-amd64\n")
	defer done()

	rel, err := c.Latest(context.Background())
	if err != nil {
		t.Fatalf("Latest 不应报错: %v", err)
	}

	dir := t.TempDir()
	dest := filepath.Join(dir, "reality-one")
	if err := os.WriteFile(dest, []byte("old"), 0o755); err != nil {
		t.Fatalf("准备旧文件失败: %v", err)
	}

	got, err := c.Install(context.Background(), rel, dest)
	if err != nil {
		t.Fatalf("Install 不应报错: %v", err)
	}
	if got != dest {
		t.Fatalf("Install 应返回目标路径，实际 %q", got)
	}
	raw, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("读取目标失败: %v", err)
	}
	if string(raw) != binary {
		t.Fatalf("目标内容应为新二进制，实际 %q", string(raw))
	}
	// Windows 上 Chmod 不生效（Perm 恒为 0666），权限沿用只在类 Unix 平台可验证。
	if runtime.GOOS != "windows" {
		info, err := os.Stat(dest)
		if err != nil {
			t.Fatalf("stat 失败: %v", err)
		}
		if info.Mode().Perm() != 0o755 {
			t.Fatalf("应沿用原权限 0755，实际 %v", info.Mode().Perm())
		}
	}
	// 临时文件不应残留
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("读目录失败: %v", err)
	}
	for _, e := range entries {
		if e.Name() != "reality-one" {
			t.Fatalf("目录里不应残留临时文件，发现 %q", e.Name())
		}
	}
}

func TestCleanupRemovesOnlyUpdateLeftovers(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "reality-one")
	keep := []string{"reality-one", "other.txt", "reality-one-linux-amd64"}
	stale := []string{
		".reality-one.new-123456",
		".reality-one.old-123456",
		"reality-one.old",
	}
	for _, name := range append(append([]string{}, keep...), stale...) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(name), 0o644); err != nil {
			t.Fatalf("准备 %s 失败: %v", name, err)
		}
	}

	removed, err := Cleanup(dest)
	if err != nil {
		t.Fatalf("Cleanup 不应报错: %v", err)
	}
	if removed != len(stale) {
		t.Fatalf("应删除 %d 个残留文件，实际 %d", len(stale), removed)
	}
	for _, name := range stale {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("残留文件 %s 应被删除", name)
		}
	}
	for _, name := range keep {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("无关文件 %s 不应被删除: %v", name, err)
		}
	}
}

func TestCleanupIgnoresDirectoriesAndMissingDir(t *testing.T) {
	dir := t.TempDir()
	dest := filepath.Join(dir, "reality-one")
	staleDir := filepath.Join(dir, ".reality-one.new-dir")
	if err := os.Mkdir(staleDir, 0o755); err != nil {
		t.Fatalf("准备目录失败: %v", err)
	}
	removed, err := Cleanup(dest)
	if err != nil {
		t.Fatalf("Cleanup 不应报错: %v", err)
	}
	if removed != 0 {
		t.Fatalf("目录不应被当作残留文件删除，实际删除 %d 个", removed)
	}
	if _, err := os.Stat(staleDir); err != nil {
		t.Fatalf("目录应保留: %v", err)
	}

	removed, err = Cleanup(filepath.Join(dir, "missing", "reality-one"))
	if err != nil || removed != 0 {
		t.Fatalf("目录不存在时应安静返回，实际 removed=%d err=%v", removed, err)
	}
}

func TestCleanupEmptyDest(t *testing.T) {
	removed, err := Cleanup("")
	if err != nil || removed != 0 {
		t.Fatalf("空 dest 应安静返回，实际 removed=%d err=%v", removed, err)
	}
}

func TestInstallRejectsChecksumMismatch(t *testing.T) {
	c, done := fakeRelease(t, "v0.3.0", "new-binary", sha256Of("something-else")+"  reality-one-linux-amd64\n")
	defer done()

	rel, err := c.Latest(context.Background())
	if err != nil {
		t.Fatalf("Latest 不应报错: %v", err)
	}

	dir := t.TempDir()
	dest := filepath.Join(dir, "reality-one")
	if err := os.WriteFile(dest, []byte("old"), 0o755); err != nil {
		t.Fatalf("准备旧文件失败: %v", err)
	}

	if _, err := c.Install(context.Background(), rel, dest); err == nil {
		t.Fatal("sha256 不匹配时应报错")
	}
	raw, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("读取目标失败: %v", err)
	}
	if string(raw) != "old" {
		t.Fatalf("校验失败时不应覆盖原文件，实际 %q", string(raw))
	}
}

func TestInstallRejectsNonLinux(t *testing.T) {
	c := &Client{GOOS: "windows", GOARCH: "amd64"}
	rel := Release{Tag: "v0.3.0", Assets: map[string]string{"reality-one-windows-amd64": "http://x"}}
	if _, err := c.Install(context.Background(), rel, "dest"); err == nil {
		t.Fatal("非 linux 平台应报错")
	} else if !strings.Contains(err.Error(), "linux") {
		t.Fatalf("错误应说明只支持 linux，实际 %v", err)
	}
}

func TestInstallRequiresAssets(t *testing.T) {
	c := &Client{GOOS: "linux", GOARCH: "amd64"}
	if _, err := c.Install(context.Background(), Release{Tag: "v0.3.0", Assets: map[string]string{}}, "dest"); err == nil {
		t.Fatal("缺少资产时应报错")
	}
}

func TestChecksumForAcceptsStarPrefix(t *testing.T) {
	text := "aaa  other-file\nbbb *reality-one-linux-amd64\n"
	got, err := checksumFor(text, "reality-one-linux-amd64")
	if err != nil {
		t.Fatalf("checksumFor 不应报错: %v", err)
	}
	if got != "bbb" {
		t.Fatalf("应解析出 bbb，实际 %q", got)
	}
	if _, err := checksumFor(text, "missing"); err == nil {
		t.Fatal("找不到资产时应报错")
	}
}
