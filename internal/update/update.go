// Package update 检查并安装新版本：查 GitHub Releases 的最新 tag，
// 下载对应架构的二进制、比对 checksums.txt 里的 sha256，再原子覆盖当前可执行文件。
package update

import (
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
	"strconv"
	"strings"
	"time"
)

// maxBinary 限制下载体积，避免异常响应写满磁盘。
const maxBinary = 64 << 20

// maxChecksums 限制 checksums.txt 的读取体积。
const maxChecksums = 1 << 20

// userAgent 是 GitHub API 的必需标识，缺了会被拒。
const userAgent = "reality-one"

// 默认仓库与接口地址。
const (
	defaultRepo    = "G1oow/Reality-ONE"
	defaultAPIBase = "https://api.github.com/repos/" + defaultRepo
)

// InstallScriptURL 是安装脚本地址，失败时给用户兜底。
const InstallScriptURL = "https://raw.githubusercontent.com/G1oow/Reality-ONE/main/install.sh"

// Release 是 GitHub release 的关键信息。
type Release struct {
	Tag       string
	Name      string
	Notes     string
	URL       string
	Published time.Time
	Assets    map[string]string // 资产名 → 下载地址
}

// Client 访问 GitHub Releases。
type Client struct {
	HTTP    *http.Client
	APIBase string
	GOOS    string
	GOARCH  string
	Timeout time.Duration
}

// New 返回使用生产配置的客户端。
func New() *Client {
	return &Client{
		HTTP:    &http.Client{Timeout: 30 * time.Second},
		APIBase: defaultAPIBase,
		GOOS:    runtime.GOOS,
		GOARCH:  runtime.GOARCH,
		Timeout: 30 * time.Second,
	}
}

type apiRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	HTMLURL     string    `json:"html_url"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

// Latest 查询最新 release。
func (c *Client) Latest(ctx context.Context) (Release, error) {
	body, status, err := c.get(ctx, c.apiBase()+"/releases/latest", maxChecksums)
	if err != nil {
		return Release{}, err
	}
	if status == http.StatusForbidden || status == http.StatusTooManyRequests {
		return Release{}, fmt.Errorf("GitHub API 限流（%d），稍后重试或手动安装", status)
	}
	if status == http.StatusNotFound {
		return Release{}, fmt.Errorf("仓库还没有 release，先发布一个 tag")
	}
	if status != http.StatusOK {
		return Release{}, fmt.Errorf("GitHub API 返回 %d", status)
	}

	var r apiRelease
	if err := json.Unmarshal(body, &r); err != nil {
		return Release{}, fmt.Errorf("解析 release 失败: %w", err)
	}
	rel := Release{
		Tag:       r.TagName,
		Name:      r.Name,
		Notes:     r.Body,
		URL:       r.HTMLURL,
		Published: r.PublishedAt,
		Assets:    make(map[string]string, len(r.Assets)),
	}
	for _, a := range r.Assets {
		rel.Assets[a.Name] = a.BrowserDownloadURL
	}
	if rel.Tag == "" {
		return Release{}, fmt.Errorf("release 里没有 tag_name")
	}
	return rel, nil
}

// AssetName 返回当前平台对应的资产名。
func (c *Client) AssetName() string {
	goos := c.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	arch := c.GOARCH
	if arch == "" {
		arch = runtime.GOARCH
	}
	return fmt.Sprintf("reality-one-%s-%s", goos, arch)
}

// Install 把 release 里的对应二进制装到 dest（通常就是当前可执行文件）。
//
// 流程：下载二进制与 checksums.txt → 比对 sha256 → 写同目录临时文件 →
// 沿用原文件权限 → rename 覆盖。任何一步失败都不会动 dest。
func (c *Client) Install(ctx context.Context, rel Release, dest string) (string, error) {
	goos := c.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos != "linux" {
		return "", fmt.Errorf("只提供 linux 二进制，当前系统是 %s：请从源码构建或手动安装", goos)
	}
	if dest == "" {
		return "", fmt.Errorf("未指定安装路径")
	}

	asset := c.AssetName()
	binURL, ok := rel.Assets[asset]
	if !ok || binURL == "" {
		return "", fmt.Errorf("%s 里没有 %s", rel.Tag, asset)
	}
	sumURL, ok := rel.Assets["checksums.txt"]
	if !ok || sumURL == "" {
		return "", fmt.Errorf("%s 里没有 checksums.txt，无法校验", rel.Tag)
	}

	bin, _, err := c.get(ctx, binURL, maxBinary)
	if err != nil {
		return "", fmt.Errorf("下载 %s 失败: %w", asset, err)
	}
	sums, _, err := c.get(ctx, sumURL, maxChecksums)
	if err != nil {
		return "", fmt.Errorf("下载 checksums.txt 失败: %w", err)
	}
	expect, err := checksumFor(string(sums), asset)
	if err != nil {
		return "", err
	}
	actual := sha256Hex(bin)
	if !strings.EqualFold(expect, actual) {
		return "", fmt.Errorf("sha256 不匹配：期望 %s，实际 %s", expect, actual)
	}

	dir := filepath.Dir(dest)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dest)+".new-*")
	if err != nil {
		return "", fmt.Errorf("在 %s 建临时文件失败（可能没有写权限，请用 sudo 运行或手动执行 install.sh）: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if _, err := tmp.Write(bin); err != nil {
		cleanup()
		return "", fmt.Errorf("写入临时文件失败: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return "", fmt.Errorf("刷盘失败: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("关闭临时文件失败: %w", err)
	}

	// 沿用原文件权限；原文件不存在时用 0755。
	mode := os.FileMode(0o755)
	if info, statErr := os.Stat(dest); statErr == nil {
		mode = info.Mode().Perm()
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("设置权限失败: %w", err)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		_ = os.Remove(tmpName)
		return "", fmt.Errorf("覆盖 %s 失败（可能没有写权限，请用 sudo 运行或手动执行 install.sh）: %w", dest, err)
	}
	return dest, nil
}

// Cleanup 删除 dest 同目录里由自更新留下的旧版残余文件，返回删除数量。
//
// 只匹配本程序生成的名字：中断下载留下的 .<base>.new-*，以及旧版备份
// .<base>.old-* / <base>.old。目录里的其他文件一律不动。
func Cleanup(dest string) (int, error) {
	if dest == "" {
		return 0, nil
	}
	dir := filepath.Dir(dest)
	base := filepath.Base(dest)
	patterns := []string{
		filepath.Join(dir, "."+base+".new-*"),
		filepath.Join(dir, "."+base+".old-*"),
		filepath.Join(dir, base+".old"),
	}

	removed := 0
	var errs []error
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			errs = append(errs, fmt.Errorf("匹配 %s 失败: %w", pattern, err))
			continue
		}
		for _, path := range matches {
			info, statErr := os.Lstat(path)
			if statErr != nil {
				if !os.IsNotExist(statErr) {
					errs = append(errs, fmt.Errorf("检查 %s 失败: %w", path, statErr))
				}
				continue
			}
			if info.IsDir() {
				continue
			}
			if err := os.Remove(path); err != nil {
				if !os.IsNotExist(err) {
					errs = append(errs, fmt.Errorf("删除 %s 失败: %w", path, err))
				}
				continue
			}
			removed++
		}
	}
	return removed, errors.Join(errs...)
}

// CompareVersion 比较两个版本号，返回 -1（cur 更旧）、0（相同）、1（cur 更新）。
// 版本号去掉可选的 v 前缀，按 . 拆段做数字比较；非数字段按 0 处理。
func CompareVersion(cur, latest string) (int, error) {
	c, err := parseVersion(cur)
	if err != nil {
		return 0, err
	}
	l, err := parseVersion(latest)
	if err != nil {
		return 0, err
	}
	for i := 0; i < len(c) || i < len(l); i++ {
		var a, b int
		if i < len(c) {
			a = c[i]
		}
		if i < len(l) {
			b = l[i]
		}
		switch {
		case a < b:
			return -1, nil
		case a > b:
			return 1, nil
		}
	}
	return 0, nil
}

func parseVersion(v string) ([]int, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil, fmt.Errorf("版本号为空")
	}
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	// 开发构建没有版本语义，一律视为最旧。
	if v == "dev" || strings.HasPrefix(v, "dev-") {
		return []int{0}, nil
	}
	parts := strings.Split(v, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		// 允许 1.2.3-rc1 这类后缀：只取前面的数字。
		digits := p
		if i := strings.IndexFunc(p, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
			digits = p[:i]
		}
		if digits == "" {
			out = append(out, 0)
			continue
		}
		n, err := strconv.Atoi(digits)
		if err != nil {
			return nil, fmt.Errorf("版本号 %q 无法解析", v)
		}
		out = append(out, n)
	}
	return out, nil
}

// checksumFor 从 checksums.txt 里取指定文件的 sha256，兼容 `hash  name` 与 `hash *name`。
func checksumFor(text, asset string) (string, error) {
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name == asset {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("checksums.txt 里没有 %s", asset)
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (c *Client) apiBase() string {
	if c.APIBase != "" {
		return strings.TrimSuffix(c.APIBase, "/")
	}
	return defaultAPIBase
}

// get 发起一次 GET 并返回响应体与状态码；非 2xx 不当作传输错误。
func (c *Client) get(ctx context.Context, url string, limit int64) ([]byte, int, error) {
	if c == nil {
		return nil, 0, fmt.Errorf("update 客户端未初始化")
	}
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("构造请求失败: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/vnd.github+json, application/octet-stream, */*")

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("请求 %s 失败: %w", hostOf(url), err)
	}
	defer resp.Body.Close()

	body, readErr := io.ReadAll(io.LimitReader(resp.Body, limit))
	if readErr != nil {
		return nil, resp.StatusCode, fmt.Errorf("读取 %s 响应失败: %w", hostOf(url), readErr)
	}
	return body, resp.StatusCode, nil
}

func hostOf(raw string) string {
	if i := strings.Index(raw, "://"); i >= 0 {
		raw = raw[i+3:]
	}
	if i := strings.IndexAny(raw, "/?"); i >= 0 {
		raw = raw[:i]
	}
	return raw
}

// Executable 返回当前可执行文件的真实路径（解开符号链接）。
func Executable() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("无法确定当前可执行文件: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return exe, nil
}
