// Package egress 查询本机的出口 IP、ASN 与地区，并据此拉取候选前缀池。
//
// 所有数据都在线获取，不打包任何 GEO 数据库：出口 IP 走 Cloudflare cdn-cgi/trace，
// ASN 与地区走 RIPE stat，任一环节失败时退回 ipinfo.io。
package egress

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

// maxBody 限制单个响应体大小，避免异常响应吃光内存。
const maxBody = 8 << 20

// maxPrefixes 是前缀池的硬上限。大厂 ASN 动辄几千条前缀
// （实测 AS13335 有 5938 条），不设上限会让采样与内存都失控。
const maxPrefixes = 512

// userAgent 是所有外部请求共用的标识，部分接口会拒绝空 UA。
const userAgent = "reality-one"

// defaultTimeout 是单次请求的超时。RIPE 的 announced-prefixes 在超大 ASN
// （实测 AS9808 超过 20s）上会明显变慢，因此留出足够余量。
const defaultTimeout = 45 * time.Second

// Info 是一次出口画像：本机对外看到的地址与所属网络。
type Info struct {
	IP      string
	ASN     string // 形如 AS13335；未知时为空
	Holder  string // ASN 的注册名，如 "CLOUDFLARENET"
	Country string // ISO 3166-1 alpha-2，如 SG
	City    string
	Source  string // 实际生效的数据链路，用于排查
}

// String 给出人读的一行摘要。
func (i Info) String() string {
	parts := []string{"出口 IP " + orDash(i.IP)}
	if i.ASN != "" {
		as := i.ASN
		if i.Holder != "" {
			as += " " + i.Holder
		}
		parts = append(parts, as)
	}
	area := strings.TrimSpace(i.Country + " " + i.City)
	parts = append(parts, "地区 "+orDash(area))
	if i.Source != "" {
		parts = append(parts, "数据源 "+i.Source)
	}
	return strings.Join(parts, " · ")
}

// Endpoints 是各外部接口的地址；测试时整体替换成 httptest 地址。
type Endpoints struct {
	Trace        string // 出口 IP + 地区（Cloudflare）
	IPFallback   string // 纯文本出口 IP
	RIPEOverview string // ASN + holder，%s 为 IP
	RIPEGeo      string // 国家 / 城市，%s 为 IP
	RIPEPrefixes string // ASN 的 announced 前缀，%s 为 ASN
	RIPECountry  string // 国家的前缀列表，%s 为国家代码
	IPInfo       string // 回退画像，%s 为 IP
}

// DefaultEndpoints 返回生产环境的接口地址。
func DefaultEndpoints() Endpoints {
	return Endpoints{
		Trace:        "https://www.cloudflare.com/cdn-cgi/trace",
		IPFallback:   "https://api.ipify.org",
		RIPEOverview: "https://stat.ripe.net/data/prefix-overview/data.json?resource=%s",
		RIPEGeo:      "https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource=%s",
		RIPEPrefixes: "https://stat.ripe.net/data/announced-prefixes/data.json?resource=%s",
		RIPECountry:  "https://stat.ripe.net/data/country-resource-list/data.json?resource=%s&timeframe=1d",
		IPInfo:       "https://ipinfo.io/%s/json",
	}
}

// Client 访问上述接口。零值不可用，用 New 构造。
type Client struct {
	HTTP      *http.Client
	Endpoints Endpoints
	Timeout   time.Duration
}

// New 返回使用生产接口的客户端。
func New() *Client {
	return &Client{
		HTTP:      &http.Client{Timeout: defaultTimeout},
		Endpoints: DefaultEndpoints(),
		Timeout:   defaultTimeout,
	}
}

// Lookup 查询出口 IP、ASN 与地区。IP 是硬前提，拿不到就返回错误；
// ASN 与地区缺失只降级不报错，由调用方决定能否继续。
func (c *Client) Lookup(ctx context.Context) (Info, error) {
	var info Info
	ip, cc, traceErr := c.trace(ctx)
	if traceErr != nil {
		ip, traceErr = c.ipFallback(ctx)
		if traceErr != nil {
			return Info{}, fmt.Errorf("取出口 IP 失败: %w", traceErr)
		}
		info.Source = "ipify"
	} else {
		info.Source = "cloudflare-trace"
	}
	info.IP = ip
	info.Country = cc

	asn, holder, geoCC, city, ripeErr := c.ripe(ctx, ip)
	if ripeErr == nil {
		info.ASN, info.Holder = asn, holder
		if geoCC != "" {
			info.Country = geoCC
		}
		info.City = city
		return info, nil
	}

	// RIPE 不可用时退回 ipinfo：一次请求拿到 ASN 与国家，够生成候选池。
	asn, holder, geoCC, city, ipinfoErr := c.ipinfo(ctx, ip)
	if ipinfoErr == nil {
		info.ASN, info.Holder = asn, holder
		if geoCC != "" {
			info.Country = geoCC
		}
		info.City = city
		info.Source += "+ipinfo"
		return info, nil
	}
	// 两条链路都失败：IP 仍有价值，ASN / 地区留空，交给上层说明。
	info.Source += "+unknown"
	return info, nil
}

// trace 从 Cloudflare 的 cdn-cgi/trace 里取出口 IP 与国家代码。
func (c *Client) trace(ctx context.Context) (string, string, error) {
	body, err := c.get(ctx, c.Endpoints.Trace)
	if err != nil {
		return "", "", err
	}
	var ip, cc string
	for _, line := range strings.Split(string(body), "\n") {
		key, val, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "ip":
			ip = val
		case "loc":
			cc = val
		}
	}
	if net.ParseIP(ip) == nil {
		return "", "", fmt.Errorf("trace 响应里没有可用 IP")
	}
	return ip, strings.ToUpper(cc), nil
}

// ipFallback 用一个纯文本回显服务取出口 IP。
func (c *Client) ipFallback(ctx context.Context) (string, error) {
	body, err := c.get(ctx, c.Endpoints.IPFallback)
	if err != nil {
		return "", err
	}
	ip := strings.TrimSpace(string(body))
	if net.ParseIP(ip) == nil {
		return "", fmt.Errorf("回显服务返回的不是 IP: %q", truncate(ip, 40))
	}
	return ip, nil
}

type ripeOverview struct {
	Data struct {
		ASNs []struct {
			ASN    any    `json:"asn"`
			Holder string `json:"holder"`
		} `json:"asns"`
	} `json:"data"`
}

type ripeGeo struct {
	Data struct {
		Located []struct {
			Locations []struct {
				Country string `json:"country"`
				City    string `json:"city"`
			} `json:"locations"`
		} `json:"located_resources"`
	} `json:"data"`
}

// ripe 用 RIPE stat 查 ASN 与地区；ASN 接口失败即整体退回 ipinfo。
func (c *Client) ripe(ctx context.Context, ip string) (asn, holder, cc, city string, err error) {
	body, err := c.get(ctx, fmt.Sprintf(c.Endpoints.RIPEOverview, ip))
	if err != nil {
		return "", "", "", "", err
	}
	var ov ripeOverview
	if jsonErr := json.Unmarshal(body, &ov); jsonErr != nil {
		return "", "", "", "", fmt.Errorf("解析 prefix-overview 失败: %w", jsonErr)
	}
	if len(ov.Data.ASNs) == 0 {
		return "", "", "", "", fmt.Errorf("prefix-overview 没有返回 ASN")
	}
	asn = normalizeASN(fmt.Sprint(ov.Data.ASNs[0].ASN))
	holder = ov.Data.ASNs[0].Holder

	// 地区缺失不算失败：ASN 池仍然可用。
	geoBody, geoErr := c.get(ctx, fmt.Sprintf(c.Endpoints.RIPEGeo, ip))
	if geoErr != nil {
		return asn, holder, "", "", nil
	}
	var geo ripeGeo
	if jsonErr := json.Unmarshal(geoBody, &geo); jsonErr != nil {
		return asn, holder, "", "", nil
	}
	if len(geo.Data.Located) > 0 && len(geo.Data.Located[0].Locations) > 0 {
		loc := geo.Data.Located[0].Locations[0]
		cc, city = strings.ToUpper(loc.Country), loc.City
	}
	return asn, holder, cc, city, nil
}

type ipinfoResp struct {
	IP      string `json:"ip"`
	Country string `json:"country"`
	City    string `json:"city"`
	Org     string `json:"org"`
}

var asnRe = regexp.MustCompile(`(?i)\bAS(\d+)\b`)

// ipinfo 是 RIPE 失败时的回退画像来源。
func (c *Client) ipinfo(ctx context.Context, ip string) (asn, holder, cc, city string, err error) {
	body, err := c.get(ctx, fmt.Sprintf(c.Endpoints.IPInfo, ip))
	if err != nil {
		return "", "", "", "", err
	}
	var r ipinfoResp
	if jsonErr := json.Unmarshal(body, &r); jsonErr != nil {
		return "", "", "", "", fmt.Errorf("解析 ipinfo 失败: %w", jsonErr)
	}
	// org 形如 "AS13335 Cloudflare, Inc."，ASN 与名字挤在一个字段里。
	if m := asnRe.FindStringSubmatch(r.Org); len(m) == 2 {
		asn = "AS" + m[1]
		holder = strings.TrimSpace(asnRe.ReplaceAllString(r.Org, ""))
	}
	return asn, holder, strings.ToUpper(r.Country), r.City, nil
}

type ripePrefixes struct {
	Data struct {
		Prefixes []struct {
			Prefix string `json:"prefix"`
		} `json:"prefixes"`
	} `json:"data"`
}

// PrefixesForASN 返回该 ASN 通告的前缀（已过滤、排序、截断）。
func (c *Client) PrefixesForASN(ctx context.Context, asn string) ([]netip.Prefix, error) {
	asn = normalizeASN(asn)
	if asn == "" {
		return nil, fmt.Errorf("ASN 为空")
	}
	body, err := c.get(ctx, fmt.Sprintf(c.Endpoints.RIPEPrefixes, asn))
	if err != nil {
		return nil, err
	}
	var r ripePrefixes
	if jsonErr := json.Unmarshal(body, &r); jsonErr != nil {
		return nil, fmt.Errorf("解析 announced-prefixes 失败: %w", jsonErr)
	}
	raw := make([]string, 0, len(r.Data.Prefixes))
	for _, p := range r.Data.Prefixes {
		raw = append(raw, p.Prefix)
	}
	out := normalizePrefixes(raw)
	if len(out) == 0 {
		return nil, fmt.Errorf("%s 没有可用的 IPv4 前缀", asn)
	}
	return out, nil
}

type ripeCountry struct {
	// resources 是对象而不是数组：{"asn":[...],"ipv4":[...],"ipv6":[...]}。
	Data struct {
		Resources struct {
			IPv4 []string `json:"ipv4"`
		} `json:"resources"`
	} `json:"data"`
}

// PrefixesForCountry 返回该国家使用的 IPv4 前缀（已过滤、排序、截断）。
func (c *Client) PrefixesForCountry(ctx context.Context, cc string) ([]netip.Prefix, error) {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 {
		return nil, fmt.Errorf("地区代码无效: %q", cc)
	}
	body, err := c.get(ctx, fmt.Sprintf(c.Endpoints.RIPECountry, cc))
	if err != nil {
		return nil, err
	}
	var r ripeCountry
	if jsonErr := json.Unmarshal(body, &r); jsonErr != nil {
		return nil, fmt.Errorf("解析 country-resource-list 失败: %w", jsonErr)
	}
	out := normalizePrefixes(r.Data.Resources.IPv4)
	if len(out) == 0 {
		return nil, fmt.Errorf("%s 没有可用的 IPv4 前缀", cc)
	}
	return out, nil
}

// normalizePrefixes 过滤 IPv6 与非法项、去重、按前缀长度降序（/24 先于 /16）、
// 同长度按前缀哈希排序以保持可复现，最后截断到 maxPrefixes。
func normalizePrefixes(raw []string) []netip.Prefix {
	seen := make(map[netip.Prefix]bool, len(raw))
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil || !p.Addr().Is4() {
			continue
		}
		p = p.Masked()
		if seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Bits() != out[j].Bits() {
			return out[i].Bits() > out[j].Bits()
		}
		return hashPrefix(out[i]) < hashPrefix(out[j])
	})
	if len(out) > maxPrefixes {
		out = out[:maxPrefixes]
	}
	return out
}

func hashPrefix(p netip.Prefix) uint32 {
	h := fnv.New32a()
	_, _ = h.Write([]byte(p.String()))
	return h.Sum32()
}

// Sample 从每个前缀里挑一个地址，最多 n 个。
//
// 偏移量由 seed 决定（ASN 或国家代码），因此同一个网络每次采样结果一致、可复现；
// 偏移落在 1..min(size-2, 250) 内，避开网络地址与广播地址，也避开前缀边缘。
func Sample(prefixes []netip.Prefix, n int, seed string) []netip.Addr {
	if n <= 0 || len(prefixes) == 0 {
		return nil
	}
	if n > len(prefixes) {
		n = len(prefixes)
	}
	out := make([]netip.Addr, 0, n)
	seen := make(map[netip.Addr]bool, n)
	base := hashSeed(seed)
	for i, p := range prefixes {
		if len(out) >= n {
			break
		}
		addr := pickInPrefix(p, base+uint64(i)*7919)
		if !addr.IsValid() || seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
	}
	return out
}

// pickInPrefix 在 prefix 内取一个确定性偏移的地址。
func pickInPrefix(p netip.Prefix, r uint64) netip.Addr {
	addr := p.Masked().Addr()
	hostBits := addr.BitLen() - p.Bits()
	switch {
	case hostBits <= 1:
		return addr
	case hostBits == 2:
		// /30：中间两个地址都可用
		if r%2 == 0 {
			return addr.Next()
		}
		return addr.Next().Next()
	}
	span := uint64(1) << hostBits
	limit := span - 2
	if limit > 250 {
		limit = 250
	}
	offset := r%limit + 1
	cur := addr
	for i := uint64(0); i < offset; i++ {
		cur = cur.Next()
	}
	if !p.Contains(cur) {
		return addr.Next()
	}
	return cur
}

func hashSeed(seed string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(seed))
	return h.Sum64()
}

// normalizeASN 把 "142433" / "as142433" / "AS142433" 统一成 "AS142433"。
func normalizeASN(v string) string {
	v = strings.ToUpper(strings.TrimSpace(v))
	if v == "" {
		return ""
	}
	v = strings.TrimPrefix(v, "AS")
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	for _, r := range v {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return "AS" + v
}

// get 发起一次 GET，限制响应体大小。
func (c *Client) get(ctx context.Context, url string) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("egress 客户端未初始化")
	}
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: defaultTimeout}
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("构造请求失败: %w", err)
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json, text/plain, */*")

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求 %s 失败: %w", hostOf(url), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s 返回 %d", hostOf(url), resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return nil, fmt.Errorf("读取 %s 响应失败: %w", hostOf(url), err)
	}
	return body, nil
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

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
