package egress

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

// newTestClient 把所有接口指向同一个测试服务器，路径区分数据源。
func newTestClient(t *testing.T, routes map[string]string) (*Client, func()) {
	t.Helper()
	mux := http.NewServeMux()
	for path, body := range routes {
		body := body
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("User-Agent"); got != userAgent {
				t.Errorf("请求 %s 应带 User-Agent %q，实际 %q", path, userAgent, got)
			}
			fmt.Fprint(w, body)
		})
	}
	srv := httptest.NewServer(mux)
	base := srv.URL
	c := &Client{
		HTTP: srv.Client(),
		Endpoints: Endpoints{
			Trace:        base + "/trace",
			IPFallback:   base + "/ip",
			RIPEOverview: base + "/overview?resource=%s",
			RIPEGeo:      base + "/geo?resource=%s",
			RIPEPrefixes: base + "/prefixes?resource=%s",
			RIPECountry:  base + "/country?resource=%s",
			IPInfo:       base + "/ipinfo/%s",
		},
	}
	return c, srv.Close
}

const traceBody = "fl=1\nip=203.0.113.7\nloc=SG\ntls=TLSv1.3\n"

const overviewBody = `{"data":{"asns":[{"asn":142433,"holder":"DATAWAVE-AS-AP"}]}}`

const geoBody = `{"data":{"located_resources":[{"locations":[{"country":"SG","city":"Singapore"}]}]}}`

func TestLookupUsesTraceAndRIPE(t *testing.T) {
	c, done := newTestClient(t, map[string]string{
		"/trace":    traceBody,
		"/overview": overviewBody,
		"/geo":      geoBody,
	})
	defer done()

	info, err := c.Lookup(context.Background())
	if err != nil {
		t.Fatalf("Lookup 不应报错: %v", err)
	}
	if info.IP != "203.0.113.7" {
		t.Fatalf("出口 IP 应为 203.0.113.7，实际 %q", info.IP)
	}
	if info.ASN != "AS142433" || info.Holder != "DATAWAVE-AS-AP" {
		t.Fatalf("ASN 解析不对: %+v", info)
	}
	if info.Country != "SG" || info.City != "Singapore" {
		t.Fatalf("地区解析不对: %+v", info)
	}
	if info.Source != "cloudflare-trace" {
		t.Fatalf("数据源应记为 cloudflare-trace，实际 %q", info.Source)
	}
}

func TestLookupFallsBackToIPifyWhenTraceBroken(t *testing.T) {
	// trace 返回的内容里没有 ip=，应回退到纯文本回显。
	c, done := newTestClient(t, map[string]string{
		"/trace":    "fl=1\nloc=SG\n",
		"/ip":       "203.0.113.9\n",
		"/overview": overviewBody,
		"/geo":      geoBody,
	})
	defer done()

	info, err := c.Lookup(context.Background())
	if err != nil {
		t.Fatalf("Lookup 不应报错: %v", err)
	}
	if info.IP != "203.0.113.9" {
		t.Fatalf("应回退到 ipify 的 IP，实际 %q", info.IP)
	}
	if info.Source != "ipify" {
		t.Fatalf("数据源应记为 ipify，实际 %q", info.Source)
	}
}

func TestLookupFallsBackToIPInfoWhenRIPEUnavailable(t *testing.T) {
	c, done := newTestClient(t, map[string]string{
		"/trace":   traceBody,
		"/ipinfo/": `{"ip":"203.0.113.7","city":"Brisbane","country":"AU","org":"AS13335 Cloudflare, Inc."}`,
	})
	defer done()

	info, err := c.Lookup(context.Background())
	if err != nil {
		t.Fatalf("Lookup 不应报错: %v", err)
	}
	if info.ASN != "AS13335" || info.Holder != "Cloudflare, Inc." {
		t.Fatalf("ipinfo 的 ASN 解析不对: %+v", info)
	}
	if info.Country != "AU" || info.City != "Brisbane" {
		t.Fatalf("ipinfo 的地区解析不对: %+v", info)
	}
	if !strings.Contains(info.Source, "ipinfo") {
		t.Fatalf("数据源应标出 ipinfo，实际 %q", info.Source)
	}
}

func TestLookupKeepsIPWhenEverythingElseFails(t *testing.T) {
	c, done := newTestClient(t, map[string]string{"/trace": traceBody})
	defer done()

	info, err := c.Lookup(context.Background())
	if err != nil {
		t.Fatalf("IP 拿到时不应报错: %v", err)
	}
	if info.IP != "203.0.113.7" || info.ASN != "" || info.Country != "SG" {
		t.Fatalf("降级结果不对: %+v", info)
	}
	if !strings.Contains(info.Source, "unknown") {
		t.Fatalf("数据源应标出 unknown，实际 %q", info.Source)
	}
}

func TestLookupErrorsWhenNoIP(t *testing.T) {
	c, done := newTestClient(t, map[string]string{
		"/trace": "fl=1\n",
		"/ip":    "not-an-ip",
	})
	defer done()

	if _, err := c.Lookup(context.Background()); err == nil {
		t.Fatal("两条链路都拿不到 IP 时应报错")
	}
}

func TestPrefixesForASNFiltersSortsAndCaps(t *testing.T) {
	var sb strings.Builder
	sb.WriteString(`{"data":{"prefixes":[`)
	entries := []string{
		`{"prefix":"10.0.0.0/16"}`,
		`{"prefix":"10.1.0.0/24"}`,
		`{"prefix":"2001:db8::/32"}`, // IPv6 应被过滤
		`{"prefix":"10.1.0.0/24"}`,   // 重复
		`{"prefix":"garbage"}`,       // 非法
		`{"prefix":"192.0.2.0/25"}`,
	}
	sb.WriteString(strings.Join(entries, ","))
	sb.WriteString(`]}}`)

	c, done := newTestClient(t, map[string]string{"/prefixes": sb.String()})
	defer done()

	got, err := c.PrefixesForASN(context.Background(), "142433")
	if err != nil {
		t.Fatalf("PrefixesForASN 不应报错: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("过滤后应剩 3 条，实际 %d: %v", len(got), got)
	}
	// 前缀长度降序：/25、/24、/16
	want := []string{"192.0.2.0/25", "10.1.0.0/24", "10.0.0.0/16"}
	for i, w := range want {
		if got[i].String() != w {
			t.Fatalf("第 %d 条应为 %s，实际 %s", i, w, got[i])
		}
	}
}

func TestNormalizePrefixesCapsAtMax(t *testing.T) {
	raw := make([]string, 0, maxPrefixes+50)
	for i := 0; i < maxPrefixes+50; i++ {
		raw = append(raw, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	if got := len(normalizePrefixes(raw)); got != maxPrefixes {
		t.Fatalf("前缀池应截断到 %d，实际 %d", maxPrefixes, got)
	}
}

func TestPrefixesForCountryReadsResources(t *testing.T) {
	c, done := newTestClient(t, map[string]string{
		"/country": `{"data":{"resources":{"ipv4":["1.2.3.0/24","2001:db8::/32"],"asn":["931"]}}}`,
	})
	defer done()

	got, err := c.PrefixesForCountry(context.Background(), "sg")
	if err != nil {
		t.Fatalf("PrefixesForCountry 不应报错: %v", err)
	}
	if len(got) != 1 || got[0].String() != "1.2.3.0/24" {
		t.Fatalf("应只保留 IPv4 前缀，实际 %v", got)
	}
	if _, err := c.PrefixesForCountry(context.Background(), "SGP"); err == nil {
		t.Fatal("非两位地区代码应报错")
	}
}

func TestPrefixesForASNRejectsEmptyASN(t *testing.T) {
	c, done := newTestClient(t, map[string]string{})
	defer done()

	if _, err := c.PrefixesForASN(context.Background(), "unknown"); err == nil {
		t.Fatal("ASN 无法解析时应报错")
	}
}

func TestSampleIsDeterministicAndInsidePrefix(t *testing.T) {
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/25"),
		netip.MustParsePrefix("203.0.113.0/30"),
	}
	first := Sample(prefixes, 3, "AS142433")
	second := Sample(prefixes, 3, "AS142433")
	if len(first) != 3 {
		t.Fatalf("应采到 3 个地址，实际 %d", len(first))
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("同一 seed 的采样应可复现，第 %d 个不一致: %s vs %s", i, first[i], second[i])
		}
		if !prefixes[i].Contains(first[i]) {
			t.Fatalf("第 %d 个地址 %s 不在 %s 内", i, first[i], prefixes[i])
		}
		// 不应落在网络地址上
		if first[i] == prefixes[i].Masked().Addr() && prefixes[i].Bits() < 31 {
			t.Fatalf("第 %d 个地址不应是网络地址 %s", i, first[i])
		}
	}
	if other := Sample(prefixes, 3, "SG"); other[0] == first[0] && other[1] == first[1] {
		t.Fatal("不同 seed 应得到不同偏移")
	}
}

func TestSampleHonorsCountAndDegeneratePrefixes(t *testing.T) {
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.1/32"),
		netip.MustParsePrefix("198.51.100.0/31"),
	}
	got := Sample(prefixes, 5, "SG")
	if len(got) != 2 {
		t.Fatalf("前缀只有 2 条时应采 2 个，实际 %d", len(got))
	}
	if got[0] != netip.MustParseAddr("192.0.2.1") {
		t.Fatalf("/32 应取该地址本身，实际 %s", got[0])
	}
	if Sample(prefixes, 0, "SG") != nil {
		t.Fatal("n<=0 时应返回 nil")
	}
	if Sample(nil, 3, "SG") != nil {
		t.Fatal("空前缀池应返回 nil")
	}
}

func TestNormalizeASN(t *testing.T) {
	cases := map[string]string{
		"142433":    "AS142433",
		"as142433":  "AS142433",
		" AS142433": "AS142433",
		"":          "",
		"AS":        "",
		"AS12x":     "",
	}
	for in, want := range cases {
		if got := normalizeASN(in); got != want {
			t.Fatalf("normalizeASN(%q) = %q，期望 %q", in, got, want)
		}
	}
}

func TestInfoString(t *testing.T) {
	info := Info{IP: "203.0.113.7", ASN: "AS142433", Holder: "DATAWAVE", Country: "SG", City: "Singapore"}
	got := info.String()
	for _, want := range []string{"出口 IP 203.0.113.7", "AS142433 DATAWAVE", "地区 SG Singapore"} {
		if !strings.Contains(got, want) {
			t.Fatalf("摘要应含 %q，实际 %q", want, got)
		}
	}
	if empty := (Info{}).String(); !strings.Contains(empty, "出口 IP -") {
		t.Fatalf("空画像应显示占位符，实际 %q", empty)
	}
}
