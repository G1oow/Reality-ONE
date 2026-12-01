package judge

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strconv"
)

// cdnIssuerHints 是证书签发者里的 CDN 线索及其等级。
// 只有明确属于 CDN 厂商的签发者才给"高"，通用 CA 一律不给线索。
var cdnIssuerHints = map[string]string{
	"cloudflare":    LevelHigh,
	"akamai":        LevelHigh,
	"fastly":        LevelHigh,
	"sucuri":        LevelHigh,
	"incapsula":     LevelHigh,
	"imperva":       LevelHigh,
	"stackpath":     LevelMedium,
	"bunny":         LevelMedium,
	"keycdn":        LevelMedium,
	"amazon":        LevelMedium,
	"azure":         LevelMedium,
	"edgecast":      LevelMedium,
	"highwinds":     LevelMedium,
	"limelight":     LevelMedium,
	"cdn77":         LevelMedium,
	"alibaba cloud": LevelLow,
	"tencent cloud": LevelLow,
}

// cdnHeaderHints 是响应头 → 关键字（空字符串表示只要该头存在即可）。
var cdnHeaderHints = map[string]string{
	"cf-ray":               "",
	"cf-cache-status":      "",
	"x-amz-cf-id":          "",
	"x-amz-cf-pop":         "",
	"x-served-by":          "",
	"x-azure-ref":          "",
	"x-akamai-transformed": "",
	"x-akamai-request-id":  "",
	"x-cache":              "cloudfront",
	"via":                  "varnish",
}

// cdnRDNS 是 CDN 反向 DNS 的后缀。
var cdnRDNS = []string{
	".cloudflare.net",
	".akamaiedge.net",
	".akamai.net",
	".edgekey.net",
	".edgesuite.net",
	".fastly.net",
	".fastlylb.net",
	".cloudfront.net",
	".azureedge.net",
	".stackpathdns.com",
	".b-cdn.net",
	".kxcdn.com",
	".llnwd.net",
}

// cdnPrefixes 是各 CDN 的主要网段（自写、只求够用的主干段，不追求完整）。
var cdnPrefixes = mustPrefixes(
	// Cloudflare
	"104.16.0.0/13", "172.64.0.0/13", "162.158.0.0/15", "188.114.96.0/20",
	"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
	"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "198.41.128.0/17",
	"131.0.72.0/22", "197.234.240.0/22",
	// Fastly
	"151.101.0.0/16", "199.232.0.0/16", "23.235.32.0/20", "167.82.0.0/17",
	// CloudFront
	"13.32.0.0/15", "13.224.0.0/14", "13.249.0.0/16", "52.84.0.0/15",
	"54.182.0.0/16", "99.84.0.0/16", "18.160.0.0/15", "65.8.0.0/16",
	// Azure Front Door
	"152.199.0.0/16", "13.107.246.0/24",
	// Akamai（主干段，不完整）
	"23.32.0.0/11", "72.246.0.0/15", "96.16.0.0/14",
)

// hotDomains 是自写的高知名度域名清单：使用人群多、易被识别，作伪装域名不推荐。
var hotDomains = []string{
	"google.com", "youtube.com", "facebook.com", "instagram.com", "twitter.com", "x.com",
	"wikipedia.org", "amazon.com", "apple.com", "microsoft.com", "netflix.com", "reddit.com",
	"linkedin.com", "tiktok.com", "bing.com", "yahoo.com", "dailymotion.com", "vimeo.com",
	"twitch.tv", "github.com", "gitlab.com", "stackoverflow.com", "medium.com", "wordpress.com",
	"tumblr.com", "pinterest.com", "quora.com", "dropbox.com", "slack.com", "zoom.us",
	"spotify.com", "soundcloud.com", "telegram.org", "discord.com", "whatsapp.com", "paypal.com",
	"stripe.com", "ebay.com", "aliexpress.com", "alibaba.com", "taobao.com", "jd.com",
	"baidu.com", "qq.com", "weibo.com", "zhihu.com", "bilibili.com", "tesla.com",
	"nvidia.com", "amd.com", "intel.com", "oracle.com", "ibm.com", "salesforce.com",
	"adobe.com", "vmware.com", "dell.com", "hp.com", "lenovo.com", "samsung.com",
	"sony.com", "nintendo.com", "steamcommunity.com", "epicgames.com", "roblox.com", "booking.com",
	"airbnb.com", "tripadvisor.com", "expedia.com", "cnn.com", "bbc.co.uk", "nytimes.com",
	"theguardian.com", "reuters.com", "bloomberg.com", "forbes.com", "cloudflare.com", "akamai.com",
	"fastly.com", "digicert.com", "letsencrypt.org", "mozilla.org", "debian.org", "ubuntu.com",
	"kernel.org", "golang.org", "python.org", "nodejs.org", "rust-lang.org", "docker.com",
}

// naturalStatus 是"看起来自然"的页面状态码；其余状态码只是降推荐度，不否决。
var naturalStatus = map[int]bool{200: true, 301: true, 302: true, 404: true}

func mustPrefixes(cidrs ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func lookupAddr(ctx context.Context, ip string) ([]string, error) {
	return net.DefaultResolver.LookupAddr(ctx, ip)
}

func itoa(v int64) string { return strconv.FormatInt(v, 10) }

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := u.Hostname()
	if host == "" && u.Scheme == "" && u.Path != "" {
		// 相对 Location，不算跨域
		return ""
	}
	return host
}
