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
// 判定按后缀匹配（x.com 会命中 www.x.com），所以这里只放注册域，不放子域。
// 收录口径：全球级流量站、各国大厂与门户、主流媒体、政府/名校、支付与银行、云与 CDN 厂商。
var hotDomains = []string{
	// 全球级流量
	"google.com", "youtube.com", "facebook.com", "instagram.com", "twitter.com", "x.com",
	"wikipedia.org", "amazon.com", "apple.com", "microsoft.com", "netflix.com", "reddit.com",
	"linkedin.com", "tiktok.com", "bing.com", "yahoo.com", "dailymotion.com", "vimeo.com",
	"twitch.tv", "snapchat.com", "whatsapp.com", "telegram.org", "discord.com", "pinterest.com",
	"quora.com", "tumblr.com", "medium.com", "wordpress.com", "dropbox.com", "slack.com",
	"zoom.us", "spotify.com", "soundcloud.com", "github.com", "gitlab.com", "stackoverflow.com",
	// 中国大厂与门户
	"baidu.com", "qq.com", "weibo.com", "zhihu.com", "bilibili.com", "taobao.com",
	"tmall.com", "jd.com", "alipay.com", "alibaba.com", "aliexpress.com", "aliyun.com",
	"163.com", "126.com", "netease.com", "sina.com.cn", "sina.com", "sohu.com",
	"ifeng.com", "douban.com", "csdn.net", "cnblogs.com", "toutiao.com", "bytedance.com",
	"douyin.com", "kuaishou.com", "xiaohongshu.com", "meituan.com", "dianping.com", "ctrip.com",
	"pinduoduo.com", "wechat.com", "tencent.com", "iqiyi.com", "youku.com", "huawei.com",
	"xiaomi.com", "oppo.com", "vivo.com", "oneplus.com", "honor.com", "lenovo.com",
	// 日韩
	"yahoo.co.jp", "rakuten.co.jp", "naver.com", "daum.net", "kakao.com", "nate.com",
	"line.me", "asahi.com", "yomiuri.co.jp", "nikkei.com", "nhk.or.jp", "mainichi.jp",
	"mercari.com", "cookpad.com", "cybozu.com", "samsung.com", "lg.com", "hyundai.com",
	// 欧洲媒体与品牌
	"bbc.co.uk", "bbc.com", "theguardian.com", "telegraph.co.uk", "ft.com", "economist.com",
	"spiegel.de", "zeit.de", "faz.net", "welt.de", "heise.de", "sueddeutsche.de",
	"lemonde.fr", "lefigaro.fr", "liberation.fr", "elpais.com", "elmundo.es", "corriere.it",
	"repubblica.it", "ansa.it", "dw.com", "france24.com", "euronews.com", "nzz.ch",
	"srf.ch", "volkskrant.nl", "nos.nl", "telegraaf.nl", "svt.se", "nrk.no",
	// 美国媒体
	"cnn.com", "nytimes.com", "washingtonpost.com", "wsj.com", "bloomberg.com", "reuters.com",
	"forbes.com", "apnews.com", "npr.org", "usatoday.com", "latimes.com", "nbcnews.com",
	"foxnews.com", "cbsnews.com", "politico.com", "axios.com", "thehill.com", "businessinsider.com",
	"vox.com", "theatlantic.com", "newsweek.com", "vice.com",
	// 大厂与工业
	"oracle.com", "ibm.com", "intel.com", "amd.com", "nvidia.com", "qualcomm.com",
	"broadcom.com", "cisco.com", "dell.com", "hp.com", "hpe.com", "sony.com",
	"panasonic.com", "toshiba.com", "philips.com", "siemens.com", "bosch.com", "sap.com",
	"salesforce.com", "adobe.com", "vmware.com", "autodesk.com", "mathworks.com", "ansys.com",
	"tesla.com", "spacex.com", "boeing.com", "airbus.com",
	// 云与 CDN
	"cloudflare.com", "akamai.com", "fastly.com", "digitalocean.com", "linode.com", "vultr.com",
	"ovh.com", "hetzner.com", "azure.com",
	// 支付、银行与加密
	"paypal.com", "stripe.com", "visa.com", "mastercard.com", "americanexpress.com", "chase.com",
	"bankofamerica.com", "wellsfargo.com", "citibank.com", "hsbc.com", "barclays.co.uk", "coinbase.com",
	"binance.com",
	// 政府、国际组织与名校
	"whitehouse.gov", "nasa.gov", "state.gov", "noaa.gov", "energy.gov", "nih.gov",
	"cdc.gov", "fbi.gov", "gov.uk", "europa.eu", "un.org", "who.int",
	"imf.org", "worldbank.org", "nato.int", "mit.edu", "harvard.edu", "stanford.edu",
	"berkeley.edu", "ox.ac.uk", "cam.ac.uk", "ethz.ch", "u-tokyo.ac.jp", "kyoto-u.ac.jp",
	"nus.edu.sg", "tsinghua.edu.cn", "pku.edu.cn", "hku.hk",
	// 购物与品牌
	"ebay.com", "walmart.com", "target.com", "bestbuy.com", "costco.com", "homedepot.com",
	"ikea.com", "zara.com", "uniqlo.com", "hm.com", "nike.com", "adidas.com",
	"shein.com", "temu.com", "booking.com", "airbnb.com", "tripadvisor.com", "expedia.com",
	// 流媒体与游戏
	"hulu.com", "disneyplus.com", "max.com", "primevideo.com", "paramountplus.com", "peacocktv.com",
	"crunchyroll.com", "nintendo.com", "playstation.com", "xbox.com", "ea.com", "ubisoft.com",
	"blizzard.com", "riotgames.com", "rockstargames.com", "steamcommunity.com", "epicgames.com", "roblox.com",
	// 开发者与开源
	"mozilla.org", "debian.org", "ubuntu.com", "kernel.org", "golang.org", "python.org",
	"nodejs.org", "rust-lang.org", "docker.com", "kubernetes.io", "postgresql.org", "mysql.com",
	"redis.io", "elastic.co", "jetbrains.com", "atlassian.com", "digicert.com", "letsencrypt.org",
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
