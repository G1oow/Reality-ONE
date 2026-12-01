package judge

import "testing"

// TestHotDomainsCoverKnownBrands 盯住一类回归：清单漏掉大厂/门户后，
// 会把 163.com、sina.com.cn 这种明显热门域名当成"非热门推荐"推给用户。
func TestHotDomainsCoverKnownBrands(t *testing.T) {
	cases := []string{
		"163.com", "126.com", "sina.com.cn", "sohu.com", "ifeng.com", "netease.com",
		"google.com", "baidu.com", "qq.com", "weibo.com", "taobao.com",
		"spiegel.de", "bbc.co.uk", "cnn.com", "nasa.gov", "harvard.edu",
		"samsung.com", "sap.com", "apple.com", "cloudflare.com",
	}
	for _, d := range cases {
		if hotSignal(d) == nil {
			t.Fatalf("%s 应被判为热门域名", d)
		}
	}
}

func TestHotDomainsMatchSubdomains(t *testing.T) {
	cases := []string{"www.163.com", "news.163.com", "mail.sina.com.cn", "www3.google.com"}
	for _, d := range cases {
		if hotSignal(d) == nil {
			t.Fatalf("%s 应命中父域热门记录", d)
		}
	}
}

func TestHotDomainsDoNotOverMatch(t *testing.T) {
	cases := []string{
		"asian-alliance.com", // 同机房邻居，不是热门
		"example.test",
		"mail.google.com.cn", // 不是 google.com 的子域
		"my163.com",          // 不是 163.com 的子域
		"notqq.com",
	}
	for _, d := range cases {
		if sig := hotSignal(d); sig != nil {
			t.Fatalf("%s 不应被判为热门，实际命中 %q", d, sig.Detail)
		}
	}
}
