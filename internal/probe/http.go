package probe

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/G1oow/Reality-ONE/internal/model"
)

// interestingHeaders 是软信号关心的响应头（小写）。
var interestingHeaders = []string{
	"server", "via", "x-cache", "cf-ray", "cf-cache-status",
	"x-amz-cf-id", "x-amz-cf-pop", "x-served-by", "x-azure-ref",
	"x-akamai-transformed", "x-akamai-request-id",
}

const userAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"

// HTTP 对 ip:port 发起一次 HTTPS GET，不跟随重定向，只取状态码、关键响应头与首字节时间。
// 结果只服务软信号，因此不校验证书链。
func HTTP(ctx context.Context, ip string, port int, domain string, timeout time.Duration) *model.HTTPResult {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	res := &model.HTTPResult{Headers: make(map[string]string)}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))

	dialer := &net.Dialer{Timeout: timeout}
	tr := &http.Transport{
		Proxy: nil, // 显式禁用代理：探测必须直连目标
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // 软信号不依赖证书可信度
			ServerName:         domain,
			NextProtos:         []string{"h2", "http/1.1"},
		},
		ForceAttemptHTTP2:   true,
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: timeout,
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+domain+"/", nil)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "*/*")

	start := time.Now()
	resp, err := client.Do(req)
	res.TTFB = time.Since(start)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()

	res.OK = true
	res.StatusCode = resp.StatusCode
	res.Location = resp.Header.Get("Location")
	res.Server = resp.Header.Get("Server")
	for _, h := range interestingHeaders {
		if v := resp.Header.Get(h); v != "" {
			res.Headers[h] = v
		}
	}
	return res
}
