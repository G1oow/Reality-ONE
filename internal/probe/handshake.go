// Package probe 负责单次 TLS 握手观测与扫描目标解析。
package probe

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"time"

	"github.com/G1oow/Reality-ONE/internal/model"
)

// Options 控制一次 TLS 探测。
type Options struct {
	Timeout     time.Duration
	ServerName  string // 空表示不带 SNI，取服务器默认证书
	ForceX25519 bool
	OnlyTLS13   bool
	Roots       *x509.CertPool // nil 表示使用系统根证书
	NextProtos  []string
}

// Default 返回默认探测参数。
func Default() Options {
	return Options{Timeout: 8 * time.Second, NextProtos: []string{"h2", "http/1.1"}}
}

// Handshake 对 addr（host:port）做一次 TLS 握手并记录观测结果，永不返回 nil。
//
// 握手始终以 InsecureSkipVerify 完成，链校验由 describeCert 手动执行：
// 这样才能把"证书不可信"与"根本连不上"区分开，判定结论才有意义。
func Handshake(ctx context.Context, addr string, opt Options) *model.Handshake {
	if opt.Timeout <= 0 {
		opt.Timeout = Default().Timeout
	}
	if opt.NextProtos == nil {
		opt.NextProtos = []string{"h2", "http/1.1"}
	}
	h := &model.Handshake{SNI: opt.ServerName}

	cfg := &tls.Config{
		InsecureSkipVerify: true, //nolint:gosec // 见函数注释：取证必须无视校验结果
		ServerName:         opt.ServerName,
		NextProtos:         opt.NextProtos,
	}
	if opt.ForceX25519 {
		cfg.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	if opt.OnlyTLS13 {
		cfg.MinVersion = tls.VersionTLS13
		cfg.MaxVersion = tls.VersionTLS13
	}

	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()

	start := time.Now()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		h.Err = err.Error()
		h.Latency = time.Since(start)
		return h
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(opt.Timeout))

	tc := tls.Client(conn, cfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		h.Err = err.Error()
		h.Latency = time.Since(start)
		return h
	}
	h.Latency = time.Since(start)

	st := tc.ConnectionState()
	h.OK = true
	h.Version = tls.VersionName(st.Version)
	h.ALPN = st.NegotiatedProtocol
	h.Cipher = tls.CipherSuiteName(st.CipherSuite)
	h.Curve = st.CurveID.String()
	if len(st.PeerCertificates) > 0 {
		h.Cert = describeCert(st.PeerCertificates, opt)
	}
	return h
}

// X25519 用强制仅 X25519 + 仅 TLS 1.3 的独立握手探测对端是否支持 X25519。
func X25519(ctx context.Context, addr, sni string, timeout time.Duration) *model.Handshake {
	opt := Default()
	opt.Timeout = timeout
	opt.ServerName = sni
	opt.ForceX25519 = true
	opt.OnlyTLS13 = true
	return Handshake(ctx, addr, opt)
}

// describeCert 把叶证书拍平成判定所需的事实，并完成链与主机名校验。
func describeCert(chain []*x509.Certificate, opt Options) *model.Cert {
	leaf := chain[0]
	sum := sha256.Sum256(leaf.Raw)
	c := &model.Cert{
		CN:        leaf.Subject.CommonName,
		SANs:      append([]string(nil), leaf.DNSNames...),
		Issuer:    leaf.Issuer.String(),
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		SHA256:    hex.EncodeToString(sum[:]),
		ChainLen:  len(chain),
	}
	if opt.ServerName == "" {
		c.VerifyErr = "未带 SNI，不做主机名校验"
		return c
	}
	if err := leaf.VerifyHostname(opt.ServerName); err == nil {
		c.CoversSNI = true
	}

	inter := x509.NewCertPool()
	for _, ic := range chain[1:] {
		inter.AddCert(ic)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         opt.Roots,
		Intermediates: inter,
		DNSName:       opt.ServerName,
	}); err != nil {
		c.VerifyErr = err.Error()
	} else {
		c.Trusted = true
	}
	return c
}
