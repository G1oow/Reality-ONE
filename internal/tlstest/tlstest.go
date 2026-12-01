// Package tlstest 提供只做 TLS 握手的本地服务器与自签证书，供探针/判定测试使用。
package tlstest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// CA 是一套测试用自签根证书。
type CA struct {
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
	Pool *x509.CertPool
}

// NewCA 生成一套自签 CA，并返回可直接注入探测器的根池。
func NewCA(t testing.TB) *CA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成 CA 私钥失败: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Reality-ONE Test CA", Organization: []string{"Reality-ONE Test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("签发 CA 证书失败: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析 CA 证书失败: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &CA{Cert: cert, Key: key, Pool: pool}
}

// Leaf 用该 CA 签发一张覆盖 domains 的叶证书。
func (c *CA) Leaf(t testing.TB, domains ...string) tls.Certificate {
	t.Helper()
	if len(domains) == 0 {
		t.Fatal("Leaf 至少需要一个域名")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("生成叶证书私钥失败: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: domains[0]},
		DNSNames:              domains,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, &key.PublicKey, c.Key)
	if err != nil {
		t.Fatalf("签发叶证书失败: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("解析叶证书失败: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// Options 描述测试服务器的握手行为。
type Options struct {
	Cert       tls.Certificate
	ALPN       []string
	Curves     []tls.CurveID
	MinVersion uint16
	MaxVersion uint16
}

// Server 是一个只完成 TLS 握手的本地监听。
type Server struct {
	Addr  string
	Port  int
	ln    net.Listener
	close func()
}

// Close 关闭监听。
func (s *Server) Close() { s.close() }

// Serve 在 127.0.0.1 的随机端口上启动 TLS 服务器，测试结束自动关闭。
func Serve(t testing.TB, opt Options) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("监听失败: %v", err)
	}
	cfg := &tls.Config{
		Certificates:     []tls.Certificate{opt.Cert},
		NextProtos:       opt.ALPN,
		CurvePreferences: opt.Curves,
		MinVersion:       opt.MinVersion,
		MaxVersion:       opt.MaxVersion,
	}
	tln := tls.NewListener(ln, cfg)
	srv := &Server{Addr: ln.Addr().String(), Port: ln.Addr().(*net.TCPAddr).Port, ln: ln}
	srv.close = func() { _ = ln.Close() }
	go func() {
		for {
			conn, err := tln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				tc, ok := c.(*tls.Conn)
				if !ok {
					return
				}
				if err := tc.Handshake(); err != nil {
					return
				}
				// 等对端关闭，避免服务端先发 close_notify 干扰观测
				buf := make([]byte, 1)
				_, _ = tc.Read(buf)
			}(conn)
		}
	}()
	t.Cleanup(srv.Close)
	return srv
}
