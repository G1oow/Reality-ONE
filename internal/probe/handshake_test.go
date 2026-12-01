package probe_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/G1oow/Reality-ONE/internal/probe"
	"github.com/G1oow/Reality-ONE/internal/tlstest"
)

func testOpt(sni string, roots *x509.CertPool) probe.Options {
	o := probe.Default()
	o.Timeout = 3 * time.Second
	o.ServerName = sni
	o.Roots = roots
	return o
}

func TestHandshakeWithoutSNIUsesDefaultCert(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{
		Cert: ca.Leaf(t, "example.test"),
		ALPN: []string{"h2", "http/1.1"},
	})

	h := probe.Handshake(context.Background(), srv.Addr, testOpt("", ca.Pool))
	if !h.OK {
		t.Fatalf("握手应成功，实际错误: %s", h.Err)
	}
	if h.SNI != "" {
		t.Fatalf("SNI 应为空，实际 %q", h.SNI)
	}
	if h.Version != "TLS 1.3" {
		t.Fatalf("应协商 TLS 1.3，实际 %q", h.Version)
	}
	if h.ALPN != "h2" {
		t.Fatalf("ALPN 应为 h2，实际 %q", h.ALPN)
	}
	if h.Cert == nil {
		t.Fatal("应取到证书")
	}
	if !contains(h.Cert.Domains(), "example.test") {
		t.Fatalf("证书域名应包含 example.test，实际 %v", h.Cert.Domains())
	}
	if h.Cert.Trusted {
		t.Fatal("未带 SNI 时不做主机名校验，不应标记为可信")
	}
}

func TestHandshakeWithSNIVerifiesAgainstInjectedRoots(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{
		Cert: ca.Leaf(t, "example.test", "www.example.test"),
		ALPN: []string{"h2", "http/1.1"},
	})

	h := probe.Handshake(context.Background(), srv.Addr, testOpt("example.test", ca.Pool))
	if !h.OK || h.Cert == nil {
		t.Fatalf("握手应成功: %s", h.Err)
	}
	if !h.Cert.CoversSNI {
		t.Fatal("证书应覆盖 example.test")
	}
	if !h.Cert.Trusted {
		t.Fatalf("证书应可链到注入的根，实际: %s", h.Cert.VerifyErr)
	}
}

func TestHandshakeWithSNIMismatch(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{Cert: ca.Leaf(t, "example.test")})

	h := probe.Handshake(context.Background(), srv.Addr, testOpt("other.test", ca.Pool))
	if !h.OK || h.Cert == nil {
		t.Fatalf("握手本身应成功: %s", h.Err)
	}
	if h.Cert.CoversSNI {
		t.Fatal("证书不应覆盖 other.test")
	}
	if h.Cert.Trusted {
		t.Fatal("主机名不匹配时不应标记为可信")
	}
	if !strings.Contains(h.Cert.VerifyErr, "other.test") {
		t.Fatalf("校验错误应提到不匹配的主机名，实际 %q", h.Cert.VerifyErr)
	}
}

func TestHandshakeUntrustedWithoutRoots(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{Cert: ca.Leaf(t, "example.test")})

	h := probe.Handshake(context.Background(), srv.Addr, testOpt("example.test", x509.NewCertPool()))
	if !h.OK || h.Cert == nil {
		t.Fatalf("握手本身应成功: %s", h.Err)
	}
	if h.Cert.Trusted {
		t.Fatal("自签证书在空根池下不应可信")
	}
	if h.Cert.VerifyErr == "" {
		t.Fatal("应记录验链失败原因")
	}
}

func TestHandshakeRecordsALPNWhenServerLacksH2(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{
		Cert: ca.Leaf(t, "example.test"),
		ALPN: []string{"http/1.1"},
	})

	h := probe.Handshake(context.Background(), srv.Addr, testOpt("example.test", ca.Pool))
	if !h.OK {
		t.Fatalf("握手应成功: %s", h.Err)
	}
	if h.ALPN != "http/1.1" {
		t.Fatalf("ALPN 应为 http/1.1，实际 %q", h.ALPN)
	}
}

func TestX25519Detection(t *testing.T) {
	ca := tlstest.NewCA(t)
	cert := ca.Leaf(t, "example.test")

	ok := tlstest.Serve(t, tlstest.Options{Cert: cert, Curves: []tls.CurveID{tls.X25519}})
	if h := probe.X25519(context.Background(), ok.Addr, "example.test", 3*time.Second); !h.OK {
		t.Fatalf("服务端支持 X25519 时应握手成功: %s", h.Err)
	}

	no := tlstest.Serve(t, tlstest.Options{Cert: cert, Curves: []tls.CurveID{tls.CurveP256}})
	if h := probe.X25519(context.Background(), no.Addr, "example.test", 3*time.Second); h.OK {
		t.Fatal("服务端只支持 P-256 时，强制 X25519 应失败")
	}
}

func TestHandshakeConnectionRefused(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{Cert: ca.Leaf(t, "example.test")})
	addr := srv.Addr
	srv.Close()

	h := probe.Handshake(context.Background(), addr, testOpt("example.test", ca.Pool))
	if h.OK {
		t.Fatal("端口已关闭时握手不应成功")
	}
	if h.Err == "" {
		t.Fatal("应记录失败原因")
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
