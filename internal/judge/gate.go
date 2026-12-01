// Package judge 把一次候选的观测事实折算成判定结论与推荐度。
package judge

import (
	"context"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"time"

	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/probe"
)

// 硬门槛名称。顺序即判定顺序，也是界面展示顺序。
const (
	GateReachable = "可达"
	GateTLS13     = "TLS 1.3"
	GateH2        = "ALPN h2"
	GateTrusted   = "证书链可信"
	GateSameSite  = "同站校验"
	GateX25519    = "X25519"
)

// Options 控制一次判定。
type Options struct {
	Port          int
	Timeout       time.Duration
	X25519Timeout time.Duration
	Roots         *x509.CertPool // nil 表示系统根证书
	Signals       bool           // 是否采集软信号（需要一次 HTTPS 请求）
}

// Default 返回默认判定参数。
func Default() Options {
	return Options{Port: 443, Timeout: 8 * time.Second, X25519Timeout: 5 * time.Second, Signals: true}
}

// Candidate 对一个 (IP, 域名) 候选跑完硬门槛与软信号。
func Candidate(ctx context.Context, cand model.Candidate, opt Options) model.Verdict {
	if opt.Port == 0 {
		opt.Port = 443
	}
	if opt.Timeout <= 0 {
		opt.Timeout = Default().Timeout
	}
	if opt.X25519Timeout <= 0 {
		opt.X25519Timeout = Default().X25519Timeout
	}

	start := time.Now()
	if cand.Port > 0 {
		opt.Port = cand.Port
	}
	if opt.Port == 0 {
		opt.Port = 443
	}
	cand.Port = opt.Port
	addr := net.JoinHostPort(cand.IP, strconv.Itoa(opt.Port))

	// 同站校验的握手同时充当主观测：它带 SNI，能给出 TLS 版本、ALPN、证书与主机名覆盖。
	hs := probe.Handshake(ctx, addr, probe.Options{
		Timeout:    opt.Timeout,
		ServerName: cand.Domain,
		Roots:      opt.Roots,
	})
	cand.SameSite = hs

	v := model.Verdict{Candidate: cand}
	add := func(name string, pass bool, detail string) {
		v.Gates = append(v.Gates, model.Gate{Name: name, Pass: pass, Detail: detail})
	}
	skipRest := func(from int, reason string) {
		names := []string{GateReachable, GateTLS13, GateH2, GateTrusted, GateSameSite, GateX25519}
		for _, n := range names[from:] {
			add(n, false, reason)
		}
	}

	// 1. 可达
	if !hs.OK {
		add(GateReachable, false, hs.Err)
		skipRest(1, "未执行：前置门槛未过")
		v.Duration = time.Since(start)
		v.Grade = GradeOf(v.Score, false)
		return v
	}
	add(GateReachable, true, fmt.Sprintf("%d ms", hs.Latency.Milliseconds()))

	// 2. TLS 1.3
	if hs.Version != "TLS 1.3" {
		add(GateTLS13, false, "协商到 "+hs.Version)
		skipRest(2, "未执行：前置门槛未过")
		v.Duration = time.Since(start)
		v.Grade = GradeOf(v.Score, false)
		return v
	}
	add(GateTLS13, true, hs.Version+" / "+hs.Cipher)

	// 3. ALPN h2
	if hs.ALPN != "h2" {
		detail := "未协商 ALPN"
		if hs.ALPN != "" {
			detail = "协商到 " + hs.ALPN
		}
		add(GateH2, false, detail)
	} else {
		add(GateH2, true, "h2")
	}

	// 4. 证书链可信
	if hs.Cert == nil {
		add(GateTrusted, false, "未取到证书")
	} else if hs.Cert.Trusted {
		add(GateTrusted, true, hs.Cert.Issuer)
	} else {
		add(GateTrusted, false, hs.Cert.VerifyErr)
	}

	// 5. 同站校验：该 IP 用该域名作 SNI 时，返回的证书必须覆盖该域名
	if hs.Cert == nil {
		add(GateSameSite, false, "未取到证书")
	} else if hs.Cert.CoversSNI {
		add(GateSameSite, true, "证书覆盖 "+cand.Domain)
	} else {
		add(GateSameSite, false, "证书不覆盖 "+cand.Domain)
	}

	// 6. X25519
	x := probe.X25519(ctx, addr, cand.Domain, opt.X25519Timeout)
	cand.X25519 = x
	if x.OK {
		add(GateX25519, true, "握手成功 / "+x.Curve)
	} else {
		add(GateX25519, false, "强制 X25519 握手失败")
	}

	v.Candidate = cand
	v.Pass = true
	for _, g := range v.Gates {
		if !g.Pass {
			v.Pass = false
			break
		}
	}

	if opt.Signals {
		v.Signals = Signals(ctx, &v.Candidate, opt)
		v.Score = ScoreOf(v.Signals)
	}
	v.Grade = GradeOf(v.Score, v.Pass)
	v.Duration = time.Since(start)
	return v
}
