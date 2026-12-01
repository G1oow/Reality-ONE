package judge_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/G1oow/Reality-ONE/internal/judge"
	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/tlstest"
)

const testDomain = "example.test"

func judgeOpt(roots *x509.CertPool) judge.Options {
	o := judge.Default()
	o.Timeout = 3 * time.Second
	o.X25519Timeout = 3 * time.Second
	o.Roots = roots
	o.Signals = false // 判定测试不碰 HTTP / 反向 DNS，保持无外网
	return o
}

func candOf(srv *tlstest.Server, domain string) model.Candidate {
	return model.Candidate{IP: "127.0.0.1", Port: srv.Port, Domain: domain, Origin: "test"}
}

func gateByName(v model.Verdict, name string) (model.Gate, bool) {
	for _, g := range v.Gates {
		if g.Name == name {
			return g, true
		}
	}
	return model.Gate{}, false
}

func TestCandidatePassesAllGates(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{
		Cert: ca.Leaf(t, testDomain),
		ALPN: []string{"h2", "http/1.1"},
	})

	v := judge.Candidate(context.Background(), candOf(srv, testDomain), judgeOpt(ca.Pool))
	if !v.Pass {
		t.Fatalf("应通过全部硬门槛，失败项: %v", v.FailedGates())
	}
	if len(v.Gates) != 6 {
		t.Fatalf("应有 6 条硬门槛，实际 %d", len(v.Gates))
	}
	for _, g := range v.Gates {
		if !g.Pass {
			t.Fatalf("门槛 %s 应通过，细节: %s", g.Name, g.Detail)
		}
	}
	if v.Grade != "A" {
		t.Fatalf("无软信号时应为 A，实际 %q", v.Grade)
	}
}

func TestCandidateFailsOnALPN(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{
		Cert: ca.Leaf(t, testDomain),
		ALPN: []string{"http/1.1"},
	})

	v := judge.Candidate(context.Background(), candOf(srv, testDomain), judgeOpt(ca.Pool))
	if v.Pass {
		t.Fatal("只协商 http/1.1 时不应通过")
	}
	g, ok := gateByName(v, judge.GateH2)
	if !ok || g.Pass {
		t.Fatalf("ALPN h2 门槛应不通过，实际 %+v", g)
	}
}

func TestCandidateFailsOnTLS12Only(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{
		Cert:       ca.Leaf(t, testDomain),
		ALPN:       []string{"h2"},
		MaxVersion: tls.VersionTLS12,
	})

	v := judge.Candidate(context.Background(), candOf(srv, testDomain), judgeOpt(ca.Pool))
	if v.Pass {
		t.Fatal("只支持 TLS 1.2 时不应通过")
	}
	if g, _ := gateByName(v, judge.GateTLS13); g.Pass {
		t.Fatal("TLS 1.3 门槛应不通过")
	}
	// 早期退出：后续门槛应标注为未执行
	if g, _ := gateByName(v, judge.GateX25519); g.Detail == "" {
		t.Fatalf("早期退出后应记录未执行原因，实际 %+v", g)
	}
}

func TestCandidateFailsOnUntrustedChain(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{
		Cert: ca.Leaf(t, testDomain),
		ALPN: []string{"h2"},
	})

	v := judge.Candidate(context.Background(), candOf(srv, testDomain), judgeOpt(x509.NewCertPool()))
	if v.Pass {
		t.Fatal("自签证书在空根池下不应通过")
	}
	if g, _ := gateByName(v, judge.GateTrusted); g.Pass {
		t.Fatal("证书链可信门槛应不通过")
	}
	// 同站校验只看主机名覆盖，应仍通过
	if g, _ := gateByName(v, judge.GateSameSite); !g.Pass {
		t.Fatalf("同站校验只判主机名覆盖，应通过，实际 %+v", g)
	}
}

func TestCandidateFailsOnSameSite(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{
		Cert: ca.Leaf(t, "other.test"),
		ALPN: []string{"h2"},
	})

	v := judge.Candidate(context.Background(), candOf(srv, testDomain), judgeOpt(ca.Pool))
	if v.Pass {
		t.Fatal("证书不覆盖请求的 SNI 时不应通过")
	}
	if g, _ := gateByName(v, judge.GateSameSite); g.Pass {
		t.Fatal("同站校验门槛应不通过")
	}
}

func TestCandidateFailsOnX25519(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{
		Cert:   ca.Leaf(t, testDomain),
		ALPN:   []string{"h2"},
		Curves: []tls.CurveID{tls.CurveP256},
	})

	v := judge.Candidate(context.Background(), candOf(srv, testDomain), judgeOpt(ca.Pool))
	if v.Pass {
		t.Fatal("只支持 P-256 时不应通过")
	}
	if g, _ := gateByName(v, judge.GateX25519); g.Pass {
		t.Fatal("X25519 门槛应不通过")
	}
	if g, _ := gateByName(v, judge.GateTLS13); !g.Pass {
		t.Fatal("TLS 1.3 门槛应通过（P-256 也能走 TLS 1.3）")
	}
}

func TestCandidateUnreachable(t *testing.T) {
	ca := tlstest.NewCA(t)
	srv := tlstest.Serve(t, tlstest.Options{Cert: ca.Leaf(t, testDomain)})
	port := srv.Port
	srv.Close()

	v := judge.Candidate(context.Background(), model.Candidate{IP: "127.0.0.1", Port: port, Domain: testDomain}, judgeOpt(ca.Pool))
	if v.Pass {
		t.Fatal("端口关闭时不应通过")
	}
	if g, _ := gateByName(v, judge.GateReachable); g.Pass {
		t.Fatal("可达门槛应不通过")
	}
	if v.Grade != "-" {
		t.Fatalf("未通过硬门槛时推荐度应为 -，实际 %q", v.Grade)
	}
}

func TestGradeThresholds(t *testing.T) {
	cases := []struct {
		score int
		pass  bool
		want  string
	}{
		{0, true, "A"},
		{20, true, "A"},
		{21, true, "B"},
		{50, true, "B"},
		{51, true, "C"},
		{90, true, "C"},
		{91, true, "D"},
		{0, false, "-"},
	}
	for _, c := range cases {
		if got := judge.GradeOf(c.score, c.pass); got != c.want {
			t.Fatalf("分数 %d pass=%v 应为 %s，实际 %s", c.score, c.pass, c.want, got)
		}
	}
}

func TestScoreAccumulatesPenalties(t *testing.T) {
	signals := []model.Signal{{Penalty: 40}, {Penalty: 30}, {Penalty: 0}}
	if got := judge.ScoreOf(signals); got != 70 {
		t.Fatalf("分数应为 70，实际 %d", got)
	}
}
