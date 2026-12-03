package judge

import (
	"context"
	"net/netip"
	"strings"

	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/probe"
)

// 软信号等级。
const (
	LevelHigh   = "高"
	LevelMedium = "中"
	LevelLow    = "低"
	LevelNone   = "-"
)

// 软信号名称，结果表的 CDN / 热门列按这些名字取值。
const (
	SignalCDN      = "CDN"
	SignalHot      = "热门站"
	SignalLatency  = "延迟"
	SignalStatus   = "状态码"
	SignalRedirect = "重定向"
)

// Signals 采集候选的全部软信号。任何一个信号都只影响推荐度，不影响 Pass。
func Signals(ctx context.Context, cand *model.Candidate, opt Options) []model.Signal {
	var out []model.Signal
	if r := cdnSignal(ctx, cand, opt); r != nil {
		out = append(out, *r)
	}
	if r := hotSignal(cand.Domain); r != nil {
		out = append(out, *r)
	}
	if r := latencySignal(cand.SameSite); r != nil {
		out = append(out, *r)
	}
	if r := statusSignal(cand); r != nil {
		out = append(out, *r)
	}
	return out
}

// cdnSignal 用证书签发者、响应头、反向 DNS、IP 段四路证据判定 CDN。
func cdnSignal(ctx context.Context, cand *model.Candidate, opt Options) *model.Signal {
	var evidence []string
	level := LevelNone

	bump := func(l string) {
		if levelRank(l) > levelRank(level) {
			level = l
		}
	}

	if cand.SameSite != nil && cand.SameSite.Cert != nil {
		issuer := strings.ToLower(cand.SameSite.Cert.Issuer)
		for kw, l := range cdnIssuerHints {
			if strings.Contains(issuer, kw) {
				evidence = append(evidence, "签发者含 "+kw)
				bump(l)
				break
			}
		}
	}

	// HTTP 响应头与反向 DNS 只有开了软信号才采集，避免无谓请求。
	if opt.Signals {
		httpRes := probe.HTTP(ctx, cand.IP, opt.Port, cand.Domain, opt.Timeout)
		cand.HTTP = httpRes
		if httpRes.OK {
			for h, kw := range cdnHeaderHints {
				if v, ok := httpRes.Headers[h]; ok && strings.Contains(strings.ToLower(v), kw) {
					evidence = append(evidence, "响应头 "+h+": "+v)
					bump(LevelHigh)
				}
			}
			if strings.EqualFold(httpRes.Server, "cloudflare") {
				evidence = append(evidence, "Server: cloudflare")
				bump(LevelHigh)
			}
		}
		if names, err := lookupAddr(ctx, cand.IP); err == nil {
			for _, n := range names {
				ln := strings.ToLower(strings.TrimSuffix(n, "."))
				for _, suffix := range cdnRDNS {
					if strings.HasSuffix(ln, suffix) {
						evidence = append(evidence, "反向 DNS "+ln)
						bump(LevelHigh)
						break
					}
				}
			}
		}
	}

	if addr, err := netip.ParseAddr(cand.IP); err == nil {
		for _, p := range cdnPrefixes {
			if p.Contains(addr) {
				evidence = append(evidence, "IP 落在 "+p.String())
				bump(LevelMedium)
				break
			}
		}
	}

	if level == LevelNone && len(evidence) == 0 {
		return nil
	}
	return &model.Signal{
		Name:    SignalCDN,
		Level:   level,
		Detail:  strings.Join(evidence, "; "),
		Penalty: cdnPenalty(level),
	}
}

// hotSignal 命中热门站清单时降级：这类域名使用人群多、易被识别。
func hotSignal(domain string) *model.Signal {
	d := strings.ToLower(domain)
	for _, hot := range hotDomains {
		if d == hot || strings.HasSuffix(d, "."+hot) {
			return &model.Signal{Name: SignalHot, Level: LevelHigh, Detail: "命中清单 " + hot, Penalty: 30}
		}
	}
	return nil
}

// latencySignal 把握手延迟折算成档位。
func latencySignal(hs *model.Handshake) *model.Signal {
	if hs == nil || !hs.OK {
		return nil
	}
	ms := hs.Latency.Milliseconds()
	switch {
	case ms > 3000:
		return &model.Signal{Name: SignalLatency, Level: LevelHigh, Detail: itoa(ms) + " ms", Penalty: 30}
	case ms > 1500:
		return &model.Signal{Name: SignalLatency, Level: LevelMedium, Detail: itoa(ms) + " ms", Penalty: 20}
	case ms > 800:
		return &model.Signal{Name: SignalLatency, Level: LevelLow, Detail: itoa(ms) + " ms", Penalty: 10}
	default:
		return &model.Signal{Name: SignalLatency, Level: LevelNone, Detail: itoa(ms) + " ms", Penalty: 0}
	}
}

// statusSignal 关心页面是否"自然"、以及是否跳到别的域名。
func statusSignal(cand *model.Candidate) *model.Signal {
	h := cand.HTTP
	if h == nil || !h.OK {
		return nil
	}
	if !naturalStatus[h.StatusCode] {
		return &model.Signal{
			Name:    SignalStatus,
			Level:   LevelMedium,
			Detail:  itoa(int64(h.StatusCode)) + " 不常见",
			Penalty: 15,
		}
	}
	if loc := h.Location; loc != "" {
		host := hostOf(loc)
		if host != "" && !strings.EqualFold(host, cand.Domain) {
			return &model.Signal{Name: SignalRedirect, Level: LevelLow, Detail: "跳转到 " + host, Penalty: 10}
		}
	}
	return nil
}

func levelRank(l string) int {
	switch l {
	case LevelHigh:
		return 3
	case LevelMedium:
		return 2
	case LevelLow:
		return 1
	default:
		return 0
	}
}

func cdnPenalty(level string) int {
	switch level {
	case LevelHigh:
		return 40
	case LevelMedium:
		return 25
	case LevelLow:
		return 10
	default:
		return 0
	}
}
