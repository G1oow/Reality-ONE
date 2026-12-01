// Package model 定义扫描与判定的领域对象。
package model

import "time"

// Handshake 是一次 TLS 握手的观测结果。SNI 为空表示"不带 SNI 的默认证书"。
type Handshake struct {
	OK      bool          `json:"ok"`
	Err     string        `json:"err,omitempty"`
	SNI     string        `json:"sni"`
	Version string        `json:"version,omitempty"`
	ALPN    string        `json:"alpn,omitempty"`
	Curve   string        `json:"curve,omitempty"`
	Cipher  string        `json:"cipher,omitempty"`
	Latency time.Duration `json:"latency"`
	Cert    *Cert         `json:"cert,omitempty"`
}

// Cert 是叶证书的关键事实，足以复现判定结论。
type Cert struct {
	CN        string    `json:"cn,omitempty"`
	SANs      []string  `json:"sans,omitempty"`
	Issuer    string    `json:"issuer,omitempty"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	SHA256    string    `json:"sha256"`
	ChainLen  int       `json:"chain_len"`
	Trusted   bool      `json:"trusted"`
	CoversSNI bool      `json:"covers_sni"`
	VerifyErr string    `json:"verify_err,omitempty"`
}

// Domains 返回证书覆盖的全部域名（CN + SAN），去重且保持顺序。
func (c *Cert) Domains() []string {
	if c == nil {
		return nil
	}
	seen := make(map[string]bool, len(c.SANs)+1)
	out := make([]string, 0, len(c.SANs)+1)
	for _, d := range c.SANs {
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		out = append(out, d)
	}
	if c.CN != "" && !seen[c.CN] {
		out = append(out, c.CN)
	}
	return out
}

// Candidate 是一个 (IP, 域名) 对，即判定对象。
type Candidate struct {
	IP       string      `json:"ip"`
	Port     int         `json:"port"`
	Domain   string      `json:"domain"`
	Origin   string      `json:"origin,omitempty"`
	Default  *Handshake  `json:"default,omitempty"`
	SameSite *Handshake  `json:"same_site,omitempty"`
	X25519   *Handshake  `json:"x25519,omitempty"`
	HTTP     *HTTPResult `json:"http,omitempty"`
}

// HTTPResult 是对候选域名发起一次 HTTPS 请求的观测结果，只服务软信号。
type HTTPResult struct {
	OK         bool              `json:"ok"`
	Err        string            `json:"err,omitempty"`
	StatusCode int               `json:"status_code,omitempty"`
	Location   string            `json:"location,omitempty"`
	Server     string            `json:"server,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
	TTFB       time.Duration     `json:"ttfb"`
}

// Gate 是一条硬门槛的判定结果。
type Gate struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail,omitempty"`
}

// Signal 是一条软信号，只影响推荐度。
type Signal struct {
	Name    string `json:"name"`
	Level   string `json:"level"`
	Detail  string `json:"detail,omitempty"`
	Penalty int    `json:"penalty"`
}

// Verdict 是判定结论。
type Verdict struct {
	Candidate Candidate     `json:"candidate"`
	Gates     []Gate        `json:"gates"`
	Signals   []Signal      `json:"signals,omitempty"`
	Pass      bool          `json:"pass"`
	Score     int           `json:"score"`
	Grade     string        `json:"grade"`
	Duration  time.Duration `json:"duration"`
}

// FailedGates 返回未通过的硬门槛名，用于表格"原因"列。
func (v *Verdict) FailedGates() []string {
	var out []string
	for _, g := range v.Gates {
		if !g.Pass {
			out = append(out, g.Name)
		}
	}
	return out
}

// Report 是一份可落盘、可导出的完整结果。
type Report struct {
	Version  int       `json:"version"`
	Kind     string    `json:"kind"`
	Target   string    `json:"target"`
	Started  time.Time `json:"started"`
	Finished time.Time `json:"finished"`
	Params   Params    `json:"params"`
	Verdicts []Verdict `json:"verdicts"`
}

// Params 记录这次运行的可调参数，便于复现。
type Params struct {
	Port        int           `json:"port"`
	Concurrency int           `json:"concurrency"`
	Timeout     time.Duration `json:"timeout"`
	Limit       int           `json:"limit"`
	NoSignal    bool          `json:"no_signal,omitempty"`
}

// Stats 汇总一份报告，供 TUI 状态栏使用。
type Stats struct {
	Total   int `json:"total"`
	Passed  int `json:"passed"`
	Failed  int `json:"failed"`
	Skipped int `json:"skipped"`
	GradeA  int `json:"grade_a"`
	GradeB  int `json:"grade_b"`
	GradeC  int `json:"grade_c"`
	GradeD  int `json:"grade_d"`
}
