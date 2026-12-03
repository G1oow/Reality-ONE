// Package report 把报告导出成 CSV / JSON / 纯域名列表。
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/view"
)

// 支持的导出格式。
const (
	FormatCSV     = "csv"
	FormatJSON    = "json"
	FormatDomains = "domains"
)

// Write 按格式导出到路径。
func Write(path string, r *model.Report, format string) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("创建文件失败: %w", err)
	}
	defer f.Close()
	return Encode(f, r, format)
}

// Encode 按格式写入 writer。
func Encode(w io.Writer, r *model.Report, format string) error {
	switch strings.ToLower(format) {
	case FormatCSV:
		return CSV(w, r)
	case FormatJSON:
		return JSON(w, r)
	case FormatDomains:
		return Domains(w, r)
	default:
		return fmt.Errorf("未知导出格式: %s", format)
	}
}

// CSV 导出一张表，列与界面结果表保持一致，取值口径同样来自 internal/view。
func CSV(w io.Writer, r *model.Report) error {
	cw := csv.NewWriter(w)
	defer cw.Flush()

	header := []string{"判定", "域名", "IP", "端口", "推荐度", "星数", "分数", "握手时间ms", "证书剩余天数", "CDN", "热门", "页面状态", "TLS", "ALPN", "曲线", "证书域名", "签发者", "同站校验", "失败门槛", "重定向"}
	if err := cw.Write(header); err != nil {
		return err
	}

	opt := view.Options{Signals: !r.Params.NoSignal}
	now := time.Now()
	for _, v := range r.Verdicts {
		c := v.Candidate
		m := view.Measure(v, opt, now)
		row := []string{
			passText(v.Pass),
			c.Domain,
			c.IP,
			strconv.Itoa(c.Port),
			v.Grade,
			strconv.Itoa(m.Stars),
			strconv.Itoa(v.Score),
			csvInt(m.HandshakeOK, m.HandshakeMS),
			csvInt(m.CertOK, m.CertDays),
			m.CDNText(),
			m.HotText(),
			m.PageText(),
			fieldOf(c.SameSite, func(h *model.Handshake) string { return h.Version }),
			fieldOf(c.SameSite, func(h *model.Handshake) string { return h.ALPN }),
			fieldOf(c.SameSite, func(h *model.Handshake) string { return h.Curve }),
			certCN(c.SameSite),
			certIssuer(c.SameSite),
			sameSiteText(v),
			strings.Join(v.FailedGates(), "/"),
			redirectOf(c.HTTP),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	return cw.Error()
}

// csvInt 在「没测到」时留空，避免把缺测写成 0。
func csvInt(known bool, v int) string {
	if !known {
		return ""
	}
	return strconv.Itoa(v)
}

// redirectOf 返回 HTTP 重定向目标，没有则留空。
func redirectOf(h *model.HTTPResult) string {
	if h == nil || !h.OK {
		return ""
	}
	return h.Location
}

// JSON 导出完整报告。
func JSON(w io.Writer, r *model.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Domains 只导出通过硬门槛的域名，一行一个，可直接贴进 Reality 配置。
func Domains(w io.Writer, r *model.Report) error {
	for _, v := range r.Verdicts {
		if !v.Pass {
			continue
		}
		if _, err := fmt.Fprintln(w, v.Candidate.Domain); err != nil {
			return err
		}
	}
	return nil
}

func passText(pass bool) string {
	if pass {
		return "通过"
	}
	return "不通过"
}

func fieldOf(h *model.Handshake, pick func(*model.Handshake) string) string {
	if h == nil {
		return ""
	}
	return pick(h)
}

func certCN(h *model.Handshake) string {
	if h == nil || h.Cert == nil {
		return ""
	}
	return h.Cert.CN
}

func certIssuer(h *model.Handshake) string {
	if h == nil || h.Cert == nil {
		return ""
	}
	return h.Cert.Issuer
}

func latencyMs(h *model.Handshake) int64 {
	if h == nil {
		return 0
	}
	return h.Latency.Milliseconds()
}

func sameSiteText(v model.Verdict) string {
	for _, g := range v.Gates {
		if g.Name == "同站校验" {
			if g.Pass {
				return "通过"
			}
			return "不通过"
		}
	}
	return ""
}

func signalText(v *model.Verdict, name string) string {
	for _, s := range v.Signals {
		if s.Name == name {
			return s.Level
		}
	}
	return "-"
}
