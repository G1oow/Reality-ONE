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

	"github.com/G1oow/Reality-ONE/internal/model"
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

// CSV 导出一张表，列与界面表格保持一致。
func CSV(w io.Writer, r *model.Report) error {
	cw := csv.NewWriter(w)
	defer cw.Flush()

	header := []string{"域名", "IP", "端口", "判定", "推荐度", "分数", "TLS", "ALPN", "曲线", "证书域名", "签发者", "同站校验", "延迟ms", "失败门槛", "CDN", "热门站"}
	if err := cw.Write(header); err != nil {
		return err
	}

	for _, v := range r.Verdicts {
		c := v.Candidate
		row := []string{
			c.Domain,
			c.IP,
			strconv.Itoa(c.Port),
			passText(v.Pass),
			v.Grade,
			strconv.Itoa(v.Score),
			fieldOf(c.SameSite, func(h *model.Handshake) string { return h.Version }),
			fieldOf(c.SameSite, func(h *model.Handshake) string { return h.ALPN }),
			fieldOf(c.SameSite, func(h *model.Handshake) string { return h.Curve }),
			certCN(c.SameSite),
			certIssuer(c.SameSite),
			sameSiteText(v),
			strconv.FormatInt(latencyMs(c.SameSite), 10),
			strings.Join(v.FailedGates(), "/"),
			signalText(&v, "CDN"),
			signalText(&v, "热门站"),
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	return cw.Error()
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
