package report

import (
	"bytes"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/G1oow/Reality-ONE/internal/model"
)

// sampleReport 造一份报告：一条带完整软信号的通过候选，一条握手失败的候选。
func sampleReport(noSignal bool) *model.Report {
	now := time.Now()
	pass := model.Verdict{
		Candidate: model.Candidate{
			IP: "203.0.113.9", Port: 443, Domain: "example.test",
			SameSite: &model.Handshake{
				OK: true, SNI: "example.test", Version: "TLS 1.3", ALPN: "h2", Curve: "X25519",
				Latency: 120 * time.Millisecond,
				Cert: &model.Cert{
					CN: "example.test", Issuer: "CN=Test CA",
					// 多留一小时余量：剩余天数按 floor 截断，避免构造与导出之间的毫秒差把 90 天算成 89 天。
					NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(90*24*time.Hour + time.Hour),
					SHA256: "deadbeef", Trusted: true, CoversSNI: true,
				},
			},
			HTTP: &model.HTTPResult{OK: true, StatusCode: 200},
		},
		Gates: []model.Gate{{Name: "可达", Pass: true}, {Name: "同站校验", Pass: true}},
		Pass:  true, Grade: "A",
	}
	if !noSignal {
		pass.Signals = []model.Signal{{Name: "CDN", Level: "高", Penalty: 40}}
	}
	fail := model.Verdict{
		Candidate: model.Candidate{IP: "203.0.113.10", Port: 443, Domain: "bad.test",
			SameSite: &model.Handshake{OK: false, Err: "timeout"}},
		Gates: []model.Gate{{Name: "可达", Pass: false, Detail: "timeout"}},
		Grade: "-",
	}
	return &model.Report{
		Version: 1, Kind: "check",
		Started: now.Add(-time.Second), Finished: now,
		Params:   model.Params{Port: 443, NoSignal: noSignal},
		Verdicts: []model.Verdict{pass, fail},
	}
}

// csvRows 把导出结果解析成表头与数据行。
func csvRows(t *testing.T, r *model.Report) ([]string, [][]string) {
	t.Helper()
	buf := &bytes.Buffer{}
	if err := CSV(buf, r); err != nil {
		t.Fatalf("CSV 导出失败：%v", err)
	}
	records, err := csv.NewReader(strings.NewReader(buf.String())).ReadAll()
	if err != nil {
		t.Fatalf("解析 CSV 失败：%v", err)
	}
	if len(records) < 1 {
		t.Fatal("CSV 没有内容")
	}
	return records[0], records[1:]
}

func TestCSVHasMetricColumns(t *testing.T) {
	header, rows := csvRows(t, sampleReport(false))

	for _, want := range []string{"握手时间ms", "证书剩余天数", "CDN", "热门", "页面状态", "星数"} {
		found := false
		for _, h := range header {
			if h == want {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("CSV 表头应含 %q，实际 %v", want, header)
		}
	}
	if len(rows) != 2 {
		t.Fatalf("应有 2 行数据，实际 %d 行", len(rows))
	}
}

// col 按表头名取一列，避免测试依赖列序。
func col(t *testing.T, header []string, row []string, name string) string {
	t.Helper()
	for i, h := range header {
		if h == name {
			return row[i]
		}
	}
	t.Fatalf("表头里没有 %q", name)
	return ""
}

func TestCSVMetricValues(t *testing.T) {
	header, rows := csvRows(t, sampleReport(false))
	pass, fail := rows[0], rows[1]

	cases := []struct {
		row  []string
		name string
		want string
	}{
		{pass, "握手时间ms", "120"},
		{pass, "证书剩余天数", "90"},
		{pass, "CDN", "高"},
		{pass, "热门", "-"},
		{pass, "页面状态", "200"},
		{pass, "星数", "5"},
		// 握手失败：时间与证书留空/无效，页面不可访问。
		{fail, "握手时间ms", ""},
		{fail, "证书剩余天数", ""},
		{fail, "页面状态", "不可访问"},
		{fail, "星数", "0"},
	}
	for _, c := range cases {
		if got := col(t, header, c.row, c.name); got != c.want {
			t.Fatalf("%s = %q，期望 %q", c.name, got, c.want)
		}
	}
}

// 关掉软信号时，CDN / 热门 / 页面状态应写「未测」而不是「无」。
func TestCSVNoSignalMarksUnknown(t *testing.T) {
	header, rows := csvRows(t, sampleReport(true))
	pass := rows[0]

	for _, name := range []string{"CDN", "热门", "页面状态"} {
		if got := col(t, header, pass, name); got != "未测" {
			t.Fatalf("关掉软信号时 %s = %q，期望 未测", name, got)
		}
	}
	// 握手与证书不依赖软信号，仍然有值。
	if got := col(t, header, pass, "握手时间ms"); got != "120" {
		t.Fatalf("握手时间 = %q，期望 120", got)
	}
}

func TestDomainsOnlyPassed(t *testing.T) {
	buf := &bytes.Buffer{}
	if err := Domains(buf, sampleReport(false)); err != nil {
		t.Fatalf("Domains 导出失败：%v", err)
	}
	got := strings.TrimSpace(buf.String())
	if got != "example.test" {
		t.Fatalf("域名列表 = %q，期望只有 example.test", got)
	}
}
