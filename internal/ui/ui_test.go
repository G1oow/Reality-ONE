package ui

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/G1oow/Reality-ONE/internal/config"
	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/scan"
	"github.com/G1oow/Reality-ONE/internal/store"
)

// harness 用 strings.Reader 喂输入、bytes.Buffer 收输出，并把所有外部副作用换成桩，
// 因此整套面板测试离线、不碰真实配置目录与快照。
type harness struct {
	app       *App
	out       *bytes.Buffer
	errOut    *bytes.Buffer
	scanCalls int
	savedSnap *model.Report
	savedCfg  *config.Config
}

// newHarness 构造一个面板测试环境；report 非 nil 时直接预置成当前结果（相当于刚跑完一次）。
func newHarness(t *testing.T, cfg config.Config, input string, report *model.Report) *harness {
	t.Helper()
	h := &harness{out: &bytes.Buffer{}, errOut: &bytes.Buffer{}}
	a := New(cfg, strings.NewReader(input), h.out, h.errOut)
	a.report = report

	a.peekSnap = func() (store.Summary, error) { return store.Summary{}, os.ErrNotExist }
	a.loadSnap = func() (*model.Report, error) { return nil, os.ErrNotExist }
	a.saveSnap = func(r *model.Report) error { h.savedSnap = r; return nil }
	a.dropSnap = func() error { return nil }
	a.saveCfg = func(c config.Config) error { saved := c; h.savedCfg = &saved; return nil }
	a.cfgPath = func() (string, error) { return "/tmp/reality-one/config.json", nil }
	a.scanFn = func(ctx context.Context, input string, opt scan.Options, emit func(scan.Event)) (*model.Report, error) {
		h.scanCalls++
		rep := sampleReport()
		// 按真实 scan.Run 的事件流发一遍，覆盖进度与「通过即打一行」的输出路径。
		emit(scan.Event{Kind: scan.EventPlan, Total: len(rep.Verdicts)})
		for i := range rep.Verdicts {
			emit(scan.Event{
				Kind:    scan.EventVerdict,
				Done:    i + 1,
				Total:   len(rep.Verdicts),
				Verdict: &rep.Verdicts[i],
			})
		}
		return rep, nil
	}

	h.app = a
	return h
}

// text 把 stdout 与 stderr 合起来，方便断言用户实际看到的内容。
func (h *harness) text() string { return h.out.String() + "\n" + h.errOut.String() }

func (h *harness) run(t *testing.T) string {
	t.Helper()
	if err := h.app.Run(); err != nil {
		t.Fatalf("Run 返回错误: %v", err)
	}
	return h.text()
}

func sampleReport() *model.Report {
	hs := &model.Handshake{
		OK:      true,
		SNI:     "example.test",
		Version: "TLS 1.3",
		ALPN:    "h2",
		Curve:   "X25519",
		Latency: 42 * time.Millisecond,
		Cert: &model.Cert{
			CN:        "example.test",
			SANs:      []string{"example.test", "www.example.test"},
			Issuer:    "CN=Reality-ONE Test CA",
			NotBefore: time.Now().Add(-time.Hour),
			NotAfter:  time.Now().Add(24 * time.Hour),
			SHA256:    "deadbeef",
			Trusted:   true,
			CoversSNI: true,
		},
	}
	def := &model.Handshake{OK: true, Cert: &model.Cert{CN: "example.test", SHA256: "deadbeef"}}
	return &model.Report{
		Version:  1,
		Kind:     "scan",
		Target:   "127.0.0.1",
		Started:  time.Now().Add(-2 * time.Second),
		Finished: time.Now(),
		Verdicts: []model.Verdict{
			{
				Candidate: model.Candidate{IP: "127.0.0.1", Port: 443, Domain: "example.test", SameSite: hs, Default: def},
				Gates: []model.Gate{
					{Name: "可达", Pass: true, Detail: "42 ms"},
					{Name: "TLS 1.3", Pass: true, Detail: "TLS 1.3"},
					{Name: "ALPN h2", Pass: true, Detail: "h2"},
					{Name: "证书链可信", Pass: true, Detail: "CN=Reality-ONE Test CA"},
					{Name: "同站校验", Pass: true, Detail: "证书覆盖 example.test"},
					{Name: "X25519", Pass: true, Detail: "握手成功 / X25519"},
				},
				Signals: []model.Signal{
					{Name: "CDN", Level: "-", Penalty: 0},
					{Name: "延迟", Level: "-", Detail: "42 ms"},
				},
				Pass:  true,
				Score: 0,
				Grade: "A",
			},
			{
				Candidate: model.Candidate{IP: "127.0.0.2", Port: 443, Domain: "bad.test", SameSite: &model.Handshake{OK: false, Err: "connection refused"}},
				Gates:     []model.Gate{{Name: "可达", Pass: false, Detail: "connection refused"}},
				Pass:      false,
				Grade:     "-",
			},
		},
	}
}

// manyVerdicts 造 n 条通过候选，域名按 d01.test… 编号，方便断言分页边界。
func manyVerdicts(n int) *model.Report {
	vs := make([]model.Verdict, 0, n)
	for i := 0; i < n; i++ {
		vs = append(vs, model.Verdict{
			Candidate: model.Candidate{
				IP:     fmt.Sprintf("10.0.0.%d", i+1),
				Port:   443,
				Domain: fmt.Sprintf("d%02d.test", i+1),
			},
			Gates: []model.Gate{{Name: "可达", Pass: true, Detail: "ok"}},
			Pass:  true,
			Grade: "A",
		})
	}
	return &model.Report{
		Version:  1,
		Kind:     "scan",
		Started:  time.Now().Add(-time.Second),
		Finished: time.Now(),
		Verdicts: vs,
	}
}

func TestMenuShowsFiveEntriesAndStatus(t *testing.T) {
	h := newHarness(t, config.Default(), "q\n", nil)
	text := h.run(t)

	for _, want := range []string{
		"1) 快速体检", "2) 网段扫描", "3) 候选池", "4) 设置", "5) 关于", "q) 退出",
		"端口 443", "并发 32", "超时 8s", "上限 4096", "软信号 开", "当前 无结果",
		"选择 [1-5/q]",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("菜单里应出现 %q，实际输出：\n%s", want, text)
		}
	}
}

func TestUnknownChoiceReprompts(t *testing.T) {
	h := newHarness(t, config.Default(), "9\nq\n", nil)
	text := h.run(t)

	if !strings.Contains(text, `无法识别的选择 "9"`) {
		t.Fatalf("应提示无法识别，实际输出：\n%s", text)
	}
	if got := strings.Count(text, "选择 [1-5/q]"); got != 2 {
		t.Fatalf("无法识别的输入应重画菜单（期望两次提示），实际 %d 次", got)
	}
}

func TestEOFExitsCleanly(t *testing.T) {
	h := newHarness(t, config.Default(), "", nil)
	text := h.run(t)

	if got := strings.Count(text, "选择 [1-5/q]"); got != 1 {
		t.Fatalf("输入立刻结束时应只画一次菜单，实际 %d 次", got)
	}
}

func TestAboutThenBack(t *testing.T) {
	h := newHarness(t, config.Default(), "5\n\nq\n", nil)
	text := h.run(t)

	for _, want := range []string{"硬门槛（缺一即不可用）", "软信号（只影响推荐度，不否决）", "许可 MIT", "回车返回菜单"} {
		if !strings.Contains(text, want) {
			t.Fatalf("关于页应出现 %q，实际输出：\n%s", want, text)
		}
	}
}

func TestPoolPagination(t *testing.T) {
	h := newHarness(t, config.Default(), "3\n\nq\n", manyVerdicts(45))
	text := h.run(t)

	for _, want := range []string{"候选池", "第 1/3 页", "第 2/3 页", "d01.test", "d20.test", "d21.test"} {
		if !strings.Contains(text, want) {
			t.Fatalf("候选池应出现 %q，实际输出：\n%s", want, text)
		}
	}
	// 第一页在第 1/3 页页脚处结束，d21.test 只应出现在它之后。
	if strings.Index(text, "d21.test") < strings.Index(text, "第 1/3 页") {
		t.Fatalf("d21.test 不应出现在第一页：\n%s", text)
	}
}

func TestPoolDetail(t *testing.T) {
	h := newHarness(t, config.Default(), "3\nd 2\n\nq\n", manyVerdicts(45))
	text := h.run(t)

	for _, want := range []string{"详情 · d02.test", "目标地址   10.0.0.2:443", "硬门槛（缺一即不可用）", "可达", "回车返回候选池"} {
		if !strings.Contains(text, want) {
			t.Fatalf("详情页应出现 %q，实际输出：\n%s", want, text)
		}
	}
}

func TestExportWritesCSV(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "out")
	input := "3\ne\n" + base + "\n1\nq\n"

	h := newHarness(t, config.Default(), input, manyVerdicts(3))
	h.run(t)

	path := base + ".csv"
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("导出文件应存在：%v", err)
	}
	first := strings.SplitN(string(raw), "\n", 2)[0]
	for _, want := range []string{"域名", "IP", "端口", "推荐度"} {
		if !strings.Contains(first, want) {
			t.Fatalf("CSV 表头应含 %q，实际 %q", want, first)
		}
	}
}

func TestSettingsSavesConfig(t *testing.T) {
	h := newHarness(t, config.Default(), "4\n8443\n\n\n\n\n\nq\n", nil)
	text := h.run(t)

	if h.savedCfg == nil {
		t.Fatalf("保存后应调用配置写回，实际输出：\n%s", text)
	}
	if h.savedCfg.Port != 8443 {
		t.Fatalf("端口应改为 8443，实际 %d", h.savedCfg.Port)
	}
	if !strings.Contains(text, "已保存到") {
		t.Fatalf("应提示保存路径，实际输出：\n%s", text)
	}
}

func TestRunFormEmptyTarget(t *testing.T) {
	h := newHarness(t, config.Default(), "1\n\nq\n", nil)
	text := h.run(t)

	if !strings.Contains(text, "请至少填一个目标") {
		t.Fatalf("空目标应给出提示，实际输出：\n%s", text)
	}
	if h.scanCalls != 0 {
		t.Fatalf("空目标不应触发扫描，实际调用 %d 次", h.scanCalls)
	}
}

func TestRunOverLimitNeedsYes(t *testing.T) {
	cfg := config.Default()
	cfg.Limit = 2

	cancel := newHarness(t, cfg, "2\n192.0.2.0/29\n\nno\nq\n", nil)
	text := cancel.run(t)
	if !strings.Contains(text, "超过上限") {
		t.Fatalf("超上限应给出警告，实际输出：\n%s", text)
	}
	if cancel.scanCalls != 0 {
		t.Fatalf("未输入 yes 不应开跑，实际调用 %d 次", cancel.scanCalls)
	}

	confirmed := newHarness(t, cfg, "2\n192.0.2.0/29\n\nyes\nq\n", nil)
	confirmed.run(t)
	if confirmed.scanCalls != 1 {
		t.Fatalf("输入 yes 后应开跑一次，实际调用 %d 次", confirmed.scanCalls)
	}
}

func TestRunSummaryAndSnapshot(t *testing.T) {
	h := newHarness(t, config.Default(), "1\nexample.test\n\n\n\nq\n", nil)
	text := h.run(t)

	if h.scanCalls != 1 {
		t.Fatalf("应开跑一次，实际调用 %d 次", h.scanCalls)
	}
	if h.savedSnap == nil || len(h.savedSnap.Verdicts) != 2 {
		t.Fatalf("结束后应保存快照，实际 %+v", h.savedSnap)
	}
	for _, want := range []string{"共 2 条：通过 1，不通过 1", "OK  example.test", "候选池"} {
		if !strings.Contains(text, want) {
			t.Fatalf("输出应出现 %q，实际：\n%s", want, text)
		}
	}
}

func TestDisplayWidth(t *testing.T) {
	cases := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"abc", 3},
		{"域名", 4},
		{"IP 地址", 7},
		{"d01.test", 8},
	}
	for _, c := range cases {
		if got := displayWidth(c.in); got != c.want {
			t.Fatalf("displayWidth(%q) = %d，期望 %d", c.in, got, c.want)
		}
	}
}
