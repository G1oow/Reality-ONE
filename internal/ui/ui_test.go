package ui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/G1oow/Reality-ONE/internal/config"
	"github.com/G1oow/Reality-ONE/internal/egress"
	"github.com/G1oow/Reality-ONE/internal/model"
	"github.com/G1oow/Reality-ONE/internal/onetest"
	"github.com/G1oow/Reality-ONE/internal/scan"
	"github.com/G1oow/Reality-ONE/internal/store"
	"github.com/G1oow/Reality-ONE/internal/update"
	"github.com/G1oow/Reality-ONE/internal/view"
)

// harness 用 strings.Reader 喂输入、bytes.Buffer 收输出，并把所有外部副作用换成桩，
// 因此整套面板测试离线、不碰真实配置目录、快照、网络与二进制。
type harness struct {
	app         *App
	out         *bytes.Buffer
	errOut      *bytes.Buffer
	scanCalls   int
	scanInputs  []string
	onetestRuns int
	savedSnap   *model.Report
	savedCfg    *config.Config
	restartDest string
	restarts    int
	cleanupDest string
	cleanups    int
	cleanupN    int
	cleanupErr  error
	restartErr  error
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
		h.scanInputs = append(h.scanInputs, input)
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
	a.onetestFn = func(ctx context.Context, opt scan.Options, deps onetest.Deps, emit func(scan.Event)) (onetest.Result, error) {
		h.onetestRuns++
		rep := sampleOneTestReport()
		emit(scan.Event{Kind: scan.EventNote, Note: "出口画像：出口 IP 203.0.113.7 · AS64500"})
		for i := range rep.Verdicts {
			emit(scan.Event{Kind: scan.EventVerdict, Done: i + 1, Total: len(rep.Verdicts), Verdict: &rep.Verdicts[i]})
		}
		return onetest.Result{
			Info:   egress.Info{IP: "203.0.113.7", ASN: "AS64500", Country: "SG"},
			Report: rep,
			Notes:  []string{"ASN 候选池已命中通过硬门槛的域名，不再回退地区"},
		}, nil
	}
	a.checkUpdateFn = func(context.Context) (update.Release, error) {
		return update.Release{Tag: "v9.9.9", URL: "https://example.test/rel"}, nil
	}
	a.installUpdateFn = func(context.Context, update.Release) (string, error) {
		return "/usr/local/bin/reality-one", nil
	}
	a.cleanupUpdateFn = func(dest string) (int, error) {
		h.cleanups++
		h.cleanupDest = dest
		return h.cleanupN, h.cleanupErr
	}
	a.restartFn = func(dest string) error {
		h.restarts++
		h.restartDest = dest
		return h.restartErr
	}
	a.execPath = func() (string, error) { return "/usr/local/bin/reality-one", nil }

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

func sampleHandshake(domain string, latency time.Duration) *model.Handshake {
	return &model.Handshake{
		OK:      true,
		SNI:     domain,
		Version: "TLS 1.3",
		ALPN:    "h2",
		Curve:   "X25519",
		Latency: latency,
		Cert: &model.Cert{
			CN:        domain,
			SANs:      []string{domain, "www." + domain},
			Issuer:    "CN=Reality-ONE Test CA",
			NotBefore: time.Now().Add(-time.Hour),
			NotAfter:  time.Now().Add(24 * time.Hour),
			SHA256:    "deadbeef",
			Trusted:   true,
			CoversSNI: true,
		},
	}
}

func passVerdict(ip, domain, grade string, score int, latency time.Duration) model.Verdict {
	hs := sampleHandshake(domain, latency)
	return model.Verdict{
		Candidate: model.Candidate{IP: ip, Port: 443, Domain: domain, SameSite: hs},
		Gates: []model.Gate{
			{Name: "可达", Pass: true, Detail: "42 ms"},
			{Name: "TLS 1.3", Pass: true, Detail: "TLS 1.3"},
			{Name: "ALPN h2", Pass: true, Detail: "h2"},
			{Name: "证书链可信", Pass: true, Detail: "CN=Reality-ONE Test CA"},
			{Name: "同站校验", Pass: true, Detail: "证书覆盖 " + domain},
			{Name: "X25519", Pass: true, Detail: "握手成功 / X25519"},
		},
		Pass:  true,
		Score: score,
		Grade: grade,
	}
}

func sampleReport() *model.Report {
	bad := model.Verdict{
		Candidate: model.Candidate{IP: "127.0.0.2", Port: 443, Domain: "bad.test", SameSite: &model.Handshake{OK: false, Err: "connection refused"}},
		Gates:     []model.Gate{{Name: "可达", Pass: false, Detail: "connection refused"}},
		Pass:      false,
		Grade:     "-",
	}
	return &model.Report{
		Version:  1,
		Kind:     "check",
		Target:   "example.test",
		Started:  time.Now().Add(-2 * time.Second),
		Finished: time.Now(),
		Verdicts: []model.Verdict{passVerdict("127.0.0.1", "example.test", "A", 0, 42*time.Millisecond), bad},
	}
}

// sampleOneTestReport 造一份一键测试报告：一条 A 级通过、一条不通过。
func sampleOneTestReport() *model.Report {
	return &model.Report{
		Version:  1,
		Kind:     onetest.Kind,
		Target:   "出口 IP 203.0.113.7 · AS64500",
		Started:  time.Now().Add(-3 * time.Second),
		Finished: time.Now(),
		Verdicts: []model.Verdict{
			passVerdict("203.0.113.9", "best.test", "A", 0, 31*time.Millisecond),
			passVerdict("203.0.113.10", "worse.test", "B", 40, 120*time.Millisecond),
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
		Kind:     "check",
		Started:  time.Now().Add(-time.Second),
		Finished: time.Now(),
		Verdicts: vs,
	}
}

func TestMenuShowsFiveEntriesAndStatus(t *testing.T) {
	h := newHarness(t, config.Default(), "q\n", nil)
	text := h.run(t)

	for _, want := range []string{
		"1) 一键测试", "2) 快速体检", "3) 候选池", "4) 更新", "5) 设置", "q) 退出",
		"端口 443", "并发 32", "超时 8s", "上限 4096", "软信号 开", "当前 无结果",
		"选择 [1-5/q]",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("菜单里应出现 %q，实际输出：\n%s", want, text)
		}
	}
	for _, unwanted := range []string{"关于", "网段扫描"} {
		if strings.Contains(text, unwanted) {
			t.Fatalf("菜单不应再出现 %q：\n%s", unwanted, text)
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

func TestCheckAcceptsSingleDomain(t *testing.T) {
	h := newHarness(t, config.Default(), "2\nexample.test\n\n\n\nq\n", nil)
	text := h.run(t)

	if h.scanCalls != 1 {
		t.Fatalf("单域名应触发一次扫描，实际 %d 次", h.scanCalls)
	}
	if len(h.scanInputs) != 1 || h.scanInputs[0] != "example.test" {
		t.Fatalf("应把单个域名交给扫描，实际 %v", h.scanInputs)
	}
	for _, want := range []string{"== 快速体检 ==", "目标：example.test", "检测结果:", "| example.test", "回车返回菜单"} {
		if !strings.Contains(text, want) {
			t.Fatalf("输出应出现 %q，实际：\n%s", want, text)
		}
	}
	if strings.Contains(text, "== 候选池") {
		t.Fatalf("快速体检结束不应进入候选池：\n%s", text)
	}
}

func TestCheckRejectsMultipleDomains(t *testing.T) {
	h := newHarness(t, config.Default(), "2\nexample.test foo.test\nq\n", nil)
	text := h.run(t)

	if h.scanCalls != 0 {
		t.Fatalf("多域名不应触发扫描，实际 %d 次", h.scanCalls)
	}
	if !strings.Contains(text, "快速体检只接受一个域名") {
		t.Fatalf("应拒绝多域名，实际输出：\n%s", text)
	}
}

func TestCheckRejectsIPAndCIDR(t *testing.T) {
	for _, target := range []string{"192.0.2.1", "192.0.2.0/28"} {
		h := newHarness(t, config.Default(), "2\n"+target+"\nq\n", nil)
		text := h.run(t)

		if h.scanCalls != 0 {
			t.Fatalf("%s 不应触发扫描，实际 %d 次", target, h.scanCalls)
		}
		if !strings.Contains(text, "快速体检只接受域名") {
			t.Fatalf("%s 应被拒绝，实际输出：\n%s", target, text)
		}
	}
}

func TestCheckRejectsEmptyInput(t *testing.T) {
	h := newHarness(t, config.Default(), "2\n\nq\n", nil)
	text := h.run(t)

	if h.scanCalls != 0 {
		t.Fatalf("空输入不应触发扫描，实际 %d 次", h.scanCalls)
	}
	if !strings.Contains(text, "请填一个域名") {
		t.Fatalf("空输入应给出提示，实际输出：\n%s", text)
	}
}

func TestOneTestShowsRealityCheckerReport(t *testing.T) {
	h := newHarness(t, config.Default(), "1\n\n\n\nq\n", nil)
	text := h.run(t)

	if h.onetestRuns != 1 {
		t.Fatalf("一键测试应执行一次，实际 %d 次", h.onetestRuns)
	}
	for _, want := range []string{
		"== 一键测试 ==",
		"识别出口 IP / ASN / 地区",
		"出口画像：",
		"批量检测报告",
		"适合的域名:",
		"| 最终域名",
		"best.test",
		"worse.test",
		"*****",
		"不再回退地区",
		"回车返回菜单",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("一键测试输出应出现 %q，实际：\n%s", want, text)
		}
	}
	if strings.Contains(text, "== 候选池") {
		t.Fatalf("一键测试结束不应进入候选池：\n%s", text)
	}
	if h.savedSnap == nil || h.savedSnap.Kind != onetest.Kind {
		t.Fatalf("一键测试结果应保存快照，实际 %+v", h.savedSnap)
	}
}

// 检测报告展示完只按一次回车就回到菜单，不经过候选池。
func TestFinishEnterReturnsToMenu(t *testing.T) {
	h := newHarness(t, config.Default(), "1\n\n\nq\n", nil)
	text := h.run(t)

	if got := strings.Count(text, "选择 [1-5/q]"); got != 2 {
		t.Fatalf("开始菜单 + 报告后菜单应各画一次，实际 %d 次：\n%s", got, text)
	}
	if !strings.Contains(text, "回车返回菜单") {
		t.Fatalf("报告末尾应提示回车返回菜单：\n%s", text)
	}
	if strings.Contains(text, "== 候选池") || strings.Contains(text, "回车查看候选池") {
		t.Fatalf("不应再出现候选池跳转：\n%s", text)
	}
}

func TestOneTestWithoutPassingCandidate(t *testing.T) {
	h := newHarness(t, config.Default(), "1\n\n\n\nq\n", nil)
	// 桩改成只返回不通过的候选
	h.app.onetestFn = func(context.Context, scan.Options, onetest.Deps, func(scan.Event)) (onetest.Result, error) {
		return onetest.Result{
			Info: egress.Info{IP: "203.0.113.7", ASN: "AS64500", Country: "SG"},
			Report: &model.Report{
				Version:  1,
				Kind:     onetest.Kind,
				Started:  time.Now().Add(-time.Second),
				Finished: time.Now(),
				Verdicts: []model.Verdict{{
					Candidate: model.Candidate{IP: "203.0.113.9", Port: 443, Domain: "bad.test"},
					Gates:     []model.Gate{{Name: "可达", Pass: false, Detail: "timeout"}},
					Grade:     "-",
				}},
			},
			Notes: []string{"阶段 1/2 · ASN 候选池 没有产出候选"},
		}, nil
	}

	text := h.run(t)
	if !strings.Contains(text, "批量检测报告") || !strings.Contains(text, "适合性率: 0.0%") {
		t.Fatalf("没有通过候选时应输出报告统计，实际：\n%s", text)
	}
	if !strings.Contains(text, "不适合的域名 (1个):") {
		t.Fatalf("没有通过候选时应输出失败摘要，实际：\n%s", text)
	}
	if !strings.Contains(text, "没有产出候选") {
		t.Fatalf("应输出阶段说明，实际：\n%s", text)
	}
}

func TestOneTestCancelledBeforeStart(t *testing.T) {
	h := newHarness(t, config.Default(), "1\nn\nq\n", nil)
	text := h.run(t)

	if h.onetestRuns != 0 {
		t.Fatalf("未确认时不应执行，实际 %d 次", h.onetestRuns)
	}
	if !strings.Contains(text, "已取消") {
		t.Fatalf("应提示已取消，实际：\n%s", text)
	}
}

func TestUpdateInstallsNewVersionAndRestarts(t *testing.T) {
	h := newHarness(t, config.Default(), "4\ny\n\nq\n", nil)
	// 桩返回 v9.9.9，高于当前版本，走「发现新版本 → 安装成功 → 自动重启」路径。
	text := h.run(t)

	for _, want := range []string{
		"== 更新 ==", "当前版本 " + Version,
		"发现新版本 v9.9.9", "已更新到 v9.9.9", "正在启动新版面板",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("更新页应出现 %q，实际：\n%s", want, text)
		}
	}
	if strings.Contains(text, "重启面板后生效") {
		t.Fatalf("更新成功后不应再要求手动重启：\n%s", text)
	}
	if h.cleanups != 1 || h.cleanupDest != "/usr/local/bin/reality-one" {
		t.Fatalf("应清理安装目录残留（1 次），实际 %d 次 / %q", h.cleanups, h.cleanupDest)
	}
	if h.restarts != 1 || h.restartDest != "/usr/local/bin/reality-one" {
		t.Fatalf("应自动启动新二进制（1 次），实际 %d 次 / %q", h.restarts, h.restartDest)
	}
	if got := strings.Count(text, "选择 [1-5/q]"); got != 1 {
		t.Fatalf("自动重启成功后不应再回菜单，菜单提示出现 %d 次：\n%s", got, text)
	}
}

func TestUpdateCleansStaleFilesBeforeRestart(t *testing.T) {
	h := newHarness(t, config.Default(), "4\ny\n\nq\n", nil)
	h.cleanupN = 3
	text := h.run(t)

	if !strings.Contains(text, "已清理旧版残留 3 个文件") {
		t.Fatalf("应报告清理数量，实际：\n%s", text)
	}
	updateAt := strings.Index(text, "已更新到 v9.9.9")
	cleanAt := strings.Index(text, "已清理旧版残留")
	restartAt := strings.Index(text, "正在启动新版面板")
	if updateAt < 0 || cleanAt < updateAt || restartAt < cleanAt {
		t.Fatalf("清理应发生在更新成功之后、重启之前：\n%s", text)
	}
}

func TestUpdateCleanupFailureDoesNotBlockRestart(t *testing.T) {
	h := newHarness(t, config.Default(), "4\ny\n\nq\n", nil)
	h.cleanupErr = errors.New("permission denied")
	text := h.run(t)

	if !strings.Contains(text, "旧版残留清理失败") {
		t.Fatalf("清理失败应给出提示，实际：\n%s", text)
	}
	if h.restarts != 1 {
		t.Fatalf("清理失败不应阻止自动重启，实际 %d 次", h.restarts)
	}
}

func TestUpdateRestartFailureReturnsToMenu(t *testing.T) {
	h := newHarness(t, config.Default(), "4\ny\n\nq\n", nil)
	h.restartErr = errors.New("exec denied")
	text := h.run(t)

	for _, want := range []string{"自动启动失败", "请手动运行 /usr/local/bin/reality-one", "回车返回菜单"} {
		if !strings.Contains(text, want) {
			t.Fatalf("重启失败时应出现 %q，实际：\n%s", want, text)
		}
	}
	if got := strings.Count(text, "选择 [1-5/q]"); got != 2 {
		t.Fatalf("重启失败应回到菜单，菜单提示出现 %d 次：\n%s", got, text)
	}
}

func TestUpdateAlreadyLatest(t *testing.T) {
	h := newHarness(t, config.Default(), "4\n\nq\n", nil)
	h.app.checkUpdateFn = func(context.Context) (update.Release, error) {
		return update.Release{Tag: "v" + Version}, nil
	}
	text := h.run(t)

	if !strings.Contains(text, "已是最新") {
		t.Fatalf("同版本应提示已是最新，实际：\n%s", text)
	}
}

func TestUpdateFailureShowsFallback(t *testing.T) {
	h := newHarness(t, config.Default(), "4\n\nq\n", nil)
	h.app.checkUpdateFn = func(context.Context) (update.Release, error) {
		return update.Release{}, errors.New("GitHub API 限流（403）")
	}
	text := h.run(t)

	for _, want := range []string{"检查更新失败", "手动更新：curl -fsSL", "install.sh"} {
		if !strings.Contains(text, want) {
			t.Fatalf("失败时应给出兜底命令 %q，实际：\n%s", want, text)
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

func TestPoolHeadShowsTopPickForOneTest(t *testing.T) {
	h := newHarness(t, config.Default(), "3\nq\n", sampleOneTestReport())
	text := h.run(t)

	if !strings.Contains(text, "一键测试") {
		t.Fatalf("状态栏应标出一键测试，实际：\n%s", text)
	}
	if !strings.Contains(text, "最高推荐：best.test") {
		t.Fatalf("一键测试的候选池头部应给出最高推荐，实际：\n%s", text)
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

func TestPoolEmptyHint(t *testing.T) {
	h := newHarness(t, config.Default(), "3\nq\n", nil)
	text := h.run(t)

	if !strings.Contains(text, "先跑一次快速体检或一键测试") {
		t.Fatalf("空池提示应更新，实际：\n%s", text)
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
	h := newHarness(t, config.Default(), "5\n8443\n\n\n\n\n\nq\n", nil)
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

func TestStarBar(t *testing.T) {
	cases := map[string]string{
		"A": "★★★★★",
		"B": "★★★★☆",
		"C": "★★★☆☆",
		"D": "★★☆☆☆",
		"-": "-",
		"":  "-",
	}
	for grade, want := range cases {
		if got := view.StarBar(grade); got != want {
			t.Fatalf("view.StarBar(%q) = %q，期望 %q", grade, got, want)
		}
	}
}

// withSignals 给候选补上软信号与 HTTP 观测，覆盖 CDN / 热门 / 页面状态三列。
func withSignals(v model.Verdict, cdnLevel string, hot bool, status int) model.Verdict {
	if cdnLevel != "" {
		v.Signals = append(v.Signals, model.Signal{Name: "CDN", Level: cdnLevel})
	}
	if hot {
		v.Signals = append(v.Signals, model.Signal{Name: "热门站", Level: "高"})
	}
	v.Candidate.HTTP = &model.HTTPResult{OK: true, StatusCode: status}
	return v
}

// TestPoolShowsSixMetricColumns 确认结果表带齐六个展示列，且取值落在表体里。
func TestPoolShowsSixMetricColumns(t *testing.T) {
	rep := &model.Report{
		Version: 1, Kind: "check",
		Started: time.Now().Add(-time.Second), Finished: time.Now(),
		Verdicts: []model.Verdict{
			withSignals(passVerdict("203.0.113.9", "clean.test", "A", 0, 42*time.Millisecond), "", false, 200),
			withSignals(passVerdict("203.0.113.10", "cdn.test", "C", 65, 620*time.Millisecond), "高", true, 301),
		},
	}
	h := newHarness(t, config.Default(), "3\nq\n", rep)
	text := h.run(t)

	for _, want := range []string{"握手时间", "证书时间", "CDN", "热门", "推荐", "页面状态"} {
		if !strings.Contains(text, want) {
			t.Fatalf("结果表应出现列 %q，实际：\n%s", want, text)
		}
	}
	for _, want := range []string{"42ms", "620ms", "200", "301", "高"} {
		if !strings.Contains(text, want) {
			t.Fatalf("结果表应出现取值 %q，实际：\n%s", want, text)
		}
	}
}

// TestPoolFilterNarrowsRows 确认筛选只影响列表：命中数下降，导出仍写完整报告。
func TestPoolFilterNarrowsRows(t *testing.T) {
	rep := &model.Report{
		Version: 1, Kind: "check",
		Started: time.Now().Add(-time.Second), Finished: time.Now(),
		Verdicts: []model.Verdict{
			withSignals(passVerdict("203.0.113.9", "clean.test", "A", 0, 42*time.Millisecond), "", false, 200),
			withSignals(passVerdict("203.0.113.10", "cdn.test", "C", 65, 620*time.Millisecond), "高", true, 301),
		},
	}
	// f → 筛选：星数 0（不限）、CDN 2（仅未检出）、热门 0、证书 0、页面 0。
	h := newHarness(t, config.Default(), "3\nf\n0\n2\n0\n0\n0\nq\n", rep)
	text := h.run(t)

	if !strings.Contains(text, "命中 1 / 2 条") {
		t.Fatalf("筛选后应只剩 1 条，实际：\n%s", text)
	}
	if !strings.Contains(text, "clean.test") {
		t.Fatalf("未检出 CDN 的候选应保留，实际：\n%s", text)
	}
	// 头部摘要始终按完整报告统计，筛选不改口径。
	if !strings.Contains(text, "共 2 条") {
		t.Fatalf("摘要应按完整报告统计，实际：\n%s", text)
	}
}

// TestPoolFilterEmpty 确认筛到空集时给出说明而不是崩掉。
func TestPoolFilterEmpty(t *testing.T) {
	rep := &model.Report{
		Version: 1, Kind: "check",
		Started: time.Now().Add(-time.Second), Finished: time.Now(),
		Verdicts: []model.Verdict{
			withSignals(passVerdict("203.0.113.9", "clean.test", "A", 0, 42*time.Millisecond), "", false, 200),
		},
	}
	// 要求「仅热门」，但唯一的候选不是热门。
	h := newHarness(t, config.Default(), "3\nf\n0\n0\n1\n0\n0\nq\n", rep)
	text := h.run(t)

	if !strings.Contains(text, "当前筛选下没有结果") {
		t.Fatalf("空集应有说明，实际：\n%s", text)
	}
}
