package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/gdamore/tcell/v2"
	"github.com/rivo/tview"

	"github.com/G1oow/Reality-ONE/internal/config"
	"github.com/G1oow/Reality-ONE/internal/model"
)

func simApp(t *testing.T) (*tview.Application, tcell.SimulationScreen) {
	t.Helper()
	sim := tcell.NewSimulationScreen("UTF-8")
	if err := sim.Init(); err != nil {
		t.Fatalf("初始化模拟屏幕失败: %v", err)
	}
	sim.SetSize(120, 40)
	return tview.NewApplication().SetScreen(sim), sim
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
		Started:  time.Now(),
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

// TestPagesRender 是构造性冒烟测试：所有页面都能建起来并在真实事件循环里完成绘制，不 panic。
func TestPagesRender(t *testing.T) {
	app, _ := simApp(t)
	a := New(app, config.Default())

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = app.Run()
	}()
	defer func() {
		app.Stop()
		<-done
	}()

	steps := []func(){
		func() { a.showRunForm(modeCheck) },
		func() { a.showRunForm(modeScan) },
		func() { a.showSettings() },
		func() { a.showAbout() },
		func() {
			a.report = sampleReport()
			a.showResults()
		},
		func() { a.showDetail(&a.report.Verdicts[0]) },
		func() { a.showExport() },
		func() { a.alert("测试提示", "内容", nil) },
	}
	for _, step := range steps {
		app.QueueUpdateDraw(step)
	}
}

func TestMenuHasAllFiveEntries(t *testing.T) {
	app, _ := simApp(t)
	a := New(app, config.Default())
	list, ok := findList(a.buildMenu())
	if !ok {
		t.Fatal("主菜单应包含列表")
	}
	if got := list.GetItemCount(); got != 6 { // 五个主项 + 退出
		t.Fatalf("主菜单应有 6 项（五主项+退出），实际 %d", got)
	}
	first, _ := list.GetItemText(0)
	if first != "快速体检" {
		t.Fatalf("首项应为快速体检，实际 %q", first)
	}
}

// findList 在 Flex 树里找一个 List。
func findList(p tview.Primitive) (*tview.List, bool) {
	switch v := p.(type) {
	case *tview.List:
		return v, true
	case *tview.Flex:
		for i := 0; i < v.GetItemCount(); i++ {
			if l, ok := findList(v.GetItem(i)); ok {
				return l, true
			}
		}
	}
	return nil, false
}

func TestProgressBarEdges(t *testing.T) {
	if got := progressBar(0, 0, 4); got == "" {
		t.Fatal("总数未知时也应返回占位条")
	}
	if got := progressBar(10, 10, 4); got != "[green]████[-][gray][-]" {
		t.Fatalf("满进度渲染不对: %q", got)
	}
	if got := progressBar(99, 10, 4); got != "[green]████[-][gray][-]" {
		t.Fatalf("超出进度应夹满: %q", got)
	}
}

// TestMenuRendersOnScreen 真正读取模拟屏内容，确认菜单文字画到了终端上。
func TestMenuRendersOnScreen(t *testing.T) {
	app, sim := simApp(t)
	New(app, config.Default())

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = app.Run()
	}()
	defer func() {
		app.Stop()
		<-done
	}()

	app.QueueUpdateDraw(func() {})

	cells, width, height := sim.GetContents()
	// CJK 在模拟屏里是双宽字符，每个字后面会跟一个填充格，比对前先抹掉所有空格。
	compact := strings.NewReplacer(" ", "", "\u3000", "").Replace(screenText(cells, width, height))
	for _, want := range []string{"Reality-ONE", "快速体检", "网段扫描", "候选池", "设置", "关于", "退出"} {
		if !strings.Contains(compact, want) {
			t.Fatalf("屏幕上应出现 %q，实际内容：\n%s", want, compact)
		}
	}
}

func screenText(cells []tcell.SimCell, width, height int) string {
	var sb strings.Builder
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			idx := y*width + x
			if idx >= len(cells) {
				break
			}
			if len(cells[idx].Runes) == 0 {
				sb.WriteByte(' ')
				continue
			}
			sb.WriteString(string(cells[idx].Runes))
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}
