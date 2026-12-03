package view

import (
	"bytes"
	"strings"
	"testing"
)

// render 把一次渲染结果按行返回，便于逐行断言。
func render(headers []string, aligns []Align, rows [][]string) []string {
	buf := &bytes.Buffer{}
	RenderTable(buf, headers, aligns, rows)
	return strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
}

// 边框与分隔线要和 go-pretty 的 StyleDefault + SeparateRows 一致：
// 每条分隔线都以 + 起止，单元格左右各留一个空格。
func TestRenderTableFrame(t *testing.T) {
	lines := render(
		[]string{"A", "B"},
		[]Align{AlignLeft, AlignLeft},
		[][]string{{"1", "2"}, {"3", "4"}},
	)

	want := []string{
		"+---+---+",
		"| A | B |",
		"+---+---+",
		"| 1 | 2 |",
		"+---+---+",
		"| 3 | 4 |",
		"+---+---+",
	}
	if len(lines) != len(want) {
		t.Fatalf("行数 = %d，期望 %d：\n%s", len(lines), len(want), strings.Join(lines, "\n"))
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("第 %d 行 = %q，期望 %q", i+1, lines[i], want[i])
		}
	}
}

// 中英混排时按显示宽度补齐，边框必须对齐。
func TestRenderTableWideChars(t *testing.T) {
	lines := render(
		[]string{"域名", "页面状态"},
		[]Align{AlignLeft, AlignCenter},
		[][]string{{"a.test", "200"}, {"example.com", "301"}},
	)

	// 「域名」显示宽度 4，但数据 example.com 有 11 列，列宽取 11 → 分隔线 13 个 -；
	// 「页面状态」显示宽度 8 → 分隔线 10 个 -。
	if got := lines[0]; got != "+-------------+----------+" {
		t.Fatalf("分隔线 = %q", got)
	}
	wantWidth := Width(lines[0])
	for i, line := range lines {
		if got := Width(line); got != wantWidth {
			t.Fatalf("第 %d 行显示宽度 %d，期望 %d：%q", i+1, got, wantWidth, line)
		}
	}
}

func TestRenderTableAlign(t *testing.T) {
	lines := render(
		[]string{"L", "C", "R"},
		[]Align{AlignLeft, AlignCenter, AlignRight},
		[][]string{{"x", "x", "x"}},
	)

	// 列宽由表头决定（各 1 列），所以只有表头行能看出对齐差异。
	if got := lines[1]; got != "| L | C | R |" {
		t.Fatalf("表头行 = %q", got)
	}

	// 数据行宽度相同、内容相同，只有对齐方式不同；用更宽的表头再验一次。
	lines = render(
		[]string{"LEFT", "CENTER", "RIGHT"},
		[]Align{AlignLeft, AlignCenter, AlignRight},
		[][]string{{"x", "x", "x"}},
	)
	// 列宽分别由表头 LEFT(4) / CENTER(6) / RIGHT(5) 决定；
	// 左对齐 x 靠左、居中 x 居中（余 5 格，左 3 右 2）、右对齐 x 靠右。
	if got := lines[3]; got != "| x    |    x   |     x |" {
		t.Fatalf("数据行 = %q", got)
	}
}

// 列数不足的行要按空单元格补齐，不能把边框挤掉。
func TestRenderTableShortRow(t *testing.T) {
	lines := render(
		[]string{"A", "B", "C"},
		[]Align{AlignLeft, AlignLeft, AlignLeft},
		[][]string{{"1"}},
	)

	if got := lines[3]; got != "| 1 |   |   |" {
		t.Fatalf("短行 = %q", got)
	}
	if w := Width(lines[3]); w != Width(lines[0]) {
		t.Fatalf("短行宽度 %d，表头分隔线宽度 %d", w, Width(lines[0]))
	}
}

func TestRenderTableNoRows(t *testing.T) {
	lines := render([]string{"A"}, []Align{AlignLeft}, nil)
	want := []string{"+---+", "| A |", "+---+"}
	if len(lines) != len(want) {
		t.Fatalf("空表应有 %d 行，实际 %d：\n%s", len(want), len(lines), strings.Join(lines, "\n"))
	}
	for i := range want {
		if lines[i] != want[i] {
			t.Fatalf("第 %d 行 = %q，期望 %q", i+1, lines[i], want[i])
		}
	}
}

// 列数多于对齐配置时，多出来的列按左对齐处理，不应 panic。
func TestRenderTableMissingAligns(t *testing.T) {
	lines := render(
		[]string{"A", "B"},
		[]Align{AlignRight},
		[][]string{{"1", "2"}},
	)
	if got := lines[3]; got != "| 1 | 2 |" {
		t.Fatalf("缺省对齐行 = %q", got)
	}
}

func TestWidthAndPadRight(t *testing.T) {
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
		if got := Width(c.in); got != c.want {
			t.Fatalf("Width(%q) = %d，期望 %d", c.in, got, c.want)
		}
	}

	if got := PadRight("域名", 6); got != "域名  " {
		t.Fatalf("PadRight 补位 = %q", got)
	}
	if got := PadRight("abcdef", 3); got != "abcdef" {
		t.Fatalf("PadRight 不应截断，实际 %q", got)
	}
}
