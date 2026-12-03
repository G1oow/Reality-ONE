package view

import (
	"fmt"
	"io"
	"strings"
)

// Align 是列内文本的水平对齐方式。
type Align int

const (
	AlignLeft Align = iota
	AlignCenter
	AlignRight
)

// 表格边框字符。与 go-pretty 的 StyleDefault 一致：
//
//	+-----+------+
//	| a   | b    |
//	+-----+------+
const (
	boxCorner     = "+"
	boxHorizontal = "-"
	boxVertical   = "|"
	boxPadding    = " "
)

// CellStyle 在单元格完成对齐后套用样式；row 为 -1 表示表头。
type CellStyle func(row, col int, text string) string

// RenderTable 输出一张带边框的文本表，排版与 go-pretty 的 StyleDefault
// 加 SeparateRows 的效果一致：每行之后都有一条分隔线。
//
// 对齐与列宽按显示宽度计算（CJK 与全角字符占 2 列），所以中英混排也不会错位。
// 不输出任何颜色控制序列，重定向到文件或走管道都能直接读。
func RenderTable(w io.Writer, headers []string, aligns []Align, rows [][]string) {
	RenderTableStyled(w, headers, aligns, rows, nil)
}

// RenderTableStyled 与 RenderTable 相同，但允许按单元格套用样式。
// 样式只包裹对齐后的文本，不参与列宽计算，因此加粗/颜色不会破坏对齐。
func RenderTableStyled(w io.Writer, headers []string, aligns []Align, rows [][]string, style CellStyle) {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = Width(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i >= len(widths) {
				break
			}
			if n := Width(cell); n > widths[i] {
				widths[i] = n
			}
		}
	}

	rule := separator(widths)
	writeLine := func(cells []string, row int) {
		var sb strings.Builder
		sb.WriteString(boxVertical)
		for i := range widths {
			cell := ""
			if i < len(cells) {
				cell = cells[i]
			}
			text := alignText(cell, widths[i], alignAt(aligns, i))
			if style != nil {
				text = style(row, i, text)
			}
			sb.WriteString(boxPadding)
			sb.WriteString(text)
			sb.WriteString(boxPadding)
			sb.WriteString(boxVertical)
		}
		fmt.Fprintln(w, sb.String())
	}

	fmt.Fprintln(w, rule)
	writeLine(headers, -1)
	fmt.Fprintln(w, rule)
	for i, row := range rows {
		writeLine(row, i)
		fmt.Fprintln(w, rule)
	}
}

// separator 生成 "+---+---+" 形状的分隔线。
func separator(widths []int) string {
	var sb strings.Builder
	sb.WriteString(boxCorner)
	for _, w := range widths {
		sb.WriteString(strings.Repeat(boxHorizontal, w+len(boxPadding)*2))
		sb.WriteString(boxCorner)
	}
	return sb.String()
}

func alignAt(aligns []Align, i int) Align {
	if i < len(aligns) {
		return aligns[i]
	}
	return AlignLeft
}

// alignText 按显示宽度补空格；居中时余数放在左侧，与 go-pretty 一致。
func alignText(s string, width int, a Align) string {
	pad := width - Width(s)
	if pad <= 0 {
		return s
	}
	switch a {
	case AlignRight:
		return strings.Repeat(" ", pad) + s
	case AlignCenter:
		left := pad - pad/2
		return strings.Repeat(" ", left) + s + strings.Repeat(" ", pad-left)
	default:
		return s + strings.Repeat(" ", pad)
	}
}

// Width 按终端列宽计宽：CJK 与全角字符占 2 列。
func Width(s string) int {
	w := 0
	for _, r := range s {
		w += runeWidth(r)
	}
	return w
}

// PadRight 用空格把字符串补到指定显示宽度。
func PadRight(s string, width int) string {
	if n := Width(s); n < width {
		return s + strings.Repeat(" ", width-n)
	}
	return s
}

func runeWidth(r rune) int {
	switch {
	case r < 0x20, r == 0x7f:
		return 0
	case r >= 0x1100 && r <= 0x115f,
		r >= 0x2e80 && r <= 0x303e,
		r >= 0x3041 && r <= 0x33ff,
		r >= 0x3400 && r <= 0x4dbf,
		r >= 0x4e00 && r <= 0x9fff,
		r >= 0xa000 && r <= 0xa4cf,
		r >= 0xac00 && r <= 0xd7a3,
		r >= 0xf900 && r <= 0xfaff,
		r >= 0xfe30 && r <= 0xfe6f,
		r >= 0xff00 && r <= 0xff60,
		r >= 0xffe0 && r <= 0xffe6,
		r >= 0x20000 && r <= 0x3fffd:
		return 2
	}
	return 1
}
