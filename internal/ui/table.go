package ui

import (
	"io"

	"github.com/G1oow/Reality-ONE/internal/view"
)

// renderTable 输出带边框的结果表；排版口径集中在 internal/view，面板与 CLI 共用。
func renderTable(w io.Writer, headers []string, rows [][]string) {
	view.RenderTable(w, headers, poolAligns, rows)
}

// poolAligns 是结果表的列对齐，逐项照 RealityChecker 的列配置：域名左对齐、
// 其余居中，但「推荐」也是左对齐（星级靠左，后面留白）。
var poolAligns = []view.Align{
	view.AlignCenter, // 序号
	view.AlignCenter, // 判定
	view.AlignLeft,   // 域名
	view.AlignLeft,   // IP
	view.AlignCenter, // 握手时间
	view.AlignCenter, // 证书时间
	view.AlignCenter, // CDN
	view.AlignCenter, // 热门
	view.AlignLeft,   // 推荐
	view.AlignCenter, // 页面状态
}

// padRight 用空格把字符串补到指定显示宽度。
func padRight(s string, width int) string { return view.PadRight(s, width) }

// displayWidth 按终端列宽计宽：CJK 与全角字符占 2 列。
func displayWidth(s string) int { return view.Width(s) }
