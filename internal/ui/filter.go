package ui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/G1oow/Reality-ONE/internal/view"
)

// editFilter 逐项询问结果表的筛选条件；每项回车保留当前值，全部问完后回显一次。
//
// 这里只改展示层的筛选，不动报告本身：导出始终写完整报告。
func (a *App) editFilter(f *view.Filter) error {
	a.screen.Clear()
	fmt.Fprint(a.out, a.headingLine("筛选"))
	fmt.Fprint(a.out, a.dim(" 回车保留当前值；只影响显示，不影响导出。\n"))
	stars, err := a.askInt(" 推荐最低星数（0-5，0 不限）", f.MinStars, 0, 5)
	if err != nil {
		return err
	}
	f.MinStars = stars

	if f.CDN, err = a.askTri(" CDN（0 不限 / 1 仅检出 / 2 仅未检出）", f.CDN); err != nil {
		return err
	}
	if f.Hot, err = a.askTri(" 热门站（0 不限 / 1 仅热门 / 2 排除热门）", f.Hot); err != nil {
		return err
	}

	days, err := a.askInt(" 证书剩余天数下限（0 不限）", f.MinCertDays, 0, 3650)
	if err != nil {
		return err
	}
	f.MinCertDays = days

	if f.Page, err = a.askPage(f.Page); err != nil {
		return err
	}

	fmt.Fprintf(a.out, " 当前筛选：%s\n", f.Describe())
	return nil
}

// askTri 读一个三态取值，回车或越界时保留当前值。
func (a *App) askTri(prompt string, cur view.Tri) (view.Tri, error) {
	ans, err := a.line(fmt.Sprintf("%s [%d]: ", prompt, int(cur)))
	if err != nil {
		return cur, err
	}
	ans = strings.TrimSpace(ans)
	if ans == "" {
		return cur, nil
	}
	n, convErr := strconv.Atoi(ans)
	if convErr != nil || n < 0 || n > 2 {
		a.warn("%q 不是 0..2 之间的整数，保留 %d。", ans, int(cur))
		return cur, nil
	}
	return view.Tri(n), nil
}

// askPage 读页面状态的筛选取值。
func (a *App) askPage(cur view.PageRule) (view.PageRule, error) {
	ans, err := a.line(fmt.Sprintf(" 页面状态（0 不限 / 1 可访问 / 2 仅 200） [%d]: ", int(cur)))
	if err != nil {
		return cur, err
	}
	ans = strings.TrimSpace(ans)
	if ans == "" {
		return cur, nil
	}
	n, convErr := strconv.Atoi(ans)
	if convErr != nil || n < 0 || n > 2 {
		a.warn("%q 不是 0..2 之间的整数，保留 %d。", ans, int(cur))
		return cur, nil
	}
	return view.PageRule(n), nil
}
