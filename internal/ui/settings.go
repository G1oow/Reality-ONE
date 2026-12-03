package ui

import (
	"fmt"
	"strings"
)

// showSettings 逐项问参数，回车保留当前值，最后确认保存。
func (a *App) showSettings() error {
	a.screen.Clear()
	fmt.Fprint(a.out, a.headingLine("设置"))
	fmt.Fprint(a.out, a.dim(" 回车保留当前值。\n"))
	next := a.cfg
	var err error
	if next.Port, err = a.askInt(" 端口", next.Port, 1, 65535); err != nil {
		return err
	}
	if next.Concurrency, err = a.askInt(" 并发", next.Concurrency, 1, 256); err != nil {
		return err
	}
	if next.TimeoutSec, err = a.askInt(" 超时(秒)", next.TimeoutSec, 1, 600); err != nil {
		return err
	}
	if next.Limit, err = a.askInt(" 上限(单元)", next.Limit, 1, 65536); err != nil {
		return err
	}
	if next.Signals, err = a.confirm(" 采集软信号", next.Signals); err != nil {
		return err
	}

	save, err := a.confirm(" 保存？", true)
	if err != nil {
		return err
	}
	if save {
		if saveErr := a.saveCfg(next); saveErr != nil {
			a.warn("保存失败：%v", saveErr)
		} else {
			a.cfg = next
			if path, pathErr := a.cfgPath(); pathErr == nil && path != "" {
				fmt.Fprintf(a.out, " 已保存到 %s\n", path)
			} else {
				fmt.Fprint(a.out, " 已保存。\n")
			}
		}
	} else {
		fmt.Fprint(a.out, " 未保存，本次仍用原参数。\n")
	}

	ans, err := a.line(" c) 清除上次快照   q) 返回: ")
	if err != nil {
		return err
	}
	if strings.ToLower(strings.TrimSpace(ans)) != "c" {
		return nil
	}
	if dropErr := a.dropSnap(); dropErr != nil {
		a.warn("清除失败：%v", dropErr)
		return nil
	}
	fmt.Fprint(a.out, " 已清除上次结果快照。\n")
	return nil
}
