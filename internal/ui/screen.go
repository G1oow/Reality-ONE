package ui

import (
	"fmt"
	"io"
	"os"
	"strings"
)

// 终端控制序列：进入/离开备用屏幕，以及清屏并把光标移到左上角。
//
// 只在交互终端启用；管道、重定向和 bytes.Buffer 都不输出这些序列，
// 保证测试与脚本输出仍然是纯文本。
const (
	altScreenEnter = "\x1b[?1049h"
	altScreenLeave = "\x1b[?1049l"
	clearScreenSeq = "\x1b[2J\x1b[H"
)

// screen 负责全屏页面切换。每个页面开始前 Clear，旧页面不会留在屏幕上，
// 退出面板后 Leave 把终端恢复成进入前的样子。
type screen struct {
	w           io.Writer
	interactive bool
	entered     bool
}

func newScreen(w io.Writer) *screen {
	return &screen{w: w, interactive: isTerminalWriter(w)}
}

// isTerminalWriter 判断输出是不是交互终端；TERM=dumb 时按普通文本处理。
func isTerminalWriter(w io.Writer) bool {
	if strings.EqualFold(os.Getenv("TERM"), "dumb") {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

func (s *screen) Enter() {
	if s == nil || !s.interactive || s.entered {
		return
	}
	fmt.Fprint(s.w, altScreenEnter)
	s.entered = true
}

func (s *screen) Leave() {
	if s == nil || !s.interactive || !s.entered {
		return
	}
	fmt.Fprint(s.w, altScreenLeave)
	s.entered = false
}

func (s *screen) Clear() {
	if s == nil || !s.interactive {
		return
	}
	fmt.Fprint(s.w, clearScreenSeq)
}
