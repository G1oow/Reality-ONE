package ui

const (
	uiReset    = "\x1b[0m"
	uiDim      = "\x1b[2m"
	uiCyan     = "\x1b[36m"
	uiGreen    = "\x1b[32m"
	uiYellow   = "\x1b[33m"
	uiBoldCyan = "\x1b[1;36m"
)

// paint 只在交互终端加 ANSI 样式；管道、重定向和测试保持纯文本。
func (a *App) paint(code, s string) string {
	if a.screen == nil || !a.screen.interactive || s == "" {
		return s
	}
	return code + s + uiReset
}

func (a *App) title(s string) string  { return a.paint(uiBoldCyan, s) }
func (a *App) accent(s string) string { return a.paint(uiCyan, s) }
func (a *App) good(s string) string   { return a.paint(uiGreen, s) }
func (a *App) warnTip(s string) string {
	return a.paint(uiYellow, s)
}
func (a *App) dim(s string) string { return a.paint(uiDim, s) }

func (a *App) headingLine(text string) string {
	return "\n" + a.title("== "+text+" ==") + "\n"
}
