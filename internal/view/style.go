package view

const (
	ansiReset  = "\x1b[0m"
	ansiBold   = "\x1b[1m"
	ansiDim    = "\x1b[2m"
	ansiRed    = "\x1b[31m"
	ansiGreen  = "\x1b[32m"
	ansiYellow = "\x1b[33m"
	ansiBlue   = "\x1b[34m"
	ansiCyan   = "\x1b[36m"
)

func paint(enabled bool, code, s string) string {
	if !enabled || s == "" {
		return s
	}
	return code + s + ansiReset
}

func bold(enabled bool, s string) string   { return paint(enabled, ansiBold, s) }
func dim(enabled bool, s string) string    { return paint(enabled, ansiDim, s) }
func green(enabled bool, s string) string  { return paint(enabled, ansiGreen, s) }
func yellow(enabled bool, s string) string { return paint(enabled, ansiYellow, s) }
func red(enabled bool, s string) string    { return paint(enabled, ansiRed, s) }
func cyan(enabled bool, s string) string   { return paint(enabled, ansiCyan, s) }
func blue(enabled bool, s string) string   { return paint(enabled, ansiBlue, s) }
