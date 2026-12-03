package ui

import (
	"bytes"
	"testing"
)

func TestScreenSequencesOnlyWhenInteractive(t *testing.T) {
	var buf bytes.Buffer
	s := &screen{w: &buf, interactive: true}

	s.Enter()
	s.Enter() // 重复 Enter 不应重复写序列
	s.Clear()
	s.Leave()
	s.Leave() // 重复 Leave 不应重复写序列

	want := altScreenEnter + clearScreenSeq + altScreenLeave
	if got := buf.String(); got != want {
		t.Fatalf("终端序列 = %q，期望 %q", got, want)
	}
}

func TestScreenInactiveIsNoop(t *testing.T) {
	var buf bytes.Buffer
	s := newScreen(&buf)

	s.Enter()
	s.Clear()
	s.Leave()

	if got := buf.String(); got != "" {
		t.Fatalf("非交互输出不应有控制序列，实际 %q", got)
	}
}
