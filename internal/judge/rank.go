package judge

import "github.com/G1oow/Reality-ONE/internal/model"

// 推荐度分档线。分数越低越好，只由软信号决定。
const (
	gradeABound = 20
	gradeBBound = 50
	gradeCBound = 90
)

// ScoreOf 把软信号折算成分数（越低越好）。
func ScoreOf(signals []model.Signal) int {
	total := 0
	for _, s := range signals {
		total += s.Penalty
	}
	return total
}

// GradeOf 把分数折算成等级；未通过硬门槛的对象没有推荐度。
func GradeOf(score int, pass bool) string {
	if !pass {
		return "-"
	}
	switch {
	case score <= gradeABound:
		return "A"
	case score <= gradeBBound:
		return "B"
	case score <= gradeCBound:
		return "C"
	default:
		return "D"
	}
}

// Stars 把推荐度映射成星数，只用于展示：A=5、B=4、C=3、D=2，未通过为 0。
// 它不参与判定，也不改变分数与等级口径。
func Stars(grade string) int {
	switch grade {
	case "A":
		return 5
	case "B":
		return 4
	case "C":
		return 3
	case "D":
		return 2
	default:
		return 0
	}
}
