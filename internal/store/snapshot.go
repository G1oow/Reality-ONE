// Package store 负责把最近一次扫描结果落盘成快照，供下次启动恢复。
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/G1oow/Reality-ONE/internal/config"
	"github.com/G1oow/Reality-ONE/internal/model"
)

const fileName = "last-run.json"

// Path 返回快照文件路径。
func Path() (string, error) {
	dir, err := config.Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, fileName), nil
}

// Save 原子上写快照。
func Save(r *model.Report) error {
	if r == nil {
		return errors.New("报告为空")
	}
	path, err := Path()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("序列化快照失败: %w", err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return fmt.Errorf("写入快照失败: %w", err)
	}
	return os.Rename(tmp, path)
}

// Load 读取快照；不存在时返回 os.ErrNotExist。
func Load() (*model.Report, error) {
	path, err := Path()
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r model.Report
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("快照格式错误: %w", err)
	}
	return &r, nil
}

// Summary 只取快照的元信息，用于启动提示。
type Summary struct {
	Kind     string
	Started  time.Time
	Count    int
	Passed   int
	Path     string
	FileSize int64
}

// Peek 读取快照元信息；没有快照时返回 os.ErrNotExist。
func Peek() (Summary, error) {
	path, err := Path()
	if err != nil {
		return Summary{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return Summary{}, err
	}
	r, err := Load()
	if err != nil {
		return Summary{}, err
	}
	s := Summary{Kind: r.Kind, Started: r.Started, Count: len(r.Verdicts), Path: path, FileSize: info.Size()}
	for _, v := range r.Verdicts {
		if v.Pass {
			s.Passed++
		}
	}
	return s, nil
}

// Remove 删除快照。
func Remove() error {
	path, err := Path()
	if err != nil {
		return err
	}
	err = os.Remove(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
