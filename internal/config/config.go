// Package config 管理面板的可调参数：配置文件、命令行覆盖、设置页写回。
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/G1oow/Reality-ONE/internal/scan"
)

// Config 是落盘的配置。时间统一以秒存储，换成人读的形式。
type Config struct {
	Version     int  `json:"version"`
	Port        int  `json:"port"`
	Concurrency int  `json:"concurrency"`
	TimeoutSec  int  `json:"timeout_sec"`
	Limit       int  `json:"limit"`
	Signals     bool `json:"signals"`
}

// Default 返回内置默认值：与 scan.Default 保持一致。
func Default() Config {
	d := scan.Default()
	return Config{
		Version:     1,
		Port:        d.Port,
		Concurrency: d.Concurrency,
		TimeoutSec:  int(d.Timeout / time.Second),
		Limit:       d.Limit,
		Signals:     d.Signals,
	}
}

// Dir 返回状态目录，必要时创建。
func Dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		home, herr := os.UserHomeDir()
		if herr != nil {
			return "", fmt.Errorf("无法确定配置目录: %w", err)
		}
		base = filepath.Join(home, ".config")
	}
	dir := filepath.Join(base, "reality-one")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("创建配置目录失败: %w", err)
	}
	return dir, nil
}

// Path 返回配置文件路径。
func Path() (string, error) {
	dir, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "config.json"), nil
}

// Load 读取配置；文件不存在时返回默认值与 nil 错误。
func Load() (Config, error) {
	cfg := Default()
	path, err := Path()
	if err != nil {
		return cfg, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, fmt.Errorf("读取配置失败: %w", err)
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Default(), fmt.Errorf("配置文件格式错误: %w", err)
	}
	return cfg.normalized(), nil
}

// Save 原子写入配置文件。
func (c Config) Save() error {
	path, err := Path()
	if err != nil {
		return err
	}
	c = c.normalized()
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(raw, '\n'), 0o644); err != nil {
		return fmt.Errorf("写入配置失败: %w", err)
	}
	return os.Rename(tmp, path)
}

// Override 是命令行覆盖项，nil 表示不改。
type Override struct {
	Port        *int
	Concurrency *int
	TimeoutSec  *int
	Limit       *int
	Signals     *bool
}

// Apply 按 flag > 配置文件 > 默认 的优先级合并。
func (c Config) Apply(o Override) Config {
	if o.Port != nil {
		c.Port = *o.Port
	}
	if o.Concurrency != nil {
		c.Concurrency = *o.Concurrency
	}
	if o.TimeoutSec != nil {
		c.TimeoutSec = *o.TimeoutSec
	}
	if o.Limit != nil {
		c.Limit = *o.Limit
	}
	if o.Signals != nil {
		c.Signals = *o.Signals
	}
	return c.normalized()
}

// Timeout 返回握手超时。
func (c Config) Timeout() time.Duration {
	return time.Duration(c.TimeoutSec) * time.Second
}

// ScanOptions 转成扫描参数。
func (c Config) ScanOptions() scan.Options {
	return scan.Options{
		Port:        c.Port,
		Concurrency: c.Concurrency,
		Timeout:     c.Timeout(),
		Limit:       c.Limit,
		Signals:     c.Signals,
	}
}

func (c Config) normalized() Config {
	d := Default()
	if c.Version == 0 {
		c.Version = d.Version
	}
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = d.Port
	}
	if c.Concurrency <= 0 {
		c.Concurrency = d.Concurrency
	}
	if c.Concurrency > 256 {
		c.Concurrency = 256
	}
	if c.TimeoutSec <= 0 {
		c.TimeoutSec = d.TimeoutSec
	}
	// 上限夹在 [1, 65536]，避免误填导致全内存展开
	if c.Limit <= 0 {
		c.Limit = d.Limit
	}
	if c.Limit > 65536 {
		c.Limit = 65536
	}
	return c
}
