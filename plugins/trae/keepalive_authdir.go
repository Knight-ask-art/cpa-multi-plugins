package main

// keepalive_authdir.go — v0.12.81: 保活线程如何拿到 AuthDir。
//
// 背景：宿主只在带 HostConfigSummary 的 RPC（auth.parse / auth.refresh /
// 登录）里给出 Host.AuthDir，宿主刚重启、还没人请求时它是空的 —— 而这正是
// 保活最需要工作的时刻。曾经试过在保活 goroutine 里调 host.auth.list，
// 实测会卡死（host 回调不是任意线程可重入的），所以这里只做本地发现：
// 读 CPA 进程当前工作目录下的 config.yaml 的 oauth.auth-dir。
// 读到后与宿主视图一致（宿主之后给出的值仍会覆盖它）。

import (
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// authDirFromConfigFile 从 ./config.yaml（或 ./config.yml）读 oauth.auth-dir。
// 读不到/解析失败/没有该键都返回 ""。
func authDirFromConfigFile() string {
	for _, name := range []string{"config.yaml", "config.yml"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		var doc struct {
			OAuth struct {
				AuthDir string `yaml:"auth-dir"`
			} `yaml:"oauth"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			continue
		}
		dir := strings.TrimSpace(doc.OAuth.AuthDir)
		if dir == "" {
			continue
		}
		if dir == "~" {
			if home, err := os.UserHomeDir(); err == nil {
				return home
			}
		}
		if strings.HasPrefix(dir, "~/") || strings.HasPrefix(dir, `~\`) {
			if home, err := os.UserHomeDir(); err == nil {
				return filepath.Join(home, dir[2:])
			}
		}
		if abs, err := filepath.Abs(dir); err == nil {
			return abs
		}
		return dir
	}
	return ""
}
