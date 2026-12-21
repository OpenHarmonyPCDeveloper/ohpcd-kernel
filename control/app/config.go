package app

// 装配的第一步：读配置（设计文档 docs/server-split.md 第 7.2 节）。

import (
	"errors"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control"
)

// LoadSettings：读内核的配置，再让这个构建里的各个功能包校验自己的配置（各归各读：功能包在服务对象为空时的登记里
// 给出 CheckConfig）。两边的错误合在一起报（*control.ConfigError，每个问题一行，不带任何值），不等到连库之后才报功能包的。
// 功能包没有给出 CheckConfig 的跳过；登记函数自己出错时原样返回。
// 入口（control 子命令及其 --check）用它；不连库的命令（export-routes）不读配置，不经过这里。
func LoadSettings(features ...FeatureFunc) (*control.Settings, error) {
	settings, err := control.LoadSettings()
	var errs []string
	if err != nil {
		errs = append(errs, configProblems(err)...)
	}
	for _, build := range features {
		f, err := build(nil)
		if err != nil {
			return nil, err
		}
		if f.CheckConfig == nil {
			continue
		}
		if err := f.CheckConfig(); err != nil {
			errs = append(errs, configProblems(err)...)
		}
	}
	if len(errs) > 0 {
		return nil, &control.ConfigError{Errors: errs}
	}
	return settings, nil
}

// configProblems：一次配置校验的错误拆成一行一个问题。*control.ConfigError 本来就是一行一个问题；别的错误（比如 .env 文件
// 读不了）整个算一条。
func configProblems(err error) []string {
	var cfgErr *control.ConfigError
	if errors.As(err, &cfgErr) {
		return cfgErr.Errors
	}
	return []string{err.Error()}
}
