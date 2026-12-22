package scheduler

// 功能包登记的周期工作（设计文档 docs/server-split.md 第 6.2 节），三种：
//   - 随巡检、在同一件事务里做（TickHook）：每轮巡检的事务内，排在内核自己的步骤之后，各包在各自的保存点里；
//     出错只回滚到保存点、记日志，这一轮里其余的照常。
//   - 巡检之后、自己开事务做（AfterTickHook）：每轮巡检的事务提交之后，各开一个事务；出错只记日志，下一轮再来。
//   - 自己的循环（FeatureLoop）：独立的协程，功能包自带周期；出错只记日志，按周期重来。
//
// 内核为前两种提供事务。功能包的钩子要能重复执行，功能包之间的先后次序不保证（按登记的先后执行）。
// 一个名字在一组登记里只能出现一次。随巡检做的周期工作的名字同时是这一轮统计里的键名，所以名字要是小写的标识符。

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
)

// TickHook：随巡检、在同一件事务里做的周期工作。
type TickHook struct {
	// Name：名字，小写的标识符（字母、数字、下划线）。它同时是这一轮统计里的键名。
	Name string

	// Run：做一轮。tx 是这一轮巡检的事务里属于这个钩子的保存点；返回值原样记进这一轮的统计。这一轮做成了、
	// 但有一部分没有做到时返回 HookResult（见 tick_health.go）：值照常记进统计，没有做到的部分记进健康状态。
	Run func(ctx context.Context, tx pgx.Tx) (any, error)
}

// HookStat：一个随巡检做的周期工作在这一轮的结果。
type HookStat struct {
	Name  string
	Value any
}

// AfterTickHook：巡检之后、自己开事务做的周期工作。
type AfterTickHook struct {
	// Name：名字，小写的标识符。
	Name string

	// Run：做一轮。tx 是为这一轮新开的事务。
	Run func(ctx context.Context, tx pgx.Tx) error
}

// FeatureLoop：功能包自己的循环。
type FeatureLoop struct {
	// Name：名字，小写的标识符。
	Name string

	// Run：循环本身，到 ctx 取消才返回（返回 nil）。每一轮出错怎么处理由功能包自己定——记日志、按周期重来；
	// 固定间隔的循环可以用 Every。它返回了错误，内核只记一次日志，这个循环不会再起。
	Run func(ctx context.Context) error
}

// RunFeatureLoops：起功能包登记的循环（FeatureLoops），每个一个协程；等到 ctx 取消、它们都退出之后返回 nil。
// 没有登记时立即返回。
func (l *Loops) RunFeatureLoops(ctx context.Context) error {
	var wg sync.WaitGroup
	for _, loop := range l.FeatureLoops {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := loop.Run(ctx); err != nil && ctx.Err() == nil {
				slog.Error("control-plane feature loop stopped", "loop", loop.Name, "err", err)
			}
		}()
	}
	wg.Wait()
	return nil
}

// Every：按固定的间隔一轮一轮地做的功能包循环（不想自己写循环的功能包用它）。进来先看 ctx，没有取消就做第一轮，
// 之后每轮做完等 interval 再做下一轮。step 返回错误只记日志（日志里带 name），下一轮再来；ctx 取消后循环结束。
func Every(interval time.Duration, name string, step func(ctx context.Context) error) FeatureLoop {
	return FeatureLoop{Name: name, Run: func(ctx context.Context) error {
		for {
			if ctx.Err() != nil {
				return nil
			}
			if err := step(ctx); err != nil && ctx.Err() == nil {
				slog.Error("control-plane loop round failed", "loop", name, "err", err)
			}
			timer := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
		}
	}}
}

// CheckWorkNames：三种周期工作的名字都要是合规的标识符，要做的函数要有，并且互不重名。装配层登记功能包时对一个
// 功能包核对一次，Loops.Validate 对接在一起的全部周期工作再核对一次。没有问题时返回空串。
func CheckWorkNames(tick []TickHook, after []AfterTickHook, loops []FeatureLoop) string {
	seen := make(map[string]bool, len(tick)+len(after)+len(loops))
	check := func(kind, name string) string {
		if problem := nameProblem(name); problem != "" {
			return kind + "的名字" + problem
		}
		if seen[name] {
			return "周期工作 " + name + " 登记了两次"
		}
		seen[name] = true
		return ""
	}
	for _, h := range tick {
		if p := check("随巡检做的周期工作", h.Name); p != "" {
			return p
		}
		if h.Run == nil {
			return "随巡检做的周期工作 " + h.Name + " 没有给要做的函数"
		}
	}
	for _, h := range after {
		if p := check("巡检之后做的周期工作", h.Name); p != "" {
			return p
		}
		if h.Run == nil {
			return "巡检之后做的周期工作 " + h.Name + " 没有给要做的函数"
		}
	}
	for _, loop := range loops {
		if p := check("功能包的循环", loop.Name); p != "" {
			return p
		}
		if loop.Run == nil {
			return "功能包的循环 " + loop.Name + " 没有给要做的函数"
		}
	}
	return ""
}

// nameProblem：名字不是小写的标识符时说明原因。随巡检做的周期工作的名字会写进每一轮的统计里。
func nameProblem(name string) string {
	if name == "" {
		return "是空的"
	}
	for i, r := range name {
		lower := r >= 'a' && r <= 'z'
		if lower || (i > 0 && (r >= '0' && r <= '9' || r == '_')) {
			continue
		}
		return " " + name + " 不是小写的标识符（字母开头，只用小写字母、数字、下划线）"
	}
	return ""
}
