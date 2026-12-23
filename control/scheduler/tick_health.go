package scheduler

// 随巡检做的周期工作（TickHook）的健康状态：每一项从上一次完全成功以后算起，连续没有完全成功的轮数（出错的、
// 部分没做到的分开记）、最近一次出错归成的类别、最近一次没有做到的部分、上一次完全成功的时刻。只记在内存里，进程
// 重启以后从头数。这一项出错不让服务变成不就绪——存活、就绪两个检查不变；管理员经状态接口读
// （接口层 GET /v1/tick-health，见 control/api/handlers_tick_health.go）。「巡检之后做的周期工作」不记。
//
// 一轮怎么记（noteRound），对每一项随巡检做的周期工作：
//   - 这一轮的事务提交了，这一项没有出错、也没有说明没做到的部分：完全成功——这几个数都清零，记下这一轮的时刻；
//   - 提交了，这一项出错（已经回滚到它的保存点）：出错的轮数加一，记下出错的类别；
//   - 提交了，这一项说明了一部分没有做到（HookResult）：部分没做到的轮数加一，记下是哪一部分；
//   - 这一轮的事务没有提交（内核自己的某一步出错，或者提交本身失败）：每一项都按出错的轮记，类别取这一轮出错的
//     类别——这一项做过的工作也回滚了。
//
// 连续没有完全成功的轮数是出错的与部分没做到的之和；一轮完全成功以后这几个数都清零。进程要停了（ctx 已取消）的
// 那一轮不记。

import (
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// 出错的类别。只归类，不带出错的原文。「数据库」是数据库这一侧的出错：连不上、数据库拒绝、事务已经关闭、提交时
// 回滚；其余的都算「其它」——功能包自己的逻辑出了错、它调用的外部服务出错等。周期工作做成了、只是一部分没有做到
// （例如预算巡检做了，金额没有从模型网关刷新到）不是出错：周期工作用 HookResult 说明，按「部分没做到」记。
const (
	ErrorClassDatabase = "database"
	ErrorClassOther    = "other"
)

// DefaultTickHealthRounds：连续没有完全成功的轮数到了这个数就算达到了显示的门槛（配置项 tick_health_rounds 没设时用它；
// 按缺省的 45 秒一轮约 2 分 15 秒）。
const DefaultTickHealthRounds = 3

// ErrorClassOf：把一次出错归到上面两类里；err 为空时返回空串。只认数据库驱动自己的出错，不按「是不是网络出错」猜：
// 功能包调用的外部服务连不上也是网络出错，那属于「其它」。连接在执行语句的半路断了的这一次也归「其它」——它与
// 别的网络出错分不开；数据库真的断了，下一轮连不上时归到「数据库」。
func ErrorClassOf(err error) string {
	if err == nil {
		return ""
	}
	var (
		pgErr    *pgconn.PgError
		connErr  *pgconn.ConnectError
		parseErr *pgconn.ParseConfigError
	)
	switch {
	case errors.As(err, &pgErr), errors.As(err, &connErr), errors.As(err, &parseErr),
		errors.Is(err, pgconn.ErrConnClosed), errors.Is(err, pgx.ErrTxClosed), errors.Is(err, pgx.ErrTxCommitRollback):
		return ErrorClassDatabase
	}
	return ErrorClassOther
}

// HookResult：随巡检做的周期工作在结果里说明哪一部分没有做到。钩子的 Run 平时直接返回记进统计的值；这一轮做成了、
// 但有一部分没有做到时（例如预算巡检做了，金额却因为没有连上模型网关而没有刷新到）返回 HookResult（值或指针）：
// Value 照常记进这一轮的统计，MissingPart 是没有做到的那一部分——功能包自己起的名字，给管理员看的，不写错误原文。
// 返回了它，这一项的这一轮按「部分没做到」记；MissingPart 为空时按完全成功算。
type HookResult struct {
	Value       any
	MissingPart string
}

// hookValue：把钩子的返回值拆成记进统计的值与说明了的没做到的部分。
func hookValue(v any) (value any, missing string) {
	switch r := v.(type) {
	case HookResult:
		return r.Value, r.MissingPart
	case *HookResult:
		if r == nil {
			return nil, ""
		}
		return r.Value, r.MissingPart
	}
	return v, ""
}

// HookHealth：一项随巡检做的周期工作的健康状态。
type HookHealth struct {
	Name string
	// NotSuccessful：从上一次完全成功以后算起，连续没有完全成功的轮数（Errors 与 Partial 之和）。
	NotSuccessful int
	// Errors / Partial：其中出错的轮数、其中部分没做到的轮数。
	Errors  int
	Partial int
	// ErrorClass：最近一次出错归成的类别（ErrorClassDatabase / ErrorClassOther）；没有出过错时为空。
	ErrorClass string
	// MissingPart：最近一次说明的没有做到的部分；没有说明过时为空。
	MissingPart string
	// LastSuccess：上一次完全成功的时刻（应用时钟）；进程启动以来还没有成功过时为 nil。
	LastSuccess *time.Time
	// Reached：连续没有完全成功的轮数达到了门槛。
	Reached bool
}

// TickHealth：周期循环的健康状态——每一项随巡检做的周期工作一行，按登记的先后。
type TickHealth struct {
	// Threshold：门槛（settings.tick_health_rounds；没有接线时是缺省值）。
	Threshold int
	// StartedAt：进程的启动时刻。只记在内存里，进程重启以后从头数，所以带上它。
	StartedAt time.Time
	Hooks     []HookHealth
}

// Dict：状态接口给出的对象（键序即写出来的次序）——门槛、进程的启动时刻、每一项一行。没有做到的部分、出错的类别、
// 上一次成功的时刻没有时是 null（不是空串）；没有登记随巡检做的周期工作时行是空数组。
func (h TickHealth) Dict() *py.OD {
	rows := make([]any, 0, len(h.Hooks))
	for _, r := range h.Hooks {
		rows = append(rows, py.NewOD(
			"name", r.Name,
			"not_successful", r.NotSuccessful,
			"errors", r.Errors,
			"partial", r.Partial,
			"error_class", nilText(r.ErrorClass),
			"missing_part", nilText(r.MissingPart),
			"last_success", nilTime(r.LastSuccess),
			"reached", r.Reached,
		))
	}
	return py.NewOD("threshold", h.Threshold, "started_at", isoformat(h.StartedAt.UTC()), "hooks", rows)
}

func nilText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nilTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return isoformat(t.UTC())
}

// hookOutcome：一项随巡检做的周期工作在这一轮的情形（Tick 在事务里收集，事务结束以后交给 noteRound）。
type hookOutcome struct {
	errored bool
	class   string // 出错时的类别
	missing string // 说明了的没做到的部分
}

// hookHealthState：一项随巡检做的周期工作从上一次完全成功以后算起的几个数（见文件头）。
type hookHealthState struct {
	notSuccessful int
	errors        int
	partial       int
	errorClass    string
	missingPart   string
	lastSuccess   *time.Time
}

func (s *hookHealthState) errored(class string) {
	s.notSuccessful++
	s.errors++
	s.errorClass = class
}

func (s *hookHealthState) notDone(part string) {
	s.notSuccessful++
	s.partial++
	s.missingPart = part
}

func (s *hookHealthState) succeeded(at time.Time) {
	s.notSuccessful, s.errors, s.partial = 0, 0, 0
	s.errorClass, s.missingPart = "", ""
	s.lastSuccess = &at
}

// TickHealth：各项随巡检做的周期工作现在的健康状态。周期循环没有开（装配时得到的是 nil）时没有随巡检做的周期工作
// 在跑，行是空的；门槛按缺省值给。
func (l *Loops) TickHealth() TickHealth {
	threshold := DefaultTickHealthRounds
	if l != nil && l.TickHealthRounds > 0 {
		threshold = l.TickHealthRounds
	}
	out := TickHealth{Threshold: threshold, StartedAt: processStart}
	if l == nil {
		return out
	}
	l.healthMu.Lock()
	defer l.healthMu.Unlock()
	out.Hooks = make([]HookHealth, 0, len(l.TickHooks))
	for _, h := range l.TickHooks {
		row := HookHealth{Name: h.Name}
		if s := l.health[h.Name]; s != nil {
			row.NotSuccessful, row.Errors, row.Partial = s.notSuccessful, s.errors, s.partial
			row.ErrorClass, row.MissingPart, row.LastSuccess = s.errorClass, s.missingPart, s.lastSuccess
			row.Reached = s.notSuccessful >= threshold
		}
		out.Hooks = append(out.Hooks, row)
	}
	return out
}

// noteRound：一轮结束以后按文件头的规矩记各项的情形。roundErr 不为空时这一轮的事务没有提交，outcomes 不看。
func (l *Loops) noteRound(outcomes []hookOutcome, roundErr error) {
	if len(l.TickHooks) == 0 {
		return
	}
	class := ""
	if roundErr != nil {
		class = ErrorClassOf(roundErr)
	}
	at := l.now()
	l.healthMu.Lock()
	defer l.healthMu.Unlock()
	if l.health == nil {
		l.health = make(map[string]*hookHealthState, len(l.TickHooks))
	}
	for i, h := range l.TickHooks {
		s := l.health[h.Name]
		if s == nil {
			s = &hookHealthState{}
			l.health[h.Name] = s
		}
		switch {
		case roundErr != nil:
			s.errored(class)
		case i < len(outcomes) && outcomes[i].errored:
			s.errored(outcomes[i].class)
		case i < len(outcomes) && outcomes[i].missing != "":
			s.notDone(outcomes[i].missing)
		default:
			s.succeeded(at)
		}
	}
}
