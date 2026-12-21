package py

// InternalError：没预料的错（Python 那边是没被 except 的异常：JSON 嵌套过深、不是 UTF-8、int 溢出……）。
// Kind 是原始异常的类名（Python 是 type(exc).__name__），Msg 是异常文本。
type InternalError struct {
	Kind string
	Msg  string
}

func (e *InternalError) Error() string { return e.Msg }

// ValueError：Python 的 ValueError（int() 的文本不合法、NaN 转 int……）。接入层手动触发的参数校验也用这一类。
type ValueError struct{ Msg string }

func (e *ValueError) Error() string { return e.Msg }
