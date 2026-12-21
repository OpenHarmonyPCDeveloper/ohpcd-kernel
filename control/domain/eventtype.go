package domain

// EventTypeDecl：登记一个审计事件名：名字与是否只供程序使用。功能包登记自己的审计事件名时用，装配层把它交给审计包
// （control/audit 的 RegisterEventTypes）。这个类型放在这里而不是审计包里，是因为功能包的登记内容（aifeature、
// cifeature）不引用内核的业务包——与任务状态的登记（StatusDecl）相同。
type EventTypeDecl struct {
	// Name：事件名。小写字母、数字、下划线与点，以字母开头，最长 64 个字符。
	Name string
	// ProgramOnly：只供程序使用。审计包记下这一项，随登记的内容一并给出（EventDeclarations）；审计链的校验、锚定、
	// 列表不因它不同。
	ProgramOnly bool
}
