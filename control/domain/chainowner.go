package domain

// 链的归属查询的登记内容（设计文档 docs/server-split.md 第 6.5 节）。看板取事件时，哪一行属于哪个租户由登记的归属条件在
// 取事件的语句里判断；功能包的表只出现在它自己登记的条件里。类型放在这个包里，是因为功能包的登记内容（aifeature、
// cifeature）不引用内核的业务包——与审计事件名的登记（EventTypeDecl）相同。

// ChainOwnerDecl：一类审计链的归属查询：这一类的事件名，和判断一条事件属于哪个租户的归属条件。
type ChainOwnerDecl struct {
	// Kind：类别的名字，是看板推出去的事件里的 kind（task、worker、run、system）。小写字母开头，只用小写字母、数字与
	// 下划线，最长 32 个字符；各个类别之间不重复。
	Kind string
	// Rules：这一类的归属规则，每一段管一些事件名。这一类里各个事件的归属条件相同时只有一段。
	Rules []ChainOwnerRule
}

// ChainOwnerRule：一段事件名与它们共用的归属条件。
type ChainOwnerRule struct {
	// Events：事件名。都要已经登记为审计事件名；同一个事件名只能出现在一个类别的一段里。
	Events []string
	// Owner：归属条件——一段 SQL 条件，拼进看板取事件的语句：针对审计事件表的别名 e 求值，只能用参数 :tenant_id
	// （租户编号，uuid）。空串表示这些事件是全局的：哪个租户都读得到。
	//
	// 条件对审计事件表里的每一行求值（表上没有可用的索引，每一次读都要扫一遍），所以要按编号查一张表时写成
	// 「从这一行取出来的编号 IN (SELECT 编号 FROM 表 WHERE 租户 = :tenant_id)」：数据库先把子查询的结果做成散列表，
	// 再逐行比对，一次读只查那张表一遍。写成逐行相关的 EXISTS 时每一行都要查一次，审计事件多了代价差一个数量级。
	Owner string
}
