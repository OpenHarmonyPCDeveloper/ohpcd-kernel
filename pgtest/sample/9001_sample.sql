-- 内核的测试模拟「一个功能包」时用的样例表。不是任何功能包的表：名字都带 xtest_ 前缀，只给内核的连库测试用
-- （比如给认领的附加条件一个可以联的表）。功能包自己的表由各自的迁移建，内核的测试库里没有。
CREATE TABLE IF NOT EXISTS xtest_task_trees (
	tree_id      uuid PRIMARY KEY,
	tenant_id    uuid NOT NULL REFERENCES tenants (tenant_id) ON DELETE CASCADE,
	root_task_id uuid NOT NULL,
	status       text NOT NULL DEFAULT 'open'
);

CREATE TABLE IF NOT EXISTS xtest_task_ext (
	task_id uuid PRIMARY KEY REFERENCES tasks (task_id) ON DELETE CASCADE,
	tree_id uuid REFERENCES xtest_task_trees (tree_id) ON DELETE CASCADE,
	depth   integer NOT NULL DEFAULT 0
);
