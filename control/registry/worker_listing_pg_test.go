package registry

// R5：工位列表 / 单个工位（规格书 §7 的 Worker 形状）。
// 移植自原实现的 TestWorkerListing 用例。
// Python 的 registry.list_workers(s) 不带参数 = alive_within 取缺省 lease.WORKER_DEAD_AFTER；Go 的
// aliveWithin 是必填的位置参数，这里每次都显式传 lease.WorkerDeadAfter。

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/lease"
	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/py"
)

// workerIDs：[w["worker_id"] for w in listed]。
func workerIDs(listed []Worker) []string {
	out := make([]string, len(listed))
	for i, w := range listed {
		out[i] = w.WorkerID
	}
	return out
}

// firstWorker：Python 的 listed[0]——列表为空时 Python 抛 IndexError，这里同样算失败。
func firstWorker(t *testing.T, listed []Worker) Worker {
	t.Helper()
	if len(listed) == 0 {
		t.Fatal("工位列表是空的，取不了第 0 项")
	}
	return listed[0]
}

// Python：TestWorkerListing::test_list_and_get_shapes_match_spec（982）
func TestWorkerListingListAndGetShapesMatchSpec(t *testing.T) {
	d := newDB(t)
	var tid string
	var a, b *RegisteredWorker
	var listed []Worker
	var got *Worker
	d.tx(func(tx pgx.Tx) {
		tid = seedTenant(d, tx)
		ticket := newTicket(d, tx, tid, 2, 0)
		a = mustRegister(d, tx, ticket.Secret, "a")
		b = mustRegister(d, tx, ticket.Secret, "b", "isolation_level", "degraded")
		var err error
		listed, err = d.svc.ListWorkers(d.ctx, tx, nil, lease.WorkerDeadAfter)
		expectNoFault(t, err)
		got, err = d.svc.GetWorker(d.ctx, tx, a.WorkerID)
		expectNoFault(t, err)
	})
	// isinstance(listed, list)：Go 由签名保证；len(listed) == 2
	if len(listed) != 2 {
		t.Fatalf("工位列表有 %d 项，应为 2", len(listed))
	}
	// by_id = {w["worker_id"]: w for w in listed}
	var ids []string
	byID := map[string]Worker{}
	for _, w := range listed {
		ids = append(ids, w.WorkerID)
		byID[w.WorkerID] = w
	}
	// assert set(by_id) == {a.worker_id, b.worker_id}
	if !sameSet(ids, []string{a.WorkerID, b.WorkerID}) {
		t.Fatalf("列表里的 worker_id 是 %v，应为 %s 与 %s", ids, a.WorkerID, b.WorkerID)
	}
	// assert by_id[a.worker_id] == got
	if listedText, gotText := workerJSON(t, byID[a.WorkerID]), workerJSON(t, *got); listedText != gotText {
		t.Fatalf("列表里的 %s 与 get_worker 的结果不一致：\n列表：%s\n单个：%s", a.WorkerID, listedText, gotText)
	}
	// for w in (*listed, got)
	for _, w := range append(slices.Clone(listed), *got) {
		obj := jsonObject(t, workerJSON(t, w))
		// assert set(w) == WORKER_KEYS, "规格书 §7 的 Worker 形状"
		if !slices.Equal(obj.Keys, workerKeys) {
			t.Fatalf("%s 的键是 %v，应为规格书 §7 的 Worker 形状 %v", w.WorkerID, obj.Keys, workerKeys)
		}
		// assert ISO_RE.fullmatch(w["last_heartbeat_at"]) and ISO_RE.fullmatch(w["registered_at"])
		for _, key := range []string{"last_heartbeat_at", "registered_at"} {
			if text := fieldText(t, obj, key); !isoRe.MatchString(text) {
				t.Fatalf("%s 的 %s = %q，不是 ISO8601 UTC、Z 结尾的写法", w.WorkerID, key, text)
			}
		}
		// assert isinstance(w["online"], bool) and isinstance(w["available"], bool)
		if pyKind(field(t, obj, "online")) != "bool" || pyKind(field(t, obj, "available")) != "bool" {
			t.Fatalf("%s 的 online / available 应是布尔：%v / %v",
				w.WorkerID, field(t, obj, "online"), field(t, obj, "available"))
		}
		// assert isinstance(w["capabilities"], list) and isinstance(w["running_tasks"], int)
		if pyKind(field(t, obj, "capabilities")) != "list" || pyKind(field(t, obj, "running_tasks")) != "int" {
			t.Fatalf("%s 的 capabilities / running_tasks 应是数组 / 整数：%v / %v",
				w.WorkerID, field(t, obj, "capabilities"), field(t, obj, "running_tasks"))
		}
		// 工位组：票据没指定组，两个工位都进了租户的默认组
		group, ok := field(t, obj, "worker_group").(*py.OD)
		if !ok || !sameSet(group.Keys, []string{"group_id", "name"}) {
			t.Fatalf("%s 的 worker_group 应只有 group_id 与 name 两项：%v", w.WorkerID, field(t, obj, "worker_group"))
		}
		if name, _ := group.Get("name"); name != "Default" {
			t.Fatalf("%s 所在的组叫 %v，应为默认组 Default", w.WorkerID, name)
		}
	}
	gotObj := jsonObject(t, workerJSON(t, *got))
	// assert (got["hostname"], got["os"], got["version"], got["isolation_level"]) == (
	//     "a", "linux", "runner-protocol/1.0", "strong")
	var gotFields [4]string
	for i, key := range []string{"hostname", "os", "version", "isolation_level"} {
		gotFields[i] = fieldText(t, gotObj, key)
	}
	if want := [4]string{"a", "linux", "runner-protocol/1.0", "strong"}; gotFields != want {
		t.Fatalf("get_worker 的 hostname / os / version / isolation_level 是 %v，应为 %v", gotFields, want)
	}
	// assert by_id[b.worker_id]["isolation_level"] == "degraded"
	if level := fieldText(t, jsonObject(t, workerJSON(t, byID[b.WorkerID])), "isolation_level"); level != "degraded" {
		t.Fatalf("列表里 %s 的 isolation_level 是 %q，应为 degraded", b.WorkerID, level)
	}
	// assert got["tenant_id"] == tid and got["online"] is True
	if tenant := fieldText(t, gotObj, "tenant_id"); tenant != tid || field(t, gotObj, "online") != true {
		t.Fatalf("get_worker 的 tenant_id / online 是 %s / %v，应为 %s / true", tenant, field(t, gotObj, "online"), tid)
	}
}

// Python：TestWorkerListing::test_online_follows_heartbeat（1005）
// R5：注册即在心跳之内 → online；把心跳拨回 5 分钟前 → offline；一次心跳 → online。
func TestWorkerListingOnlineFollowsHeartbeat(t *testing.T) {
	d := newDB(t)
	var rw *RegisteredWorker
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		ticket := newTicket(d, tx, tid, 1, 0)
		rw = mustRegister(d, tx, ticket.Secret, "h1") // Python 用夹具的缺省主机名 h1
		w, err := d.svc.GetWorker(d.ctx, tx, rw.WorkerID)
		expectNoFault(t, err)
		if !w.Online {
			t.Fatal("注册即在心跳之内，online 应为 true")
		}
	})
	d.execSQL("UPDATE workers SET last_heartbeat_at = now() - interval '5 minutes' WHERE worker_id = $1",
		mustUUID(d, rw.WorkerID))
	var offline, online *Worker
	var listed []Worker
	d.tx(func(tx pgx.Tx) {
		var err error
		offline, err = d.svc.GetWorker(d.ctx, tx, rw.WorkerID)
		expectNoFault(t, err)
		d.must(lease.HeartbeatWorker(d.ctx, tx, rw.WorkerID, true))
		online, err = d.svc.GetWorker(d.ctx, tx, rw.WorkerID)
		expectNoFault(t, err)
		listed, err = d.svc.ListWorkers(d.ctx, tx, nil, lease.WorkerDeadAfter)
		expectNoFault(t, err)
	})
	// assert offline["online"] is False and online["online"] is True
	if offline.Online || !online.Online {
		t.Fatalf("心跳拨回 5 分钟前之后 online = %v（应为 false），一次心跳之后 online = %v（应为 true）",
			offline.Online, online.Online)
	}
	// assert [w["online"] for w in listed] == [True]
	flags := make([]bool, len(listed))
	for i, w := range listed {
		flags[i] = w.Online
	}
	if !slices.Equal(flags, []bool{true}) {
		t.Fatalf("列表里各项的 online = %v，应为 [true]", flags)
	}
}

// Python：TestWorkerListing::test_alive_within_changes_the_threshold（1026）
func TestWorkerListingAliveWithinChangesTheThreshold(t *testing.T) {
	d := newDB(t)
	var twoMin, oneMin []Worker
	var refreshed *Worker
	d.tx(func(tx pgx.Tx) {
		tid := seedTenant(d, tx)
		ticket := newTicket(d, tx, tid, 1, 0)
		rw := mustRegister(d, tx, ticket.Secret, "h1") // Python 用夹具的缺省主机名 h1
		_, err := tx.Exec(d.ctx, "UPDATE workers SET last_heartbeat_at = now() - interval '90 seconds' "+
			"WHERE worker_id = $1", mustUUID(d, rw.WorkerID))
		d.must(err)
		// 90 秒前的心跳：2 分钟阈值内在线，1 分钟阈值外离线
		twoMin, err = d.svc.ListWorkers(d.ctx, tx, nil, 2*time.Minute)
		expectNoFault(t, err)
		oneMin, err = d.svc.ListWorkers(d.ctx, tx, nil, time.Minute)
		expectNoFault(t, err)
		d.must(lease.HeartbeatWorker(d.ctx, tx, rw.WorkerID, false))
		refreshed, err = d.svc.GetWorker(d.ctx, tx, rw.WorkerID)
		expectNoFault(t, err)
	})
	// assert two_min[0]["online"] is True and one_min[0]["online"] is False
	if !firstWorker(t, twoMin).Online || firstWorker(t, oneMin).Online {
		t.Fatalf("心跳在 90 秒前：2 分钟阈值下 online = %v（应为 true），1 分钟阈值下 online = %v（应为 false）",
			firstWorker(t, twoMin).Online, firstWorker(t, oneMin).Online)
	}
	// assert refreshed["online"] is True and refreshed["available"] is False
	if !refreshed.Online || refreshed.Available {
		t.Fatalf("心跳一次（available=false）之后 online / available = %v / %v，应为 true / false",
			refreshed.Online, refreshed.Available)
	}
}

// Python：TestWorkerListing::test_tenant_filter_ordering_and_not_found（1044）
func TestWorkerListingTenantFilterOrderingAndNotFound(t *testing.T) {
	d := newDB(t)
	var t1, t2 string
	var a, b, c *RegisteredWorker
	d.tx(func(tx pgx.Tx) {
		t1 = seedTenant(d, tx)
		t2 = seedTenant(d, tx)
		tk1 := newTicket(d, tx, t1, 2, 0)
		tk2 := newTicket(d, tx, t2, 1, 0)
		a = mustRegister(d, tx, tk1.Secret, "a")
		b = mustRegister(d, tx, tk1.Secret, "b")
		c = mustRegister(d, tx, tk2.Secret, "c")
	})
	// 另一个事务：a 的心跳最新（PG 的 now() 是事务开始时间，同事务内分不出先后）
	d.tx(func(tx pgx.Tx) { d.must(lease.HeartbeatWorker(d.ctx, tx, a.WorkerID, true)) })
	var onlyT1, everything []Worker
	d.tx(func(tx pgx.Tx) {
		var err error
		onlyT1, err = d.svc.ListWorkers(d.ctx, tx, t1, lease.WorkerDeadAfter)
		expectNoFault(t, err)
		everything, err = d.svc.ListWorkers(d.ctx, tx, nil, lease.WorkerDeadAfter)
		expectNoFault(t, err)
		_, err = d.svc.GetWorker(d.ctx, tx, d.newID()) // str(uuid.uuid4())：不存在
		expectNotFound(t, err)
		_, err = d.svc.GetWorker(d.ctx, tx, "not-a-uuid")
		expectValidation(t, err)
		_, err = d.svc.ListWorkers(d.ctx, tx, "not-a-uuid", lease.WorkerDeadAfter)
		expectValidation(t, err)
		_, err = d.svc.ListWorkers(d.ctx, tx, nil, 0) // timedelta(0)
		expectValidation(t, err)
	})
	// assert [w["worker_id"] for w in only_t1] == [a.worker_id, b.worker_id]
	if ids := workerIDs(onlyT1); !slices.Equal(ids, []string{a.WorkerID, b.WorkerID}) {
		t.Fatalf("只列租户 %s 的工位得到 %v，应为 [%s %s]", t1, ids, a.WorkerID, b.WorkerID)
	}
	// assert [w["worker_id"] for w in everything] == [a.worker_id, b.worker_id, c.worker_id]
	if ids, want := workerIDs(everything), []string{a.WorkerID, b.WorkerID, c.WorkerID}; !slices.Equal(ids, want) {
		t.Fatalf("全部工位 %v，应为 %v（最近心跳的在前，其余按主机名）", ids, want)
	}
}
