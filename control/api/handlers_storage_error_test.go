package api

// 存储出错时的应答。系统调用错误照旧只回那一句（如 permission denied）；其余的（文本里可能带着
// 服务器上的路径等内部细节）应答里只有固定的错误码与一句固定说明，原文只写进服务端日志。

import (
	"errors"
	"os"
	"syscall"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

func TestStorageErrorKeepsInternalTextOutOfTheResponse(t *testing.T) {
	const taskID = "3f2a9c4e-5b1d-4e6f-8a7b-9c0d1e2f3a4b"

	// 系统调用错误：只回 errno 的那一句，不带路径、不带操作名
	err := StorageError("读日志失败：", &os.PathError{Op: "open",
		Path: "/srv/ohpcd/artifacts/3f/3f2a9c4e-5b1d-4e6f-8a7b-9c0d1e2f3a4b/job.log", Err: syscall.EACCES}, taskID)
	de, ok := domain.AsError(err)
	if !ok {
		t.Fatalf("系统调用错误：应回领域错误，得到 %T", err)
	}
	if de.Status != 503 || de.Code != "storage_error" {
		t.Errorf("系统调用错误：状态 %d、错误码 %q，应为 503 storage_error", de.Status, de.Code)
	}
	if want := "读日志失败：permission denied"; de.Message != want {
		t.Errorf("系统调用错误：文案 %q，应为 %q", de.Message, want)
	}
	if de.Details["task_id"] != taskID || len(de.Details) != 1 {
		t.Errorf("系统调用错误：details 应只有 task_id，得到 %v", de.Details)
	}

	// 不是系统调用错误：文本里带着服务器上的路径，应答里不出现
	const internal = "open /srv/ohpcd/artifacts/3f/3f2a9c4e-5b1d-4e6f-8a7b-9c0d1e2f3a4b/job.log: 磁盘上的内部细节"
	for _, what := range []string{"os.ErrNotExist", "普通错误", "包了一层的普通错误"} {
		var inner error
		switch what {
		case "os.ErrNotExist":
			inner = os.ErrNotExist
		case "普通错误":
			inner = errors.New(internal)
		default:
			inner = errors.Join(errors.New("外层"), errors.New(internal))
		}
		err := StorageError("日志存储不可用：", inner, taskID)
		de, ok := domain.AsError(err)
		if !ok {
			t.Fatalf("%s：应回领域错误，得到 %T", what, err)
		}
		if de.Status != 503 || de.Code != "storage_error" {
			t.Errorf("%s：状态 %d、错误码 %q，应为 503 storage_error", what, de.Status, de.Code)
		}
		if want := "日志存储不可用：存储操作失败"; de.Message != want {
			t.Errorf("%s：文案 %q，应为 %q", what, de.Message, want)
		}
		if de.Details["task_id"] != taskID || len(de.Details) != 1 {
			t.Errorf("%s：details 应只有 task_id，得到 %v", what, de.Details)
		}
		if text := de.Error(); text != de.Message {
			t.Errorf("%s：Error() 是 %q，与文案不一致", what, text)
		}
	}
}
