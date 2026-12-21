package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 两个文件操作（真实临时目录，不连库）：
//
//	Digest        流式算大小与 sha256，不把内容留在内存里；错误与 Get 相同
//	RemoveArtifact 删掉一份产物，返回它原来占的字节数；同一目录里的作业日志不动

const retentionTaskID = "9a3c5e7f-1b2d-4e6f-8a0b-2c4d6e8f0a1c"

func TestDigestMatchesGet(t *testing.T) {
	store, err := NewArtifactStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range [][]byte{{}, []byte("x"), []byte("a somewhat longer artifact body\n")} {
		stored, err := store.Put(retentionTaskID, body, nil)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := store.Digest(stored.Ref)
		if err != nil {
			t.Fatalf("Digest(%q) 出错：%v", stored.Ref, err)
		}
		sum := sha256.Sum256(body)
		if digest.Size != int64(len(body)) || digest.SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("%d 字节的产物：Digest 给了 size=%d sha256=%s", len(body), digest.Size, digest.SHA256)
		}
		if digest.SHA256 != stored.SHA256 {
			t.Errorf("Digest 的摘要与 Put 记下的不同：%s 与 %s", digest.SHA256, stored.SHA256)
		}
	}
}

func TestDigestErrorsMatchGet(t *testing.T) {
	store, err := NewArtifactStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	missing := "ab/ab000000-0000-0000-0000-000000000000/artifact.bin"
	if _, err = store.Digest(missing); !hasErrorCode(err, CodeNotFound) {
		t.Errorf("文件不存在：应当是 artifact_not_found，得到 %v", err)
	}
	if _, err = store.Digest("../etc/passwd"); !hasErrorCode(err, CodeInvalidRef) {
		t.Errorf("引用不合约定：应当是 artifact_invalid_ref，得到 %v", err)
	}
	limited, err := NewArtifactStoreWithLimits(t.TempDir(), 4, DefaultJobLogMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	// 写入接口在入参超限时就拒绝，所以超限的已有文件只能直接放在磁盘上（比如有人手动换掉了文件）
	ref, err := RefFor(retentionTaskID)
	if err != nil {
		t.Fatal(err)
	}
	path, err := limited.PathFor(ref)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, []byte("12345"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = limited.Digest(ref); !hasErrorCode(err, CodeTooLarge) {
		t.Errorf("超过上限：应当是 artifact_too_large，得到 %v", err)
	}
}

func TestRemoveArtifactRemovesOnlyTheArtifact(t *testing.T) {
	root := t.TempDir()
	store, err := NewArtifactStore(root)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("artifact body to be removed")
	stored, err := store.Put(retentionTaskID, body, nil)
	if err != nil {
		t.Fatal(err)
	}
	logPath, err := store.JobLogPath(retentionTaskID)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(logPath, []byte("log line\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	size, err := store.RemoveArtifact(stored.Ref)
	if err != nil {
		t.Fatalf("RemoveArtifact 出错：%v", err)
	}
	if size != int64(len(body)) {
		t.Errorf("删掉的字节数 = %d, want %d", size, len(body))
	}
	if _, err = store.Get(stored.Ref); !hasErrorCode(err, CodeNotFound) {
		t.Errorf("删除之后 Get 应当是 artifact_not_found，得到 %v", err)
	}
	// 再删一次：文件已经不在，返回 0 且不出错
	if size, err = store.RemoveArtifact(stored.Ref); err != nil || size != 0 {
		t.Errorf("再删一次：size=%d err=%v，应当是 0 与 nil", size, err)
	}
	// 同一任务目录里的作业日志还在
	log, err := os.ReadFile(logPath)
	if err != nil || string(log) != "log line\n" {
		t.Errorf("作业日志被动到了：content=%q err=%v", log, err)
	}
	if _, err = store.RemoveArtifact("../etc/passwd"); !hasErrorCode(err, CodeInvalidRef) {
		t.Errorf("引用不合约定：应当是 artifact_invalid_ref，得到 %v", err)
	}
}

func TestArtifactExpiredResponse(t *testing.T) {
	e := ArtifactExpired(retentionTaskID)
	if e.Status != 410 || e.Code != CodeExpired || CodeExpired != "artifact_expired" {
		t.Errorf("过期应答应当是 410 artifact_expired，得到 %d %s", e.Status, e.Code)
	}
	if got, ok := domain.AsError(error(e)); !ok || got.Code != CodeExpired {
		t.Errorf("ArtifactExpired 作为 error 传播时应当还能认出错误码，得到 %v", e)
	}
}

func hasErrorCode(err error, code string) bool {
	e, ok := domain.AsError(err)
	return ok && e.Code == code
}
