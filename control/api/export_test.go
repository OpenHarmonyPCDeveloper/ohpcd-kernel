package api

import (
	"net/http/httptest"
	"testing"

	"github.com/OpenHarmonyPCDeveloper/ohpcd-kernel/control/domain"
)

// 给同目录的外部测试包（api_test）用的几个包内名字。只在测试构建里存在，不属于对外的接口。
var (
	// ClaimFallback：长轮询等待期间隔；测试里临时调大它。
	ClaimFallback = &claimFallback
	// BodyLimitSlack：产物、任务日志在上限之外留的余量。
	BodyLimitSlack int64 = bodyLimitSlack
)

// AuthForTest：测试用的鉴权（设置可以覆盖）。
func AuthForTest(t *testing.T, overrides map[string]string) *Auth { return testAuth(t, overrides) }

// WantErr：断言一个错误的状态码、错误码，以及说明里含有的字。
func WantErr(t *testing.T, err error, status int, code, contains string) *domain.Error {
	return wantErr(t, err, status, code, contains)
}

// Serve：不发网络请求，直接把一个请求交给服务端，记下应答。
func Serve(srv *Server, method, path string, headers [][2]string, content []byte) *httptest.ResponseRecorder {
	return serve(srv, method, path, headers, content)
}
