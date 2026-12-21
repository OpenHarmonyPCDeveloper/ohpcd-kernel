package domain

import (
	"errors"
	"testing"
)

// domain/errors：业务错误的稳定错误码与 HTTP 状态。

func TestErrorDefaults(t *testing.T) {
	e := New("x")
	if e.Code != CodeControlError || e.Status != 400 || len(e.Details) != 0 {
		t.Fatalf("code/status/details = %q/%d/%v", e.Code, e.Status, e.Details)
	}
	if e.Error() != "x" {
		t.Fatalf("str = %q", e.Error())
	}
}

func TestErrorMessageDefaultsToCode(t *testing.T) {
	if New("").Error() != "control_error" {
		t.Fatalf("str = %q", New("").Error())
	}
}

func TestErrorOverrideCodeAndStatus(t *testing.T) {
	e := New("nope").WithCode("thing_missing").WithStatus(410).WithDetails(map[string]any{"id": "1"})
	if e.Code != "thing_missing" || e.Status != 410 || e.Details["id"] != "1" {
		t.Fatalf("code/status/details = %q/%d/%v", e.Code, e.Status, e.Details)
	}
	// details 为空（nil）不覆盖已有值
	e.WithDetails(nil)
	if e.Details["id"] != "1" {
		t.Fatalf("nil details cleared the map: %v", e.Details)
	}
}

func TestErrorSubclasses(t *testing.T) {
	cases := []struct {
		name   string
		make   func(string) *Error
		code   string
		status int
	}{
		{"NotFound", NotFound, CodeNotFound, 404},
		{"Unauthorized", Unauthorized, CodeAuthRequired, 401},
		{"Forbidden", Forbidden, CodeForbidden, 403},
		{"Conflict", Conflict, CodeConflict, 409},
		{"Validation", Validation, CodeValidation, 422},
	}
	for _, c := range cases {
		e := c.make("m")
		if e.Code != c.code || e.Status != c.status {
			t.Errorf("%s: code/status = %q/%d, want %q/%d", c.name, e.Code, e.Status, c.code, c.status)
		}
		var biz *Error = e
		if _, ok := AsError(error(biz)); !ok {
			t.Errorf("%s: not a *Error", c.name)
		}
	}
}

func TestUnauthorizedWithCode(t *testing.T) {
	e := UnauthorizedCode("auth_token_expired", "token 已过期")
	if e.Status != 401 || e.Code != "auth_token_expired" {
		t.Fatalf("status/code = %d/%q", e.Status, e.Code)
	}
}

func TestAsErrorRejectsNonBusinessErrors(t *testing.T) {
	if _, ok := AsError(errors.New("boom")); ok {
		t.Fatal("plain error must not be a business error")
	}
}
