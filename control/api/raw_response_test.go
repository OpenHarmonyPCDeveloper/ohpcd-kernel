package api

import (
	"compress/gzip"
	"io"
	"net/http/httptest"
	"testing"
)

// 应答自己写正文的那一种（作业日志的读取）与压缩的取舍：不连库的单测。

// 压缩只对声明了可以压缩的接口生效：别的原始应答（如产物下载）带了 Accept-Encoding 也原样发出。
func TestRawResponse_GzipIsOptIn(t *testing.T) {
	for _, gzipable := range []bool{false, true} {
		rec := httptest.NewRecorder()
		(&RawResponse{
			mediaType: "text/plain",
			headers:   [][2]string{{"Content-Length", "5"}},
			body:      func(w io.Writer) error { _, err := w.Write([]byte("hello")); return err },
			gzipable:  gzipable,
		}).write(rec, "gzip")
		if !gzipable {
			if rec.Body.String() != "hello" || rec.Header().Get("Content-Encoding") != "" || rec.Header().Get("Vary") != "" ||
				rec.Header().Get("Content-Length") != "5" {
				t.Errorf("没有声明可以压缩的应答：正文 %q、Content-Encoding %q、Vary %q、Content-Length %q", rec.Body.String(),
					rec.Header().Get("Content-Encoding"), rec.Header().Get("Vary"), rec.Header().Get("Content-Length"))
			}
			continue
		}
		if rec.Header().Get("Content-Encoding") != "gzip" || rec.Header().Get("Vary") != "Accept-Encoding" || rec.Header().Get("Content-Length") != "" {
			t.Errorf("声明了可以压缩的应答：Content-Encoding %q、Vary %q、Content-Length %q", rec.Header().Get("Content-Encoding"),
				rec.Header().Get("Vary"), rec.Header().Get("Content-Length"))
		}
		zr, err := gzip.NewReader(rec.Body)
		if err != nil {
			t.Fatal(err)
		}
		if out, _ := io.ReadAll(zr); string(out) != "hello" {
			t.Errorf("解压后是 %q，应为 hello", out)
		}
	}
	// 原有的 Vary 值保留，只追加
	rec := httptest.NewRecorder()
	rec.Header().Set("Vary", "Origin")
	(&RawResponse{mediaType: "text/plain", gzipable: true, body: func(w io.Writer) error { return nil }}).write(rec, "identity")
	if rec.Header().Get("Vary") != "Origin, Accept-Encoding" {
		t.Errorf("Vary 是 %q，应为 Origin, Accept-Encoding", rec.Header().Get("Vary"))
	}
}

// acceptsGzip：Accept-Encoding 的读法。
func TestAcceptsGzip(t *testing.T) {
	for header, want := range map[string]bool{
		"": false, "gzip": true, " gzip ": true, "GZip": true, "gzip;q=1": true, "gzip; q=0.001": true,
		"gzip;q=0": false, "gzip;q=0.000": false, "gzip;q=abc": false, "xgzip": false, "gzipz": false, "br": false, "*": false,
		"br, gzip": true, "br, gzip;q=0": false, "identity;q=1, gzip;q=0.3": true,
	} {
		if got := acceptsGzip(header); got != want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", header, got, want)
		}
	}
}
