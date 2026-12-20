//go:build !windows

package adbind

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProfilerHandlerOnlyServesProfilingRoutes(t *testing.T) {
	handler := profilerHandler()
	for _, tt := range []struct {
		name, method, path string
		status             int
	}{
		{name: "index", method: http.MethodGet, path: "/debug/pprof/", status: http.StatusOK},
		{name: "named profile", method: http.MethodGet, path: "/debug/pprof/goroutine", status: http.StatusOK},
		{name: "symbol", method: http.MethodGet, path: "/debug/pprof/symbol", status: http.StatusOK},
		{name: "method", method: http.MethodPost, path: "/debug/pprof/", status: http.StatusMethodNotAllowed},
		{name: "unrelated", method: http.MethodGet, path: "/metrics", status: http.StatusNotFound},
	} {
		t.Run(tt.name, func(t *testing.T) {
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, httptest.NewRequest(tt.method, tt.path, nil))
			if response.Code != tt.status {
				t.Fatalf("%s %s: got status %d, want %d", tt.method, tt.path, response.Code, tt.status)
			}
		})
	}
}
