package tunnelserver

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestDenialRetryAfterHeader(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/protected/tunnel", nil)
	for _, tc := range []struct {
		delay time.Duration
		want  string
	}{
		{-time.Second, ""},
		{0, ""},
		{time.Nanosecond, "1"},
		{time.Second, "1"},
		{1100 * time.Millisecond, "2"},
	} {
		t.Run(tc.delay.String(), func(t *testing.T) {
			admission := httptest.NewRecorder()
			writeAdmissionDenied(admission, req, AdmitDeniedRate, tc.delay, "alice")
			preAuth := httptest.NewRecorder()
			WritePreAuthDenied(preAuth, req, "203.0.113.10", tc.delay)
			if got := admission.Result().Header.Get("Retry-After"); got != tc.want {
				t.Errorf("admission Retry-After = %q, want %q", got, tc.want)
			}
			if got := preAuth.Result().Header.Get("Retry-After"); got != tc.want {
				t.Errorf("pre-auth Retry-After = %q, want %q", got, tc.want)
			}
		})
	}
}
