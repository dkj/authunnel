package tunnelserver

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/time/rate"
)

// takeToken consumes one token if available now, otherwise it returns the retry delay.
func takeToken(limiter *rate.Limiter, now time.Time) (ok bool, retryAfter time.Duration) {
	reservation := limiter.ReserveN(now, 1)
	if !reservation.OK() {
		// Defensive fallback for a bucket whose burst cannot fit one token.
		return false, time.Second
	}
	if delay := reservation.DelayFrom(now); delay > 0 {
		// Return the reserved token so repeated denials do not postpone the next refill.
		reservation.CancelAt(now)
		return false, delay
	}
	return true, 0
}

// setRetryAfter writes a positive delay as whole seconds, rounding up so clients wait the full delay.
func setRetryAfter(header http.Header, delay time.Duration) {
	if delay > 0 {
		seconds := int64(math.Ceil(delay.Seconds()))
		header.Set("Retry-After", strconv.FormatInt(seconds, 10))
	}
}
