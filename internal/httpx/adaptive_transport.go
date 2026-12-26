package httpx

import (
	"context"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/tesslio/snyk-linear-sync/internal/diagnostic"
)

const defaultBackoff = 2 * time.Second

type AdaptiveTransport struct {
	name   string
	base   http.RoundTripper
	logger *slog.Logger

	sem chan struct{}

	mu           sync.Mutex
	blockedUntil time.Time
}

func NewAdaptiveTransport(name string, maxConcurrent int, logger *slog.Logger, base http.RoundTripper) *AdaptiveTransport {
	if base == nil {
		base = http.DefaultTransport
	}
	if logger == nil {
		logger = slog.Default()
	}
	if maxConcurrent <= 0 {
		maxConcurrent = 1
	}

	return &AdaptiveTransport{
		name:   name,
		base:   base,
		logger: logger,
		sem:    make(chan struct{}, maxConcurrent),
	}
}

func (t *AdaptiveTransport) RoundTrip(req *http.Request) (response *http.Response, failure error) {
	originalHandedOff := false
	defer func() {
		if req.Body != nil && !originalHandedOff {
			_ = req.Body.Close()
		}
	}()
	start := time.Now()
	evidence := diagnostic.Request(t.name, req)
	evidence.Phase = "transport"
	attempts := 0
	evidence.RetryExhausted = new(false)
	defer func() {
		evidence.Attempts = new(attempts)
		if response != nil {
			evidence.Status = new(response.StatusCode)
		}
		if failure != nil {
			evidence.Family = diagnostic.Family(failure)
			diagnostic.Emit(t.logger, evidence, start)
		} else if response != nil {
			if response.StatusCode < 200 || response.StatusCode >= 300 {
				evidence.Family = "http_status"
				diagnostic.Emit(t.logger, evidence, start)
			}
			diagnostic.ObserveBody(response, evidence, start, t.logger)
		}
	}()
	if err := t.acquire(req.Context()); err != nil {
		return nil, err
	}
	defer t.release()

	attempt := 0
	for {
		if err := t.waitForWindow(req.Context()); err != nil {
			return nil, err
		}

		currentReq, err := cloneRequest(req)
		if err != nil {
			return nil, err
		}

		// Replayable requests use a fresh body; otherwise the base transport
		// takes ownership of the original, including on error.
		if req.GetBody == nil {
			originalHandedOff = true
		}
		attempts++
		resp, err := t.base.RoundTrip(currentReq)
		if err != nil {
			return nil, err
		}

		if delay, limited := requestLimitDelay(resp.Header); limited {
			t.noteBlock(delay)
		}

		if !shouldRetry(resp.StatusCode) && !isRequestRateLimitedResponse(resp) {
			return resp, nil
		}

		if RetriesDisabled(req.Context()) || !canRetry(req) || attempt >= 4 {
			evidence.RetryExhausted = new(!RetriesDisabled(req.Context()) && canRetry(req) && attempt >= 4)
			// The caller decides whether to send this request again. Record the
			// cooldown a rate-limit refusal announced only in Retry-After, so the
			// caller and every other request wait for it too.
			if isRequestRateLimitedResponse(resp) && resp.Header.Get("Retry-After") != "" {
				if _, limited := requestLimitDelay(resp.Header); !limited {
					t.noteBlock(retryAfter(resp.Header, attempt))
				}
			}
			return resp, nil
		}

		retryDelay := retryAfter(resp.Header, attempt)
		if delay, limited := requestLimitDelay(resp.Header); limited {
			retryDelay = delay
		}
		t.noteBlock(retryDelay)
		t.logger.Warn("rate limited request",
			slog.String("service", t.name),
			slog.Int("status", resp.StatusCode),
			slog.Duration("retry_after", retryDelay),
			slog.Int("attempt", attempt+1),
		)

		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()

		timer := time.NewTimer(retryDelay)
		select {
		case <-req.Context().Done():
			timer.Stop()
			return nil, req.Context().Err()
		case <-timer.C:
		}

		attempt++
	}
}

func (t *AdaptiveTransport) acquire(ctx context.Context) error {
	select {
	case t.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *AdaptiveTransport) release() {
	<-t.sem
}

func (t *AdaptiveTransport) waitForWindow(ctx context.Context) error {
	for {
		t.mu.Lock()
		until := t.blockedUntil
		t.mu.Unlock()

		if until.IsZero() || time.Now().After(until) {
			return nil
		}

		timer := time.NewTimer(time.Until(until))
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (t *AdaptiveTransport) noteBlock(delay time.Duration) {
	until := time.Now().Add(delay)

	t.mu.Lock()
	if until.After(t.blockedUntil) {
		t.blockedUntil = until
	}
	t.mu.Unlock()
}

func cloneRequest(req *http.Request) (*http.Request, error) {
	cloned := req.Clone(req.Context())
	if req.Body == nil {
		return cloned, nil
	}
	if req.GetBody == nil {
		return cloned, nil
	}

	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	cloned.Body = body
	return cloned, nil
}

func canRetry(req *http.Request) bool {
	return req.Body == nil || req.GetBody != nil
}

func shouldRetry(status int) bool {
	return status == http.StatusTooManyRequests || status == http.StatusBadGateway || status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

func isRequestRateLimitedResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}

	if resp.StatusCode == http.StatusTooManyRequests {
		return true
	}
	// A successful response that spent the last of a quota is still a
	// success: the exhausted window only delays the next request.
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return false
	}

	_, limited := requestLimitDelay(resp.Header)
	return limited
}

func retryAfter(header http.Header, attempt int) time.Duration {
	raw := header.Get("Retry-After")
	if raw != "" {
		if seconds, err := strconv.Atoi(raw); err == nil && seconds >= 0 {
			return time.Duration(seconds) * time.Second
		}
		if when, err := http.ParseTime(raw); err == nil {
			if delay := time.Until(when); delay > 0 {
				return delay
			}
		}
	}

	return time.Duration(math.Pow(2, float64(attempt))) * defaultBackoff
}

// BlockedUntil reports when the latest exhausted rate-limit window that a
// response reported ends. It is the zero time when no window is exhausted.
// Callers that must wait out a rejection use it to sleep until the reset the
// server announced rather than guessing with a short fixed backoff.
func (t *AdaptiveTransport) BlockedUntil() time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.blockedUntil
}

// rateLimitBudgets are the header prefixes of the quotas a response may report.
// Linear reports a request quota and a complexity quota for every API key, and
// may report an endpoint-specific request quota; exhausting any one of them
// rejects the next request until its window resets.
var rateLimitBudgets = []string{
	"X-RateLimit-Requests",
	"X-RateLimit-Complexity",
	"X-RateLimit-Endpoint-Requests",
}

// requestLimitDelay reports whether any reported quota is exhausted and, if
// so, how long until the latest of the exhausted windows resets.
func requestLimitDelay(header http.Header) (time.Duration, bool) {
	if header == nil {
		return 0, false
	}

	var delay time.Duration
	limited := false
	for _, budget := range rateLimitBudgets {
		if budgetDelay, exhausted := budgetLimitDelay(header, budget); exhausted {
			limited = true
			delay = max(delay, budgetDelay)
		}
	}
	return delay, limited
}

func budgetLimitDelay(header http.Header, budget string) (time.Duration, bool) {
	remaining, err := strconv.ParseInt(header.Get(budget+"-Remaining"), 10, 64)
	if err != nil || remaining > 0 {
		return 0, false
	}

	resetRaw := header.Get(budget + "-Reset")
	if resetRaw == "" {
		return defaultBackoff, true
	}

	resetValue, err := strconv.ParseInt(resetRaw, 10, 64)
	if err != nil {
		return defaultBackoff, true
	}

	var resetAt time.Time
	switch {
	case resetValue > 1_000_000_000_000:
		resetAt = time.UnixMilli(resetValue)
	case resetValue > 1_000_000_000:
		resetAt = time.Unix(resetValue, 0)
	default:
		return defaultBackoff, true
	}

	delay := max(time.Until(resetAt), 0)
	return delay, true
}
