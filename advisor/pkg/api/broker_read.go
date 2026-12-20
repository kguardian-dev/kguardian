package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	log "github.com/rs/zerolog/log"
)

// Shared read plumbing for the JSON read endpoints (images, profiles).

// ErrNotFound is matched (errors.Is) by every broker 404.
var ErrNotFound = errors.New("not found")

// ErrResponseTooLarge: the broker response exceeded the read limit, so
// the result would have been incomplete. Matched (errors.Is) by every
// ResponseTooLargeError, whatever its limit.
var ErrResponseTooLarge = fmt.Errorf("broker response larger than %d bytes; the result would be incomplete", maxBrokerResponseBytes)

// ResponseTooLargeError is a broker response refused because its body is
// longer than Limit bytes.
type ResponseTooLargeError struct {
	Limit int64
}

func (e *ResponseTooLargeError) Error() string {
	return fmt.Sprintf("broker response larger than %d bytes; the result would be incomplete", e.Limit)
}

// Is makes errors.Is(err, ErrResponseTooLarge) true for every
// ResponseTooLargeError.
func (e *ResponseTooLargeError) Is(target error) bool { return target == ErrResponseTooLarge }

// limitBody bounds a broker response body at limit bytes. io.LimitReader
// reports a clean EOF at its limit, so a longer body was cut off there and
// failed later as a JSON parse error ("unexpected end of JSON input") that
// named neither the size nor the limit. This reader reports the overrun
// itself: reading past limit returns a ResponseTooLargeError, through
// io.ReadAll and json.Decoder alike. A body of exactly limit bytes is fine.
func limitBody(body io.Reader, limit int64) io.Reader {
	return &limitedBody{r: body, limit: limit, remaining: limit}
}

type limitedBody struct {
	r         io.Reader
	limit     int64
	remaining int64 // bytes still allowed
	over      bool  // the body has been seen to run past limit
}

func (l *limitedBody) Read(p []byte) (int, error) {
	if l.over {
		return 0, &ResponseTooLargeError{Limit: l.limit}
	}
	if len(p) == 0 {
		return 0, nil
	}
	if l.remaining <= 0 {
		// At the limit the only acceptable outcome is EOF. One more byte
		// means the body is longer than the limit.
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			l.over = true
			return 0, &ResponseTooLargeError{Limit: l.limit}
		}
		return 0, err
	}
	if int64(len(p)) > l.remaining {
		p = p[:l.remaining]
	}
	n, err := l.r.Read(p)
	l.remaining -= int64(n)
	return n, err
}

// NotFoundError is a broker 404. Code and Message come from the JSON error
// body the profile endpoints send ({"error":"workload_not_found",...});
// both are empty for the plain-text "No data found" body.
type NotFoundError struct {
	Code    string
	Message string
}

func (e *NotFoundError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Code != "" {
		return e.Code
	}
	return "not found"
}

// Is makes errors.Is(err, ErrNotFound) true for every NotFoundError.
func (e *NotFoundError) Is(target error) bool { return target == ErrNotFound }

// brokerErrorBody is the JSON error shape of the newer read endpoints.
type brokerErrorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

// brokerGetBody GETs path and returns the body (capped at
// maxBrokerResponseBytes). 404 maps to ErrNotFound; any other non-200 is an
// error that carries the broker's message.
func brokerGetBody(op, path string) ([]byte, error) {
	resp, err := brokerGet(path)
	if err != nil {
		log.Error().Err(err).Msgf("%s: Error making GET request", op)
		return nil, err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Error().Err(closeErr).Msgf("%s: Error closing response body", op)
		}
	}()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBrokerResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%s: reading response body: %w", op, err)
	}
	if len(body) > maxBrokerResponseBytes {
		// Never hand back a cut-off body: a truncated policy or JSON
		// document must not pass for a complete one.
		return nil, fmt.Errorf("%s: %w", op, ErrResponseTooLarge)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return body, nil
	case http.StatusNotFound:
		var eb brokerErrorBody
		_ = json.Unmarshal(body, &eb)
		return nil, &NotFoundError{Code: eb.Error, Message: eb.Message}
	default:
		var eb brokerErrorBody
		if json.Unmarshal(body, &eb) == nil && eb.Message != "" {
			return nil, fmt.Errorf("%s: broker returned HTTP %d: %s", op, resp.StatusCode, eb.Message)
		}
		msg := string(body)
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, fmt.Errorf("%s: broker returned HTTP %d: %s", op, resp.StatusCode, msg)
	}
}
