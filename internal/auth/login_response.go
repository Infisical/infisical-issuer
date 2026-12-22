package auth

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const maxLoginResponseBytes = 64 * 1024

type loginResponseTooLargeError struct {
	service string
}

func (e *loginResponseTooLargeError) Error() string {
	return fmt.Sprintf("%s sign-in response exceeds %d KiB", e.service, maxLoginResponseBytes/1024)
}

type loginResponseLimit struct {
	transport http.RoundTripper
	service   string
}

func (l loginResponseLimit) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := l.transport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	rawBody := res.Body
	defer func() { _ = rawBody.Close() }()

	var body io.Reader = rawBody
	// The HTTP transport normally decodes gzip. Handle any remaining gzip
	// encoding here so the login client only receives a bounded decoded body.
	if strings.EqualFold(res.Header.Get("Content-Encoding"), "gzip") && res.ContentLength != 0 {
		decoded, err := gzip.NewReader(body)
		if err != nil {
			return nil, err
		}
		defer func() { _ = decoded.Close() }()
		body = decoded
		res.Header.Del("Content-Encoding")
		res.Header.Del("Content-Length")
		res.ContentLength = -1
		res.Uncompressed = true
	}

	// Read before a client parses the status or body. Some Google error
	// parsers drop errors they encounter while reading the response body.
	data, err := io.ReadAll(io.LimitReader(body, maxLoginResponseBytes+1))
	if len(data) > maxLoginResponseBytes {
		return nil, &loginResponseTooLargeError{service: l.service}
	}
	if err != nil {
		return nil, err
	}
	res.Body = io.NopCloser(bytes.NewReader(data))
	return res, nil
}
