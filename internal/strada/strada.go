// Package strada posts proxy failures to a Strada project as OTLP HTTP/JSON.
// The record shape matches the Swift port in ghosthand-daemon: one exception
// log on POST {endpoint}/v1/batch. Ingest is separate from alert delivery.
package strada

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const suppressWindow = 15 * time.Minute

// Options selects the ingest target. An empty ProjectID and Endpoint disables
// export. Token is a server secret and is never written into a record.
type Options struct {
	ProjectID   string
	Endpoint    string
	Token       string
	Service     string
	Version     string
	Environment string
	HTTP        *http.Client
}

// Client drops records when export is off. Capture never includes destinations,
// credentials, account numbers or payloads.
type Client struct {
	url     string
	token   string
	enabled bool
	http    *http.Client
	attrs   []anyValue

	mu         sync.Mutex
	last       map[string]time.Time
	suppressed map[string]int
	wg         sync.WaitGroup
}

// Start reads STRADA_PROJECT_ID, STRADA_ENDPOINT and STRADA_TOKEN. A missing
// project id and endpoint makes every call a no-op.
func Start(service, version string) *Client {
	return New(Options{
		ProjectID:   os.Getenv("STRADA_PROJECT_ID"),
		Endpoint:    os.Getenv("STRADA_ENDPOINT"),
		Token:       os.Getenv("STRADA_TOKEN"),
		Service:     service,
		Version:     version,
		Environment: os.Getenv("STRADA_ENVIRONMENT"),
	})
}

func New(opts Options) *Client {
	endpoint := strings.TrimRight(opts.Endpoint, "/")
	if endpoint == "" && opts.ProjectID != "" {
		endpoint = "https://" + opts.ProjectID + "-ingest.strada.sh"
	}
	client := &Client{
		enabled:    endpoint != "",
		http:       opts.HTTP,
		last:       map[string]time.Time{},
		suppressed: map[string]int{},
	}
	if client.http == nil {
		client.http = &http.Client{Timeout: 5 * time.Second}
	}
	if !client.enabled {
		return client
	}
	client.url = endpoint + "/v1/batch"
	client.token = opts.Token
	resource := map[string]string{
		"telemetry.sdk.name":     "strada",
		"telemetry.sdk.language": "go",
		"service.name":           opts.Service,
	}
	if opts.Version != "" {
		resource["service.version"] = opts.Version
	}
	if opts.Environment != "" {
		resource["deployment.environment.name"] = opts.Environment
	}
	client.attrs = keyValues(resource)
	return client
}

// ExitFailed reports one bounded exit-path failure. reason and transport must
// be closed labels, never a destination or credential.
func (c *Client) ExitFailed(reason, transport string, fallback bool) {
	if c == nil || !c.enabled {
		return
	}
	key := reason + "/" + transport + "/" + strconv.FormatBool(fallback)
	c.mu.Lock()
	suppressed := c.suppressed[key]
	if last, ok := c.last[key]; ok && time.Since(last) < suppressWindow {
		c.suppressed[key] = suppressed + 1
		c.mu.Unlock()
		return
	}
	c.last[key] = time.Now()
	c.suppressed[key] = 0
	c.mu.Unlock()

	attrs := map[string]string{
		"exception.type":              "egress.ExitUnavailable",
		"exception.message":           "egress exit path unavailable",
		"exception.stacktrace":        "",
		"exception.mechanism.type":    "generic",
		"exception.mechanism.handled": "true",
		"handler":                     "egress",
		"reason":                      reason,
		"transport":                   transport,
		"fallback":                    strconv.FormatBool(fallback),
	}
	if suppressed > 0 {
		attrs["suppressed"] = strconv.Itoa(suppressed)
	}
	c.post(attrs)
}

func (c *Client) post(attrs map[string]string) {
	now := strconv.FormatInt(time.Now().UnixNano(), 10)
	record := map[string]any{
		"timeUnixNano":         now,
		"observedTimeUnixNano": now,
		"severityNumber":       17,
		"severityText":         "ERROR",
		"body":                 map[string]any{"stringValue": attrs["exception.message"]},
		"eventName":            "exception",
		"attributes":           keyValues(attrs),
	}
	payload := map[string]any{
		"resourceLogs": []any{
			map[string]any{
				"resource": map[string]any{"attributes": c.attrs},
				"scopeLogs": []any{
					map[string]any{
						"scope":      map[string]any{"name": "strada"},
						"logRecords": []any{record},
					},
				},
			},
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
		res, err := c.http.Do(req)
		if err == nil {
			_ = res.Body.Close()
		}
	}()
}

// Flush waits for posts already started. It does not fail the process.
func (c *Client) Flush() {
	if c == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

type anyValue map[string]any

func keyValues(values map[string]string) []anyValue {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]anyValue, 0, len(keys))
	for _, key := range keys {
		out = append(out, anyValue{"key": key, "value": map[string]any{"stringValue": values[key]}})
	}
	return out
}

// Enabled reports whether records are exported.
func (c *Client) Enabled() bool { return c != nil && c.enabled }
