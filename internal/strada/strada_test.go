package strada

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExitFailedPostsBoundedExceptionWithoutSecrets(t *testing.T) {
	var bodies []string
	var auth []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	token := "str_test_token_not_a_destination"
	client := New(Options{
		Endpoint: server.URL,
		Token:    token,
		Service:  "global-egress",
		Version:  "test",
	})
	client.ExitFailed("exit_unavailable", "tcp", true)
	client.ExitFailed("exit_unavailable", "tcp", true)
	client.Flush()
	if len(bodies) != 1 {
		t.Fatalf("posts = %d, want 1", len(bodies))
	}
	if auth[0] != "Bearer "+token {
		t.Fatal("missing bearer header")
	}
	if strings.Contains(bodies[0], token) || strings.Contains(bodies[0], "example.com") || strings.Contains(bodies[0], "account") {
		t.Fatalf("record leaked a secret or destination: %s", bodies[0])
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(bodies[0]), &payload); err != nil {
		t.Fatal(err)
	}
	logs := payload["resourceLogs"].([]any)
	record := logs[0].(map[string]any)["scopeLogs"].([]any)[0].(map[string]any)["logRecords"].([]any)[0].(map[string]any)
	if record["eventName"] != "exception" {
		t.Fatalf("eventName = %v", record["eventName"])
	}
	attrs := map[string]string{}
	for _, item := range record["attributes"].([]any) {
		row := item.(map[string]any)
		attrs[row["key"].(string)] = row["value"].(map[string]any)["stringValue"].(string)
	}
	if attrs["exception.type"] != "egress.ExitUnavailable" || attrs["handler"] != "egress" ||
		attrs["reason"] != "exit_unavailable" || attrs["transport"] != "tcp" || attrs["fallback"] != "true" {
		t.Fatalf("attributes = %#v", attrs)
	}
}

func TestStartWithoutProjectIsNoop(t *testing.T) {
	t.Setenv("STRADA_PROJECT_ID", "")
	t.Setenv("STRADA_ENDPOINT", "")
	t.Setenv("STRADA_TOKEN", "")
	client := Start("global-egress", "test")
	if client.Enabled() {
		t.Fatal("export enabled without a project")
	}
	client.ExitFailed("exit_unavailable", "udp", false)
	client.Flush()
}
