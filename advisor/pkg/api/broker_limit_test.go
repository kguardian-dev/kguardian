package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	log "github.com/rs/zerolog/log"
)

// Tests for the broker response bounds: a body past its bound is refused
// with ErrResponseTooLarge instead of being cut off and parsed, and the
// per-pod traffic bound holds the largest response the broker can produce.

// brokerTrafficRow is the broker's wire row for /pod/traffic/{name}: every
// field of broker/src/types.rs PodTraffic, including the three the advisor
// does not read, because they count towards the response size too.
type brokerTrafficRow struct {
	UUID             string  `json:"uuid"`
	PodName          string  `json:"pod_name"`
	PodNamespace     string  `json:"pod_namespace"`
	PodIP            string  `json:"pod_ip"`
	PodPort          string  `json:"pod_port"`
	IPProtocol       string  `json:"ip_protocol"`
	TrafficType      string  `json:"traffic_type"`
	TrafficInOutIP   string  `json:"traffic_in_out_ip"`
	TrafficInOutPort string  `json:"traffic_in_out_port"`
	Decision         string  `json:"decision"`
	TimeStamp        string  `json:"time_stamp"`
	PeerKind         string  `json:"peer_kind"`
	PeerNamespace    string  `json:"peer_namespace"`
	PeerName         string  `json:"peer_name"`
	PeerUID          string  `json:"peer_uid"`
	PeerWorkloadKind string  `json:"peer_workload_kind"`
	PeerWorkloadName string  `json:"peer_workload_name"`
	PeerResolvedAt   string  `json:"peer_resolved_at"`
	DropCause        *string `json:"drop_cause"`
	SynRetries       *int32  `json:"syn_retries"`
}

// representativeTrafficRow has the field widths of representative_row in
// broker/tests/read_memory_profile.rs, the row the broker sizes its own read
// budget from: a Deployment pod, IPv4, and a resolved peer.
func representativeTrafficRow(i int) brokerTrafficRow {
	trafficType := "EGRESS"
	if i%2 == 0 {
		trafficType = "INGRESS"
	}
	return brokerTrafficRow{
		UUID:             fmt.Sprintf("%08x-1f4b-4c7a-9e21-%012x", i, i),
		PodName:          fmt.Sprintf("kguardian-broker-7d9f8b6c5d-%05x", i),
		PodNamespace:     "kguardian",
		PodIP:            fmt.Sprintf("10.244.%d.%d", i%256, (i/256)%256),
		PodPort:          "8080",
		IPProtocol:       "TCP",
		TrafficType:      trafficType,
		TrafficInOutIP:   fmt.Sprintf("10.244.%d.%d", (i/7)%256, (i/11)%256),
		TrafficInOutPort: "443",
		Decision:         "ALLOW",
		TimeStamp:        "2026-09-07T12:00:00",
		PeerKind:         "pod",
		PeerNamespace:    "kube-system",
		PeerName:         fmt.Sprintf("coredns-5d78c9869d-%05x", i),
		PeerUID:          fmt.Sprintf("%08x-9a3c-4d1e-b8f2-%012x", i, i),
		PeerWorkloadKind: "Deployment",
		PeerWorkloadName: "coredns",
		PeerResolvedAt:   "2026-09-07T12:00:01",
	}
}

func trafficRowsJSON(t *testing.T, n int) []byte {
	t.Helper()
	rows := make([]brokerTrafficRow, n)
	for i := range rows {
		rows[i] = representativeTrafficRow(i)
	}
	body, err := json.Marshal(rows)
	if err != nil {
		t.Fatalf("marshal rows: %v", err)
	}
	return body
}

// serveBroker points the package's broker client at a server that answers
// every request with handler, for the duration of the test.
func serveBroker(t *testing.T, handler http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(handler)
	origURL, origTok := BrokerBaseURL, BrokerAuthToken
	BrokerBaseURL, BrokerAuthToken = srv.URL, ""
	t.Cleanup(func() {
		BrokerBaseURL, BrokerAuthToken = origURL, origTok
		srv.Close()
	})
}

// captureLog redirects the global logger into a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	orig := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = orig })
	return &buf
}

// TestGetPodTraffic_AtBrokerRowCeiling is the regression test for the pod
// that got no policy: the broker returns up to 20,000 rows for one pod, that
// response is larger than the old 10 MiB read cap, and the cap cut it off so
// the JSON no longer parsed. Every row must arrive.
func TestGetPodTraffic_AtBrokerRowCeiling(t *testing.T) {
	body := trafficRowsJSON(t, brokerPerPodTrafficRowCeiling)
	if len(body) <= maxBrokerResponseBytes {
		t.Fatalf("fixture is %d bytes: it must exceed the %d-byte general cap to exercise the defect", len(body), maxBrokerResponseBytes)
	}
	t.Logf("%d rows = %d bytes (%.1f B/row)", brokerPerPodTrafficRowCeiling, len(body), float64(len(body))/brokerPerPodTrafficRowCeiling)
	serveBroker(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) })
	logs := captureLog(t)

	got, err := getRealPodTraffic("kguardian-broker-7d9f8b6c5d-00000")
	if err != nil {
		t.Fatalf("a pod at the broker's row ceiling must still get its traffic: %v", err)
	}
	if len(got) != brokerPerPodTrafficRowCeiling {
		t.Fatalf("rows: want %d, got %d", brokerPerPodTrafficRowCeiling, len(got))
	}
	last := got[len(got)-1]
	if want := representativeTrafficRow(brokerPerPodTrafficRowCeiling - 1); last.UUID != want.UUID || last.PeerName != want.PeerName {
		t.Errorf("last row did not survive intact: %+v", last)
	}
	// Exactly the ceiling is what a broker with the ceiling returns for a
	// pod that has more (newest rows only), so the operator is told the
	// policy may be missing older flows.
	if !strings.Contains(logs.String(), `"level":"warn"`) || !strings.Contains(logs.String(), "review it before enforcing") {
		t.Errorf("no warning for a pod at the row ceiling; log was: %s", logs.String())
	}
}

// TestGetPodTraffic_UncappedBrokerIsNotCalledTruncated: a broker older than
// v1.13.1 has no per-pod ceiling and returns every row. More rows than the
// ceiling therefore means nothing was cut, and the log must not say the
// broker returned only the newest 20,000.
func TestGetPodTraffic_UncappedBrokerIsNotCalledTruncated(t *testing.T) {
	const rows = brokerPerPodTrafficRowCeiling + brokerPerPodTrafficRowCeiling/2
	body := trafficRowsJSON(t, rows)
	serveBroker(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) })
	logs := captureLog(t)

	got, err := getRealPodTraffic("web-1")
	if err != nil || len(got) != rows {
		t.Fatalf("want all %d rows, got %d, err %v", rows, len(got), err)
	}
	if logs.Len() != 0 {
		t.Errorf("all %d rows arrived, so nothing may be reported as cut off; log was: %s", rows, logs.String())
	}
}

// TestGetPodTraffic_BelowCeilingDoesNotWarn keeps the ceiling warning off
// the ordinary pod.
func TestGetPodTraffic_BelowCeilingDoesNotWarn(t *testing.T) {
	body := trafficRowsJSON(t, 100)
	serveBroker(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) })
	logs := captureLog(t)

	got, err := getRealPodTraffic("web-1")
	if err != nil || len(got) != 100 {
		t.Fatalf("want 100 rows, got %d, err %v", len(got), err)
	}
	if logs.Len() != 0 {
		t.Errorf("unexpected log output for an ordinary pod: %s", logs.String())
	}
}

// TestPodTrafficRowBound derives maxPodTrafficRowJSONBytes instead of
// asserting it: a row with every field at its widest still fits. Names are
// DNS subdomains (253) or labels (63), an address is at most 45 characters
// (an IPv4-mapped IPv6 literal), and the broker's timestamps carry at most
// nanoseconds.
func TestPodTrafficRowBound(t *testing.T) {
	const (
		subdomain = 253
		label     = 63
		address   = "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255"
		timestamp = "2026-09-07T12:00:00.123456789"
		uid       = "ffffffff-ffff-ffff-ffff-ffffffffffff"
	)
	dropCause, synRetries := "policy-governs", int32(-2147483648)
	widest := brokerTrafficRow{
		UUID:             uid,
		PodName:          strings.Repeat("p", subdomain),
		PodNamespace:     strings.Repeat("n", label),
		PodIP:            address,
		PodPort:          "65535",
		IPProtocol:       "UNKNOWN(255)", // controller/src/network.rs proto_to_string, its widest output
		TrafficType:      "INGRESS",
		TrafficInOutIP:   address,
		TrafficInOutPort: "65535",
		Decision:         "ALLOW",
		TimeStamp:        timestamp,
		PeerKind:         "service",
		PeerNamespace:    strings.Repeat("n", label),
		PeerName:         strings.Repeat("p", subdomain),
		PeerUID:          uid,
		PeerWorkloadKind: strings.Repeat("K", label),
		PeerWorkloadName: strings.Repeat("w", subdomain),
		PeerResolvedAt:   timestamp,
		DropCause:        &dropCause,
		SynRetries:       &synRetries,
	}
	row, err := json.Marshal(widest)
	if err != nil {
		t.Fatal(err)
	}
	// +1 for the comma (or closing bracket) that follows each row.
	if len(row)+1 > maxPodTrafficRowJSONBytes {
		t.Fatalf("widest row is %d bytes, over maxPodTrafficRowJSONBytes (%d): the per-pod bound no longer covers the broker's row ceiling",
			len(row)+1, maxPodTrafficRowJSONBytes)
	}
	t.Logf("widest row = %d bytes; bound = %d", len(row)+1, maxPodTrafficRowJSONBytes)
}

// TestGetPodTraffic_OverBoundIsExplicit: a response past even the per-pod
// bound is refused with an error that names the pod, the limit and the
// remedy. It used to surface as "unexpected end of JSON input".
func TestGetPodTraffic_OverBoundIsExplicit(t *testing.T) {
	// Valid JSON all the way through, so only the size can be the failure.
	chunk := trafficRowsJSON(t, 1000)
	chunk = chunk[1 : len(chunk)-1] // rows without the enclosing brackets
	chunks := maxPodTrafficResponseBytes/len(chunk) + 1
	serveBroker(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("["))
		for i := 0; i < chunks; i++ {
			if i > 0 {
				_, _ = w.Write([]byte(","))
			}
			if _, err := w.Write(chunk); err != nil {
				return // the client stopped reading at its bound
			}
		}
		_, _ = w.Write([]byte("]"))
	})
	captureLog(t)

	got, err := getRealPodTraffic("web-1")
	if got != nil {
		t.Fatalf("an over-bound response must yield no rows, got %d", len(got))
	}
	if !errors.Is(err, ErrResponseTooLarge) {
		t.Fatalf("want ErrResponseTooLarge, got %v", err)
	}
	var tooLarge *ResponseTooLargeError
	if !errors.As(err, &tooLarge) || tooLarge.Limit != maxPodTrafficResponseBytes {
		t.Errorf("want a ResponseTooLargeError carrying the per-pod limit, got %v", err)
	}
	// The remedy named is the one that exists: a broker from v1.13.1 caps a
	// pod at the row ceiling, which fits the bound. The error does not
	// claim to know that the CLI is the older side.
	for _, want := range []string{`pod "web-1"`, fmt.Sprint(maxPodTrafficResponseBytes), "no policy is generated", "v1.13.1", fmt.Sprint(brokerPerPodTrafficRowCeiling), "upgrade it"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error must mention %q: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "kubectl-kguardian release") {
		t.Errorf("error must not tell the operator to upgrade the CLI: %v", err)
	}
}

// TestGetPodTraffic_TimeoutNamesPodAndBytes: when the body does not arrive
// in time, the error says which pod and how much of it did arrive. It used
// to be the bare client error, "context deadline exceeded (Client.Timeout
// or context cancellation while reading body)".
func TestGetPodTraffic_TimeoutNamesPodAndBytes(t *testing.T) {
	body := trafficRowsJSON(t, 100)
	arrived := body[:len(body)/2]
	serveBroker(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		_, _ = w.Write(arrived)
		w.(http.Flusher).Flush()
		<-r.Context().Done() // stall until the client gives up
	})
	orig := podTrafficHTTPClient.Timeout
	podTrafficHTTPClient.Timeout = 300 * time.Millisecond
	t.Cleanup(func() { podTrafficHTTPClient.Timeout = orig })
	captureLog(t)

	got, err := getRealPodTraffic("web-1")
	if got != nil || err == nil {
		t.Fatalf("a body cut off by the timeout must be an error, got %d rows, err %v", len(got), err)
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		t.Errorf("the error must still be recognisable as a timeout: %v", err)
	}
	for _, want := range []string{`pod "web-1"`, fmt.Sprintf("%d bytes", len(arrived)), "300ms"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error must mention %q: %v", want, err)
		}
	}
}

// TestGetPodTraffic_HungBrokerIsNotWaitedOnForTheBodyTimeout: the longer
// timeout is for a body that is arriving. A broker that never starts
// answering is given up on after the header timeout, as before.
func TestGetPodTraffic_HungBrokerIsNotWaitedOnForTheBodyTimeout(t *testing.T) {
	serveBroker(t, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	transport, ok := podTrafficHTTPClient.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("podTrafficHTTPClient has no *http.Transport to carry a header timeout: %T", podTrafficHTTPClient.Transport)
	}
	if transport.ResponseHeaderTimeout != brokerHTTPClient.Timeout {
		t.Errorf("header timeout: want brokerHTTPClient's %s, got %s", brokerHTTPClient.Timeout, transport.ResponseHeaderTimeout)
	}
	origHeader, origTotal := transport.ResponseHeaderTimeout, podTrafficHTTPClient.Timeout
	transport.ResponseHeaderTimeout, podTrafficHTTPClient.Timeout = 200*time.Millisecond, time.Minute
	t.Cleanup(func() { transport.ResponseHeaderTimeout, podTrafficHTTPClient.Timeout = origHeader, origTotal })
	captureLog(t)

	start := time.Now()
	_, err := getRealPodTraffic("web-1")
	if err == nil || !strings.Contains(err.Error(), "timeout awaiting response headers") {
		t.Fatalf("want the header timeout, got %v", err)
	}
	if !strings.Contains(err.Error(), "/pod/traffic/web-1") {
		t.Errorf("error must name the pod's request: %v", err)
	}
	if waited := time.Since(start); waited > 10*time.Second {
		t.Errorf("waited %s for a broker that never answered", waited)
	}
}

// TestRowCeilingMatchesTheBroker ties brokerPerPodTrafficRowCeiling to the
// Rust constant it mirrors. maxPodTrafficResponseBytes and the ceiling
// warning are both derived from it, so a broker that raises its ceiling
// without this constant following would bring back the pod that gets no
// policy.
//
// Skipped only where there is no broker/ directory beside the module at all
// (a module-only checkout). With broker/ present, a missing file or a
// missing constant is a failure: the ceiling was moved or renamed, and the
// tie has to follow it instead of going quiet.
func TestRowCeilingMatchesTheBroker(t *testing.T) {
	const (
		brokerDir = "../../../broker"
		src       = brokerDir + "/src/get.rs"
	)
	if _, err := os.Stat(brokerDir); errors.Is(err, fs.ErrNotExist) {
		t.Skipf("%s is not present (module-only checkout): nothing to compare with", brokerDir)
	} else if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(src)
	if errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s is gone although %s exists: find where the per-pod row ceiling went and point this test (and the path filter in .github/workflows/advisor-test.yaml) at it", src, brokerDir)
	}
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`const PER_POD_TRAFFIC_ROW_CEILING:\s*i64\s*=\s*([0-9_]+)\s*;`).FindSubmatch(raw)
	if m == nil {
		t.Fatalf("%s no longer declares `const PER_POD_TRAFFIC_ROW_CEILING: i64 = <n>;`: find where the per-pod row ceiling went and point this test at it", src)
	}
	broker, err := strconv.ParseInt(strings.ReplaceAll(string(m[1]), "_", ""), 10, 64)
	if err != nil {
		t.Fatalf("PER_POD_TRAFFIC_ROW_CEILING = %q: %v", m[1], err)
	}
	if broker != brokerPerPodTrafficRowCeiling {
		t.Fatalf("the broker's PER_POD_TRAFFIC_ROW_CEILING is %d and the advisor's brokerPerPodTrafficRowCeiling is %d: change them together",
			broker, brokerPerPodTrafficRowCeiling)
	}
}

// TestBrokerReads_OverLimitIsExplicit covers the other reads that share
// maxBrokerResponseBytes. Each is served a well-formed document larger than
// the limit; each must report the size, not a JSON parse error.
func TestBrokerReads_OverLimitIsExplicit(t *testing.T) {
	pad := strings.Repeat("a", maxBrokerResponseBytes)
	object := []byte(`{"pad":"` + pad + `"}`)
	array := []byte(`[{"pad":"` + pad + `"}]`)

	cases := []struct {
		name string
		body []byte
		read func() error
	}{
		{"GetPodSpec", object, func() error { _, err := getRealPodSpec("10.0.0.1"); return err }},
		{"GetPods", array, func() error { _, err := getRealPods(); return err }},
		{"GetSvcSpec", object, func() error { _, err := getRealSvcSpec("10.96.0.1"); return err }},
		{"GetPodSysCall", array, func() error { _, err := GetPodSysCall("web-1"); return err }},
		{"GetComputeFindings", object, func() error { _, _, err := getRealComputeFindings("", ""); return err }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serveBroker(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(tc.body) })
			captureLog(t)

			err := tc.read()
			if !errors.Is(err, ErrResponseTooLarge) {
				t.Fatalf("want ErrResponseTooLarge, got %v", err)
			}
			if !strings.Contains(err.Error(), fmt.Sprint(maxBrokerResponseBytes)) {
				t.Errorf("error must name the limit: %v", err)
			}
		})
	}
}

// TestLimitBody pins the boundary: exactly limit bytes is a complete read,
// one byte more is an error, through both ways the callers consume a body.
func TestLimitBody(t *testing.T) {
	const limit = 64
	exact := `{"pad":"` + strings.Repeat("a", limit-len(`{"pad":""}`)) + `"}`
	over := `{"pad":"` + strings.Repeat("a", limit-len(`{"pad":""}`)+1) + `"}`
	if len(exact) != limit || len(over) != limit+1 {
		t.Fatalf("fixture sizes: exact=%d over=%d", len(exact), len(over))
	}

	got, err := io.ReadAll(limitBody(strings.NewReader(exact), limit))
	if err != nil || string(got) != exact {
		t.Errorf("ReadAll at the limit: got %d bytes, err %v", len(got), err)
	}
	var v map[string]string
	if err := json.NewDecoder(limitBody(strings.NewReader(exact), limit)).Decode(&v); err != nil {
		t.Errorf("Decode at the limit: %v", err)
	}

	if _, err := io.ReadAll(limitBody(strings.NewReader(over), limit)); !errors.Is(err, ErrResponseTooLarge) {
		t.Errorf("ReadAll one byte over: want ErrResponseTooLarge, got %v", err)
	}
	err = json.NewDecoder(limitBody(strings.NewReader(over), limit)).Decode(&v)
	var tooLarge *ResponseTooLargeError
	if !errors.As(err, &tooLarge) || tooLarge.Limit != limit {
		t.Errorf("Decode one byte over: want a ResponseTooLargeError with limit %d, got %v", limit, err)
	}
}
