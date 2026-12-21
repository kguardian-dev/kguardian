package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	log "github.com/rs/zerolog/log"

	v1 "k8s.io/api/core/v1"
)

type PodTraffic struct {
	UUID string `yaml:"uuid" json:"uuid"`
	// Source pod fields - represent the target pod for which we're generating the policy
	SrcPodName   string `yaml:"pod_name" json:"pod_name"`           // Name of the target pod
	SrcIP        string `yaml:"pod_ip" json:"pod_ip"`               // IP of the target pod
	SrcNamespace string `yaml:"pod_namespace" json:"pod_namespace"` // Namespace of the target pod
	SrcPodPort   string `yaml:"pod_port" json:"pod_port"`           // Port on the target pod (used for INGRESS rules)

	// Traffic metadata
	TrafficType string `yaml:"traffic_type" json:"traffic_type"` // "INGRESS" or "EGRESS" relative to the target pod

	// Destination/peer fields - represent the remote entity communicating with the target pod
	DstIP   string `yaml:"traffic_in_out_ip" json:"traffic_in_out_ip"`     // IP of the peer (external entity)
	DstPort string `yaml:"traffic_in_out_port" json:"traffic_in_out_port"` // Port on the peer (used for EGRESS rules)

	Protocol v1.Protocol `yaml:"ip_protocol" json:"ip_protocol"` // Network protocol (TCP, UDP, etc.)

	// TimeStamp is when the flow was first observed, in the broker's naive
	// UTC form ("2026-07-23T10:00:00[.ffffff]"). It is the instant the
	// start-time guard compares a peer pod's StartedAt against.
	TimeStamp string `yaml:"time_stamp,omitempty" json:"time_stamp,omitempty"`

	// Peer identity resolved by the broker AT INGEST (broker-api-v4). When
	// PeerKind is non-empty the generators use it verbatim and never look the
	// IP up again — pod IPs are recycled, so a by-IP lookup at generation time
	// can name a pod that did not exist when the flow happened. Empty on rows
	// written before the upgrade, on external peers, and on flows whose peer
	// spec never arrived: those fall back to the guarded by-IP resolution.
	PeerKind         string `yaml:"peer_kind,omitempty" json:"peer_kind,omitempty"` // pod | node | service | ""
	PeerNamespace    string `yaml:"peer_namespace,omitempty" json:"peer_namespace,omitempty"`
	PeerName         string `yaml:"peer_name,omitempty" json:"peer_name,omitempty"`
	PeerUID          string `yaml:"peer_uid,omitempty" json:"peer_uid,omitempty"`
	PeerWorkloadKind string `yaml:"peer_workload_kind,omitempty" json:"peer_workload_kind,omitempty"`
	PeerWorkloadName string `yaml:"peer_workload_name,omitempty" json:"peer_workload_name,omitempty"`
	PeerResolvedAt   string `yaml:"peer_resolved_at,omitempty" json:"peer_resolved_at,omitempty"`
}

type PodDetail struct {
	UUID      string `yaml:"uuid" json:"uuid"`
	PodIP     string `yaml:"pod_ip" json:"pod_ip"`
	Name      string `yaml:"pod_name" json:"pod_name"`
	Namespace string `yaml:"pod_namespace" json:"pod_namespace"`
	Pod       v1.Pod `yaml:"pod_obj" json:"pod_obj"`
	// NodeName and WorkloadName are the broker's flat copies of the
	// scheduling node and the owning workload (Deployment/DaemonSet/...).
	// Both are optional on the wire; the generators fall back to the
	// manifest / pod name when they are empty.
	NodeName     string `yaml:"node_name,omitempty" json:"node_name,omitempty"`
	WorkloadName string `yaml:"workload_name,omitempty" json:"workload_name,omitempty"`
	IsDead       bool   `yaml:"is_dead,omitempty" json:"is_dead,omitempty"`
	// WorkloadKind is the kind of the top-level controller that owns the pod
	// (Deployment, StatefulSet, DaemonSet, CronJob, ...), beside WorkloadName.
	// Empty for a bare pod or a row written by an older controller.
	WorkloadKind string `yaml:"workload_kind,omitempty" json:"workload_kind,omitempty"`
	// WorkloadSelectorLabels is the owning workload's spec.selector.matchLabels,
	// which the controller stores for Deployment, StatefulSet and DaemonSet
	// pods. Nil for any other pod, and for a stored value that is not a
	// non-empty map of strings (see SelectorLabels).
	WorkloadSelectorLabels SelectorLabels `yaml:"workload_selector_labels,omitempty" json:"workload_selector_labels,omitempty"`
	// HostNetwork mirrors pod_details.host_network: true when the pod runs
	// with spec.hostNetwork (its IP is the node IP), false for a normal
	// pod-network pod, nil when the broker does not know (row written by an
	// old controller). nil MUST leave generator behaviour unchanged.
	HostNetwork *bool `yaml:"host_network,omitempty" json:"host_network,omitempty"`
	// PodIPs lists every address the pod holds (dual-stack); PodIP is the
	// first. A peer lookup matches either.
	PodIPs []string `yaml:"pod_ips,omitempty" json:"pod_ips,omitempty"`
	// TimeStamp is when the broker last wrote this record (naive UTC).
	TimeStamp string `yaml:"time_stamp,omitempty" json:"time_stamp,omitempty"`
	// StartedAt is pod_details.started_at — status.startTime captured when
	// the spec was posted, naive UTC. Empty = unknown (row written by an
	// older broker or a manifest without status.startTime); an unknown start
	// is never excluded by the start-time guard.
	StartedAt string `yaml:"started_at,omitempty" json:"started_at,omitempty"`
}

// SelectorLabels is pod_details.workload_selector_labels as the broker serves
// it.
type SelectorLabels map[string]string

// UnmarshalJSON accepts a non-empty JSON object whose values are all strings
// and reads anything else (null, an array, an object with a non-string
// value) as no selector. The column is free-form JSON on the broker, so one
// malformed record must not fail the decode of the whole /pod/info listing;
// and a selector is used whole or not at all, because dropping the entries
// that do not parse would leave one that matches more pods.
func (l *SelectorLabels) UnmarshalJSON(b []byte) error {
	*l = nil
	var raw map[string]interface{}
	if err := json.Unmarshal(b, &raw); err != nil || len(raw) == 0 {
		return nil
	}
	labels := make(SelectorLabels, len(raw))
	for k, v := range raw {
		s, ok := v.(string)
		if !ok {
			return nil
		}
		labels[k] = s
	}
	*l = labels
	return nil
}

type SvcDetail struct {
	SvcIp        string     `yaml:"svc_ip" json:"svc_ip"`
	SvcName      string     `yaml:"svc_name" json:"svc_name"`
	SvcNamespace string     `yaml:"svc_namespace" json:"svc_namespace"`
	Service      v1.Service `yaml:"service_spec" json:"service_spec"`
}

// BrokerBaseURL is the base URL of the kguardian broker. It defaults to the
// port-forward target the kubectl-plugin CLI sets up (a forward to
// localhost:9090).
//
// BrokerBaseURL and BrokerAuthToken are configure-once values: the CLI sets
// them before its first broker call and only reads them afterwards, so
// concurrent broker calls need no synchronisation.
var BrokerBaseURL = "http://127.0.0.1:9090"

// BrokerAuthToken, when non-empty, is sent as a Bearer token on every broker
// request. With broker.auth.enabled the broker refuses unauthenticated data
// requests; the CLI takes the read token from KGUARDIAN_BROKER_TOKEN,
// BROKER_AUTH_TOKEN or --broker-token-file (see cmd/root.go).
var BrokerAuthToken = ""

// maxBrokerResponseBytes bounds a broker response body (10 MiB) so an
// oversized or hostile response cannot exhaust memory. A longer body is
// refused with ErrResponseTooLarge (see limitBody), never cut off at the
// bound and parsed.
const maxBrokerResponseBytes = 10 * 1024 * 1024

// GET /pod/traffic/{name} gets its own bound, sized from what the broker can
// return for one pod rather than chosen independently of it.
//
// A broker from brokerPerPodCeilingSince on returns at most
// brokerPerPodTrafficRowCeiling rows, newest first. A typical row is about
// 600 B of JSON, so a pod at the ceiling is over maxBrokerResponseBytes
// (TestGetPodTraffic_AtBrokerRowCeiling serves that response); under the
// shared bound such a pod got no policy at all. A row with every name,
// address and timestamp at its maximum width is under
// maxPodTrafficRowJSONBytes (TestPodTrafficRowBound builds that row), so the
// product below holds any response such a broker can produce. An older
// broker has no per-pod ceiling and can send more than that.
const (
	// brokerPerPodTrafficRowCeiling mirrors PER_POD_TRAFFIC_ROW_CEILING in
	// broker/src/get.rs. TestRowCeilingMatchesTheBroker fails when the two
	// differ.
	brokerPerPodTrafficRowCeiling = 20_000
	// brokerPerPodCeilingSince is the first broker release with the ceiling.
	brokerPerPodCeilingSince   = "v1.13.1"
	maxPodTrafficRowJSONBytes  = 2048
	maxPodTrafficResponseBytes = brokerPerPodTrafficRowCeiling * maxPodTrafficRowJSONBytes
)

// brokerHTTPClient bounds every broker call with a timeout so a hung broker
// can't pin a goroutine until the serve WriteTimeout fires.
var brokerHTTPClient = &http.Client{Timeout: 30 * time.Second}

// podTrafficTimeout bounds one GET /pod/traffic/{name}, body included.
// brokerHTTPClient's 30 s is sized for small answers: within it the 12 MB of
// a pod at the row ceiling has to arrive at about 400 KB/s, which a
// port-forward does not always manage. Five minutes lets that body arrive at
// about 41 KB/s, and a body of the full maxPodTrafficResponseBytes at about
// 137 KB/s.
const podTrafficTimeout = 5 * time.Minute

// podTrafficHTTPClient is the client for the per-pod traffic read. Only the
// body gets the longer podTrafficTimeout: the broker still has to start
// answering within brokerHTTPClient's timeout, so one that hangs is given up
// on as soon as it was before.
var podTrafficHTTPClient = &http.Client{
	Timeout:   podTrafficTimeout,
	Transport: headerTimeoutTransport(brokerHTTPClient.Timeout),
}

// headerTimeoutTransport is the default transport with a limit on the wait
// for response headers.
func headerTimeoutTransport(d time.Duration) http.RoundTripper {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return http.DefaultTransport
	}
	t := base.Clone()
	t.ResponseHeaderTimeout = d
	return t
}

// brokerGet performs an authenticated, timeout-bounded GET against the broker.
// path is the URL path (already escaped by the caller) appended to
// BrokerBaseURL. Callers are responsible for closing the returned body.
func brokerGet(path string) (*http.Response, error) {
	return brokerGetWith(brokerHTTPClient, path)
}

// brokerGetWith is brokerGet through the given client.
func brokerGetWith(client *http.Client, path string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, BrokerBaseURL+path, nil)
	if err != nil {
		return nil, err
	}
	if BrokerAuthToken != "" {
		req.Header.Set("Authorization", "Bearer "+BrokerAuthToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	// 401/403 is an error, never an answer. Several callers read any
	// non-200 as "the broker has no row" (getRealPodSpec returns nil, nil),
	// so a missing token used to turn every peer into an unknown IP and
	// the generated policy pinned ipBlocks instead of podSelectors, with
	// nothing logged above debug.
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		_ = resp.Body.Close()
		return nil, &BrokerAuthError{Status: resp.StatusCode, TokenSet: BrokerAuthToken != ""}
	}
	return resp, nil
}

// BrokerAuthError is returned when the broker refuses a request for lack of
// a valid token (401) or scope (403).
type BrokerAuthError struct {
	Status   int
	TokenSet bool
}

func (e *BrokerAuthError) Error() string {
	if !e.TokenSet {
		return fmt.Sprintf("broker requires authentication (HTTP %d): set KGUARDIAN_BROKER_TOKEN or --broker-token-file to the broker's read token", e.Status)
	}
	return fmt.Sprintf("broker rejected the configured token (HTTP %d): check it is the broker's read token", e.Status)
}

// Function variables for easier mocking in tests
var (
	GetPodTrafficFunc = getRealPodTraffic
	GetPodSpecFunc    = getRealPodSpec
	GetSvcSpecFunc    = getRealSvcSpec
	GetPodsFunc       = getRealPods
)

// GetPods lists every pod the broker knows (GET /pod/info; pod_obj is
// compacted to metadata + spec.hostNetwork). nil, nil when the broker has no
// rows. Used to find the pods backing a Service.
func GetPods() ([]PodDetail, error) {
	return GetPodsFunc()
}

// GetPodTraffic gets pod traffic information
func GetPodTraffic(podName string) ([]PodTraffic, error) {
	return GetPodTrafficFunc(podName)
}

// GetPodSpec gets pod specification
func GetPodSpec(podIP string) (*PodDetail, error) {
	return GetPodSpecFunc(podIP)
}

// GetSvcSpec gets service specification
func GetSvcSpec(svcIP string) (*SvcDetail, error) {
	return GetSvcSpecFunc(svcIP)
}

// Real implementations
func getRealPodTraffic(podName string) ([]PodTraffic, error) {
	// PathEscape the caller-supplied name so a value containing '/', '?', '#'
	// or control chars can't manipulate the broker request path/query.
	resp, err := brokerGetWith(podTrafficHTTPClient, "/pod/traffic/"+url.PathEscape(podName))
	if err != nil {
		log.Error().Err(err).Msg("GetPodTraffic: Error making GET request")
		return nil, err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Error().Err(closeErr).Msg("GetPodTraffic: Error closing response body")
		}
	}()
	// Check the HTTP status code.
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GetPodTraffic: received non-OK HTTP status code: %v", resp.StatusCode)
	}
	var podTraffic []PodTraffic

	body, err := io.ReadAll(limitBody(resp.Body, maxPodTrafficResponseBytes))
	if err != nil {
		var netErr net.Error
		switch {
		case errors.Is(err, ErrResponseTooLarge):
			// Never build a policy from part of the rows. The one known
			// way past the bound is a broker with no per-pod ceiling, so
			// that is the remedy named; which side is older is not
			// something this read can tell.
			err = fmt.Errorf("GetPodTraffic: pod %q: %w, so no policy is generated for this pod. A broker at %s or newer returns at most %d rows for one pod, which fits within this limit; if the broker is older than that, upgrade it",
				podName, err, brokerPerPodCeilingSince, brokerPerPodTrafficRowCeiling)
		case errors.As(err, &netErr) && netErr.Timeout():
			// ReadAll hands back what arrived before the deadline.
			err = fmt.Errorf("GetPodTraffic: pod %q: the broker's response did not finish within %s (%d bytes had arrived): %w",
				podName, podTrafficHTTPClient.Timeout, len(body), err)
		}
		log.Error().Err(err).Msg("GetPodTraffic: Error reading response body")
		return nil, err
	}

	// Parse the JSON response and unmarshal it into the Go struct.
	if err := json.Unmarshal([]byte(body), &podTraffic); err != nil {
		log.Error().Err(err).Msg("GetPodTraffic: Error unmarshal JSON")
		return nil, err
	}

	// If no pod traffic is found, return err
	if len(podTraffic) == 0 {
		return nil, fmt.Errorf("GetPodTraffic: No pod traffic found in database")
	}

	// Exactly the ceiling is what a broker with the ceiling returns for a
	// pod that has more rows: the rest are older flows the policy will not
	// allow. That is the broker's doing, not a read error, but the operator
	// has to know before enforcing the result. More rows than the ceiling
	// came from a broker without one, whole, so there is nothing to report.
	if len(podTraffic) == brokerPerPodTrafficRowCeiling {
		log.Warn().Msgf("GetPodTraffic: pod %s returned exactly %d traffic rows, the most a broker at %s or newer returns for one pod (the newest ones). If the pod has more, flows seen only in older rows are missing from the generated policy: review it before enforcing",
			podName, brokerPerPodTrafficRowCeiling, brokerPerPodCeilingSince)
	}

	return podTraffic, nil
}

// Should we just get the pod spec directly from the cluster and only use the DB for the SaaS version where it contains the pod spec? Would this help with reducing unnecessary chatter?And just let the client do it?
func getRealPodSpec(ip string) (*PodDetail, error) {
	resp, err := brokerGet("/pod/ip/" + url.PathEscape(ip))
	if err != nil {
		log.Error().Err(err).Msg("Error making GET request")
		return nil, err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Error().Err(closeErr).Msg("getRealPodSpec: Error closing response body")
		}
	}()

	// Check the HTTP status code.
	if resp.StatusCode != http.StatusOK {
		log.Debug().Msgf("received non-OK HTTP status code: %v", resp.StatusCode)
		return nil, nil
	}

	var details *PodDetail

	// Parse the JSON response and unmarshal it into the Go struct.
	if err := json.NewDecoder(limitBody(resp.Body, maxBrokerResponseBytes)).Decode(&details); err != nil {
		log.Error().Err(err).Msg("Error decoding JSON")
		return nil, err
	}

	// If no pod details are found, return err
	if details == nil {
		return nil, fmt.Errorf("no pod details found in database")
	}

	return details, nil
}

func getRealPods() ([]PodDetail, error) {
	resp, err := brokerGet("/pod/info")
	if err != nil {
		log.Error().Err(err).Msg("GetPods: Error making GET request")
		return nil, err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Error().Err(closeErr).Msg("GetPods: Error closing response body")
		}
	}()
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GetPods: received non-OK HTTP status code: %v", resp.StatusCode)
	}
	var pods []PodDetail
	if err := json.NewDecoder(limitBody(resp.Body, maxBrokerResponseBytes)).Decode(&pods); err != nil {
		log.Error().Err(err).Msg("GetPods: Error decoding JSON")
		return nil, err
	}
	return pods, nil
}

func getRealSvcSpec(svcIp string) (*SvcDetail, error) {
	resp, err := brokerGet("/svc/ip/" + url.PathEscape(svcIp))
	if err != nil {
		log.Error().Err(err).Msg("Error making GET request")
		return nil, err
	}
	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil {
			log.Error().Err(closeErr).Msg("getRealSvcSpec: Error closing response body")
		}
	}()

	// Check the HTTP status code.
	if resp.StatusCode != http.StatusOK {
		log.Debug().Msgf("received non-OK HTTP status code: %v", resp.StatusCode)
		return nil, nil
	}

	var details SvcDetail

	// Parse the JSON response and unmarshal it into the Go struct.
	if err := json.NewDecoder(limitBody(resp.Body, maxBrokerResponseBytes)).Decode(&details); err != nil {
		log.Error().Err(err).Msg("Error decoding JSON")
		return nil, err
	}

	return &details, nil
}
