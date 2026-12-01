package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/LatticeNet/lattice-sdk/model"
)

const (
	defaultDockerSocket    = "/var/run/docker.sock"
	maxDockerResponseBytes = 2 << 20
	dockerRequestTimeout   = 3 * time.Second
)

// DockerContainerSummary is the strict allowlist of fields decoded from Docker
// Engine's `GET /containers/json`. This collector intentionally NEVER calls
// `/containers/{id}/json` (inspect), which exposes container `Env` secrets.
type DockerContainerSummary struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	State  string            `json:"State"`
	Status string            `json:"Status"`
	Labels map[string]string `json:"Labels"`
	Ports  []DockerPort      `json:"Ports"`
}

type DockerPort struct {
	IP          string `json:"IP,omitempty"`
	PrivatePort int    `json:"PrivatePort"`
	PublicPort  int    `json:"PublicPort,omitempty"`
	Type        string `json:"Type"`
}

// DockerFetcher reads the raw JSON response of `GET /containers/json`.
// Production uses a GET-only Unix-socket client; tests inject fixtures.
type DockerFetcher func(ctx context.Context) ([]byte, error)

// FetchDockerContainersUnix performs a strict read-only `GET /containers/json`
// over socketPath. Returns (nil, os.ErrNotExist) when the socket is absent.
func FetchDockerContainersUnix(ctx context.Context, socketPath string) ([]byte, error) {
	if socketPath == "" {
		socketPath = defaultDockerSocket
	}
	if _, err := os.Stat(socketPath); err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dctx, "unix", socketPath)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Timeout:   dockerRequestTimeout,
		Transport: transport,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json?all=1", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker /containers/json status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxDockerResponseBytes))
}

// DockerCollector discovers running/stopped Docker containers via read-only
// `GET /containers/json` without reading container environment variables.
// Only `org.latticenet.service.*` labels are forwarded; arbitrary labels are
// dropped so third-party secrets embedded in Docker labels cannot leak.
type DockerCollector struct {
	SocketPath string
	Fetcher    DockerFetcher
	Interval   time.Duration
	FactTTL    time.Duration
}

func (c DockerCollector) Name() string { return "docker" }

func (c DockerCollector) Cadence() time.Duration {
	if c.Interval > 0 {
		return c.Interval
	}
	return 60 * time.Second
}

func (c DockerCollector) TTL() time.Duration {
	if c.FactTTL > 0 {
		return c.FactTTL
	}
	return 300 * time.Second
}

func (c DockerCollector) Collect(ctx context.Context, nodeID string, at time.Time, _ *CommandCache) (model.FactBatch, error) {
	fetch := c.Fetcher
	if fetch == nil {
		sock := c.SocketPath
		if sock == "" {
			sock = defaultDockerSocket
		}
		fetch = func(fctx context.Context) ([]byte, error) {
			return FetchDockerContainersUnix(fctx, sock)
		}
	}
	ttlSec := int(c.TTL().Seconds())
	nodeEntityID := "node:" + nodeID

	raw, err := fetch(ctx)
	if err != nil {
		if os.IsNotExist(err) {
			// Host has no Docker daemon: report an empty clean batch, never an error.
			return model.FactBatch{
				NodeID:     nodeID,
				Collector:  c.Name(),
				Schema:     model.GraphSchemaV1,
				ObservedAt: at.UTC(),
				TTLSec:     ttlSec,
			}, nil
		}
		return model.FactBatch{}, err
	}

	var containers []DockerContainerSummary
	if err := json.Unmarshal(raw, &containers); err != nil {
		return model.FactBatch{}, fmt.Errorf("decode docker containers: %w", err)
	}

	sort.Slice(containers, func(i, j int) bool { return containers[i].ID < containers[j].ID })

	entities := make([]model.GraphEntity, 0, len(containers))
	edges := make([]model.GraphEdge, 0, len(containers))
	facts := make([]model.GraphFact, 0, len(containers))

	for _, ctr := range containers {
		shortID := ctr.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		name := shortID
		if len(ctr.Names) > 0 {
			trimmed := strings.TrimPrefix(strings.TrimSpace(ctr.Names[0]), "/")
			if trimmed != "" {
				name = trimmed
			}
		}
		seg := sanitizeEntitySegment(name)
		entityID := truncateString(fmt.Sprintf("container:%s/%s", nodeID, seg), 192)

		labels := map[string]string{
			"image": truncateString(ctr.Image, 256),
			"state": truncateString(ctr.State, 256),
		}
		// Forward ONLY explicitly namespaced Lattice metadata labels.
		for k, v := range ctr.Labels {
			if strings.HasPrefix(k, "org.latticenet.service.") && len(labels) < 32 {
				sub := sanitizeEntitySegment(strings.TrimPrefix(k, "org.latticenet.service."))
				lkey := "lattice." + sub
				if sub != "unknown" && len(lkey) <= 64 && len(v) <= 128 {
					labels[lkey] = v
				}
			}
		}

		entities = append(entities, model.GraphEntity{
			ID:     entityID,
			Kind:   "container",
			Name:   truncateString(name, 192),
			Labels: labels,
		})
		edges = append(edges, model.GraphEdge{
			From: entityID,
			To:   nodeEntityID,
			Rel:  "runs_on",
		})

		ports := make([]string, 0, len(ctr.Ports))
		for _, p := range ctr.Ports {
			if p.PublicPort > 0 {
				ports = append(ports, fmt.Sprintf("%s/%s:%d->%d", p.Type, p.IP, p.PublicPort, p.PrivatePort))
			} else {
				ports = append(ports, fmt.Sprintf("%s/%d", p.Type, p.PrivatePort))
			}
		}
		sort.Strings(ports)
		stateJSON, _ := json.Marshal(struct {
			State string   `json:"state"`
			Image string   `json:"image"`
			Ports []string `json:"ports,omitempty"`
		}{
			State: ctr.State,
			Image: ctr.Image,
			Ports: ports,
		})
		facts = append(facts, model.GraphFact{
			Entity: entityID,
			Key:    "service.state",
			Value:  stateJSON,
			TTLSec: ttlSec,
		})
	}

	return model.FactBatch{
		NodeID:     nodeID,
		Collector:  c.Name(),
		Schema:     model.GraphSchemaV1,
		ObservedAt: at.UTC(),
		TTLSec:     ttlSec,
		Entities:   entities,
		Edges:      edges,
		Facts:      facts,
	}, nil
}
