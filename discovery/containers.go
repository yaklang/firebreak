package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

type dockerContainer struct {
	ID    string `json:"Id"`
	Names []string
	Image string
	State string
	Ports []struct {
		IP                      string
		PrivatePort, PublicPort int
		Type                    string
	}
}

func readContainers(ctx context.Context, endpoint string, dial func(context.Context) (net.Conn, error)) ([]Container, error) {
	transport := &http.Transport{Proxy: nil, DisableKeepAlives: true, MaxResponseHeaderBytes: 16 << 10, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) }}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local-container-engine/containers/json?all=1", nil)
	if err != nil {
		return nil, err
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("container API returned HTTP %d", response.StatusCode)
	}
	const maximum = 4 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maximum {
		return nil, errors.New("container response size limit exceeded")
	}
	var raw []dockerContainer
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, errors.New("container API returned invalid JSON")
	}
	if len(raw) > 2048 {
		return nil, errors.New("container count limit exceeded")
	}
	var result []Container
	for _, item := range raw {
		c := Container{ID: item.ID, Names: item.Names, Image: item.Image, State: item.State, Endpoint: endpoint, Ports: []ContainerPort{}}
		base := item.Image
		if i := strings.Index(base, "@"); i >= 0 {
			base = base[:i]
		}
		if i := strings.LastIndex(base, "/"); i >= 0 {
			base = base[i+1:]
		}
		if i := strings.Index(base, ":"); i >= 0 {
			base = base[:i]
		}
		c.EngineHint = serverEngine(Process{Name: base})
		switch base {
		case "httpd":
			c.EngineHint = "apache"
		case "tomcat":
			c.EngineHint = "tomcat"
		case "redis":
			c.EngineHint = "redis"
		case "mysql":
			c.EngineHint = "mysql"
		case "mongo":
			c.EngineHint = "mongodb"
		case "postgres":
			c.EngineHint = "postgresql"
		}
		for _, p := range item.Ports {
			if p.PrivatePort < 1 || p.PrivatePort > 65535 || p.PublicPort < 0 || p.PublicPort > 65535 {
				continue
			}
			if p.Type != "tcp" && p.Type != "udp" {
				continue
			}
			c.Ports = append(c.Ports, ContainerPort{Address: p.IP, HostPort: p.PublicPort, ContainerPort: p.PrivatePort, Transport: p.Type})
		}
		result = append(result, c)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

func collectContainers(parent context.Context) ([]Container, string, []Finding) {
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	var result []Container
	var findings []Finding
	state := "not_found"
	for _, endpoint := range containerEndpoints() {
		items, err := readContainers(ctx, endpoint, func(ctx context.Context) (net.Conn, error) { return dialContainerEndpoint(ctx, endpoint) })
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			state = "partial"
			findings = append(findings, Finding{Code: "containers_partial", Severity: "warning", Message: "Local container inventory could not be read: " + err.Error()})
			continue
		}
		if state != "partial" {
			state = "complete"
		}
		result = append(result, items...)
	}
	return result, state, findings
}
