package discovery

import (
	"fmt"
	"strings"
	"time"

	"github.com/hashicorp/mdns"
)

const ServiceType = "_cisc468._tcp"

// PeerInfo is a discovered peer.
type PeerInfo struct {
	Addr        string
	Port        int
	Fingerprint string
	Instance    string
}

// Register advertises this node on the LAN.
func Register(instanceName string, port int, txt []string) (func(), error) {
	info, err := mdns.NewMDNSService(instanceName, ServiceType, "", "", port, nil, txt)
	if err != nil {
		return nil, fmt.Errorf("mdns service: %w", err)
	}
	server, err := mdns.NewServer(&mdns.Config{Zone: info})
	if err != nil {
		return nil, fmt.Errorf("mdns register: %w", err)
	}
	return func() { server.Shutdown() }, nil
}

// Browse scans for peers on the LAN for up to timeout duration.
func Browse(localFingerprint string, timeout time.Duration) ([]PeerInfo, error) {
	entries := make(chan *mdns.ServiceEntry, 16)
	var peers []PeerInfo

	done := make(chan struct{})
	go func() {
		defer close(done)
		for e := range entries {
			fp := extractFingerprint(e.InfoFields)
			if fp == localFingerprint {
				continue // skip self
			}
			addr := ""
			if e.AddrV4 != nil {
				addr = e.AddrV4.String()
			} else if e.AddrV6 != nil {
				addr = e.AddrV6.String()
			}
			peers = append(peers, PeerInfo{
				Addr:        addr,
				Port:        e.Port,
				Fingerprint: fp,
				Instance:    e.Name,
			})
		}
	}()

	err := mdns.Query(&mdns.QueryParam{
		Service:     ServiceType,
		Timeout:     timeout,
		Entries:     entries,
		DisableIPv6: false,
	})
	close(entries)
	<-done

	if err != nil {
		return nil, fmt.Errorf("mdns browse: %w", err)
	}
	return peers, nil
}

func extractFingerprint(fields []string) string {
	for _, f := range fields {
		if strings.HasPrefix(f, "fingerprint=") {
			return strings.TrimPrefix(f, "fingerprint=")
		}
	}
	return ""
}

