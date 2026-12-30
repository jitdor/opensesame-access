package internal

import (
	"fmt"
	"net"
	"net/url"
)

// ParseServerURL validates a base URL used to reach the hub.
//
// Clients reach the hub across the internet, so they require HTTPS (the
// signature would otherwise cross the network in the clear); loopback is
// exempted for local testing. Gatekeepers usually reach the hub over the LAN,
// where plain HTTP to a private address is normal — they pass
// allowPrivateHTTP so that case is permitted.
func ParseServerURL(raw string, allowPrivateHTTP bool) (*url.URL, error) {
	if raw == "" {
		return nil, fmt.Errorf("--server is required (base URL of the OpenSesame hub)")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("--server must be a valid URL")
	}

	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		if isLoopbackHost(host) {
			break
		}
		if allowPrivateHTTP && isPrivateHost(host) {
			break
		}
		if allowPrivateHTTP {
			return nil, fmt.Errorf("--server must use https (http allowed only to loopback or a private address)")
		}
		return nil, fmt.Errorf("--server must use https (http allowed only for loopback testing)")
	default:
		return nil, fmt.Errorf("--server must use http or https")
	}
	return u, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isPrivateHost(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsPrivate()
}
