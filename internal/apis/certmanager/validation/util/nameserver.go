/*
Copyright 2020 The cert-manager Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package util

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

var defaultRFC2136Port = "53"

// ValidNameserver validates the given nameserver for the RFC2136 provider, returning the sanitized nameserver - if valid - in the form "<host>:<port>".
func ValidNameserver(nameserver string) (string, error) {
	nameserver = strings.TrimSpace(nameserver)

	if nameserver == "" {
		return "", fmt.Errorf("RFC2136 nameserver missing")
	}

	// SplitHostPort Behavior
	// nameserver          host                port    err
	// 8.8.8.8             ""                  ""      missing port in address
	// 8.8.8.8:            "8.8.8.8"           ""      <nil>
	// 8.8.8.8.8:53        "8.8.8.8.8"         53      <nil>
	// [2001:db8::1]       ""                  ""      missing port in address
	// [2001:db8::1]:      "2001:db8::1"       ""      <nil>
	// [2001:db8::1]:53    "2001:db8::1"       53      <nil>
	// nameserver.com      ""                  ""      missing port in address
	// nameserver.com:     "nameserver.com"    ""      <nil>
	// nameserver.com:53   "nameserver.com"    53      <nil>
	// :53                 ""                  53      <nil>
	host, port, err := net.SplitHostPort(nameserver)
	if err != nil {
		if !strings.Contains(err.Error(), "missing port") {
			return "", fmt.Errorf("RFC2136 nameserver is invalid: %w", err)
		}
		// No port was given. Only an enclosed IP address may use brackets
		// here, e.g. [2001:db8::1]. Trimming every leading and trailing
		// bracket would also accept [example.com] and [[2001:db8::1]].
		// net.JoinHostPort expects an IPv6 address to be unenclosed.
		if strings.HasPrefix(nameserver, "[") {
			if len(nameserver) < 3 || !strings.HasSuffix(nameserver, "]") || net.ParseIP(nameserver[1:len(nameserver)-1]) == nil {
				return "", fmt.Errorf("RFC2136 nameserver is invalid: %v", nameserver)
			}
			host = nameserver[1 : len(nameserver)-1]
		} else {
			host = nameserver
		}
	}

	if host == "" {
		return "", fmt.Errorf("RFC2136 nameserver has no host defined, %v", nameserver)
	}
	if !validNameserverHost(host) {
		return "", fmt.Errorf("RFC2136 nameserver has an invalid host, %v", nameserver)
	}

	if port == "" {
		port = defaultRFC2136Port
	} else if !validNameserverPort(port) {
		return "", fmt.Errorf("RFC2136 nameserver has an invalid port, %v", nameserver)
	}

	return net.JoinHostPort(host, port), nil
}

// validNameserverHost reports whether host can be a nameserver host. It does
// not try to fully validate hostnames, which may be single labels or end in a
// dot, but rejects values that can never resolve, such as a host containing
// spaces or leftover brackets.
func validNameserverHost(host string) bool {
	return host != "" && !strings.ContainsAny(host, " \t\r\n[]")
}

// validNameserverPort reports whether port is a usable TCP/UDP port number.
// net.SplitHostPort alone accepts any string here, so values such as "abc",
// "0" and "99999" used to pass validation and only fail when the DNS client
// tried to dial the nameserver.
func validNameserverPort(port string) bool {
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

// ValidDNS01Nameserver validates a DNS01 nameserver entry. Each entry must be
// either <ip address>:<port> for plain DNS or https://<host> for DNS-over-HTTPS (RFC 8484).
func ValidDNS01Nameserver(nameserver string) error {
	if strings.HasPrefix(nameserver, "https://") {
		u, err := url.ParseRequestURI(nameserver)
		if err != nil || !validNameserverHost(u.Hostname()) ||
			(u.Port() != "" && !validNameserverPort(u.Port())) {
			return fmt.Errorf("must be in the format https://<DoH RFC 8484 server address>")
		}
		return nil
	}
	host, port, err := net.SplitHostPort(nameserver)
	if err != nil || !validNameserverHost(host) || !validNameserverPort(port) {
		return fmt.Errorf("must be in the format <ip address>:<port>")
	}
	return nil
}
