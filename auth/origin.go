package auth

import (
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

const maxPort = 65535

var (
	// originPattern splits an origin into scheme, host and port. The scheme's letters are spelled out
	// because case folding would also match U+017F as an s.
	originPattern = regexp.MustCompile(
		`^([Hh][Tt][Tt][Pp][Ss]?)://(\[[0-9A-Fa-f:]+\]|[0-9A-Za-z.-]+)(?::([1-9][0-9]{0,4}))?/?$`)
	labelPattern = regexp.MustCompile(`^[0-9a-z](?:[0-9a-z-]{0,61}[0-9a-z])?$`)
	// numericLabelPattern matches a last label that makes a browser read the host as an IPv4 address.
	numericLabelPattern = regexp.MustCompile(`^(?:[0-9]+|0x[0-9a-f]*)$`)
)

// canonicalOrigin returns an http or https origin with the scheme and host in lower case and no
// default port. It reports false for anything else. The rules are plain ASCII, shared with
// @passflow/node, so an international host name counts only in punycode.
func canonicalOrigin(raw string) (string, bool) {
	parts := originPattern.FindStringSubmatch(raw)
	if parts == nil {
		return "", false
	}
	scheme := strings.ToLower(parts[1])
	host, ok := canonicalHost(strings.ToLower(parts[2]))
	if !ok {
		return "", false
	}
	port := parts[3]
	if number, _ := strconv.Atoi(port); number > maxPort {
		return "", false
	}
	if port == "" || (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		return scheme + "://" + host, true
	}
	return scheme + "://" + host + ":" + port, true
}

// canonicalHost takes a host in lower case, an IPv6 address in its brackets.
func canonicalHost(host string) (string, bool) {
	if strings.HasPrefix(host, "[") {
		addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
		if err != nil || addr.Is4In6() {
			return "", false
		}
		return "[" + addr.String() + "]", true
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return host, true
	}
	if len(host) > 253 {
		return "", false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if !labelPattern.MatchString(label) {
			return "", false
		}
		if len(label) > 3 && label[2:4] == "--" && !strings.HasPrefix(label, "xn--") {
			return "", false
		}
	}
	return host, !numericLabelPattern.MatchString(labels[len(labels)-1])
}
