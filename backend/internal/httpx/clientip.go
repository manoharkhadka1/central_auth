package httpx

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

type ctxKey int

const (
	ctxClientIP ctxKey = iota
	ctxRequestID
)

// ClientIP resolves the real client address and stores it in the request context.
//
// X-Forwarded-For is attacker-controlled except for the entries appended by
// proxies we operate. So it is believed only when the TCP peer is a trusted
// proxy, and then read right-to-left, skipping trusted hops: the first
// untrusted address is the client. Taking the left-most entry (a common
// mistake) lets any client choose its own IP and walk around rate limits.
func ClientIP(trusted []netip.Prefix) func(http.Handler) http.Handler {
	isTrusted := func(a netip.Addr) bool {
		a = a.Unmap()
		for _, p := range trusted {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ip := resolveClientIP(r, isTrusted)
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxClientIP, ip)))
		})
	}
}

func resolveClientIP(r *http.Request, isTrusted func(netip.Addr) bool) netip.Addr {
	peer := peerAddr(r.RemoteAddr)
	if !peer.IsValid() || !isTrusted(peer) {
		return peer
	}
	hops := r.Header.Values("X-Forwarded-For")
	var all []string
	for _, h := range hops {
		all = append(all, strings.Split(h, ",")...)
	}
	for i := len(all) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(all[i]))
		if err != nil {
			// A malformed hop means we cannot trust anything to its left.
			return peer
		}
		a = a.Unmap()
		if !isTrusted(a) {
			return a
		}
	}
	return peer
}

func peerAddr(remote string) netip.Addr {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return a.Unmap()
}

// ClientIPFrom returns the resolved client IP (invalid if ClientIP did not run).
func ClientIPFrom(ctx context.Context) netip.Addr {
	a, _ := ctx.Value(ctxClientIP).(netip.Addr)
	return a
}
