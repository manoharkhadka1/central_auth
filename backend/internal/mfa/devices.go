package mfa

import (
	"context"
	"net/http"
	"strings"
	"time"

	"centralauth/internal/crypto/token"
	"centralauth/internal/httpx"
	"centralauth/internal/mail"
	"centralauth/internal/store/dbgen"
)

// The device cookie identifies a browser across sign-ins (never a user).
// Only its digest is stored, per user, in user_devices.
const (
	DeviceCookie       = "__Host-ca_device"
	devicePrefix       = "cad_"
	deviceCookieMaxAge = 400 * 24 * 3600 // the browser-imposed maximum
)

func deviceToken(r *http.Request) string {
	c, err := r.Cookie(DeviceCookie)
	if err != nil || !token.HasPrefix(c.Value, devicePrefix) || len(c.Value) > 128 {
		return ""
	}
	return c.Value
}

// ensureDeviceToken returns the browser's device token, issuing one if absent.
func ensureDeviceToken(w http.ResponseWriter, r *http.Request) string {
	if t := deviceToken(r); t != "" {
		return t
	}
	t := token.New(devicePrefix)
	http.SetCookie(w, &http.Cookie{
		Name: DeviceCookie, Value: t, Path: "/", MaxAge: deviceCookieMaxAge,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
	})
	// Make the new token visible to later reads within this request.
	r.AddCookie(&http.Cookie{Name: DeviceCookie, Value: t})
	return t
}

// IsTrusted reports whether this browser was remembered by u after MFA and
// the trust has not lapsed.
func (s *Service) IsTrusted(ctx context.Context, r *http.Request, u dbgen.User) bool {
	t := deviceToken(r)
	if t == "" {
		return false
	}
	d, err := s.st.Q.GetUserDevice(ctx, dbgen.GetUserDeviceParams{UserID: u.ID, DeviceHash: token.Hash(t)})
	return err == nil && d.TrustedUntil != nil && d.TrustedUntil.After(time.Now())
}

// SeenDevice records a successful sign-in from this browser. The first
// sign-in from a new browser emails the owner — except the account's very
// first device, which is just the user signing up.
func (s *Service) SeenDevice(ctx context.Context, w http.ResponseWriter, r *http.Request, meta httpx.Meta, u dbgen.User) {
	t := ensureDeviceToken(w, r)
	prior, err := s.st.Q.CountUserDevices(ctx, u.ID)
	if err != nil {
		return
	}
	row, err := s.st.Q.TouchUserDevice(ctx, dbgen.TouchUserDeviceParams{
		UserID: u.ID, DeviceHash: token.Hash(t), UserAgent: meta.UserAgent, Ip: meta.IPPtr(),
	})
	if err != nil || !row.Created || prior == 0 {
		return
	}
	ip := ""
	if meta.IP.IsValid() {
		ip = meta.IP.String()
	}
	if err := s.outbox.Enqueue(ctx, s.st.Q, mail.Email{
		Template: mail.TplNewDevice, To: mail.Addr(u.Email), Locale: u.Locale,
		Data: mail.Data{"name": u.Name, "time": time.Now().UTC().Format("2006-01-02 15:04 UTC"),
			"device": DeviceSummary(meta.UserAgent), "ip": ip, "account_link": s.link("/account")},
	}); err != nil {
		s.logger.Error("enqueue new-device alert", "error", err)
	}
}

// TrustDevice remembers this browser for u (skip the second factor).
func (s *Service) TrustDevice(ctx context.Context, w http.ResponseWriter, r *http.Request, meta httpx.Meta, u dbgen.User) error {
	t := ensureDeviceToken(w, r)
	if _, err := s.st.Q.TouchUserDevice(ctx, dbgen.TouchUserDeviceParams{
		UserID: u.ID, DeviceHash: token.Hash(t), UserAgent: meta.UserAgent, Ip: meta.IPPtr(),
	}); err != nil {
		return err
	}
	until := time.Now().Add(s.trustTTL)
	return s.st.Q.TrustUserDevice(ctx, dbgen.TrustUserDeviceParams{UserID: u.ID, DeviceHash: token.Hash(t), TrustedUntil: &until})
}

// ForgetTrustedDevices makes every browser ask for the second factor again.
func (s *Service) ForgetTrustedDevices(ctx context.Context, u dbgen.User) (int64, error) {
	return s.st.Q.ForgetTrustedDevices(ctx, u.ID)
}

// DeviceSummary turns a User-Agent into "Chrome on macOS" for emails/UI.
func DeviceSummary(ua string) string {
	browser := "Unknown browser"
	switch {
	case strings.Contains(ua, "Edg/"):
		browser = "Edge"
	case strings.Contains(ua, "Firefox/"):
		browser = "Firefox"
	case strings.Contains(ua, "Line/"):
		browser = "LINE"
	case strings.Contains(ua, "Chrome/") || strings.Contains(ua, "CriOS/"):
		browser = "Chrome"
	case strings.Contains(ua, "Safari/"):
		browser = "Safari"
	}
	os := "unknown OS"
	switch {
	case strings.Contains(ua, "iPhone") || strings.Contains(ua, "iPad"):
		os = "iOS"
	case strings.Contains(ua, "Android"):
		os = "Android"
	case strings.Contains(ua, "Mac OS X") || strings.Contains(ua, "Macintosh"):
		os = "macOS"
	case strings.Contains(ua, "Windows"):
		os = "Windows"
	case strings.Contains(ua, "CrOS"):
		os = "ChromeOS"
	case strings.Contains(ua, "Linux"):
		os = "Linux"
	}
	return browser + " on " + os
}
