package flow

import "testing"

func TestSafeReturnTo(t *testing.T) {
	cases := map[string]string{
		"":                           DefaultReturnTo,
		"/account":                   "/account",
		"/account/security?tab=keys": "/account/security?tab=keys",
		"//evil.example/":            DefaultReturnTo,
		"/\\evil.example":            DefaultReturnTo,
		"https://evil.example/":      DefaultReturnTo,
		"javascript:alert(1)":        DefaultReturnTo,
		"account":                    DefaultReturnTo,
		"/ok\r\nSet-Cookie: x=1":     DefaultReturnTo,
		"/%2F%2Fevil.example":        "/%2F%2Fevil.example", // stays a path on our origin
	}
	for in, want := range cases {
		if got := SafeReturnTo(in); got != want {
			t.Errorf("SafeReturnTo(%q) = %q, want %q", in, got, want)
		}
	}
}
