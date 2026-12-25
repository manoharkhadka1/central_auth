package config

import (
	"encoding/base64"
	"io/fs"
	"strings"
	"testing"
	"time"
)

type fakeSource struct {
	env   map[string]string
	files map[string]string
}

func (f fakeSource) Lookup(k string) (string, bool) { v, ok := f.env[k]; return v, ok }
func (f fakeSource) ReadFile(p string) ([]byte, error) {
	if v, ok := f.files[p]; ok {
		return []byte(v), nil
	}
	return nil, fs.ErrNotExist
}

func b64(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }

func baseEnv() map[string]string {
	return map[string]string{"AUTH_DATABASE_URL": "postgres://u:p@localhost/db"}
}

func TestDevelopmentDefaultsGenerateEphemeralSecrets(t *testing.T) {
	c, err := load(fakeSource{env: baseEnv()})
	if err != nil {
		t.Fatal(err)
	}
	if c.Env != EnvDevelopment || !c.EphemeralSecrets {
		t.Fatalf("env=%s ephemeral=%v", c.Env, c.EphemeralSecrets)
	}
	if len(c.KEK) != kekLen || len(c.PasswordPepper) < minPepperLen {
		t.Fatalf("kek=%d pepper=%d", len(c.KEK), len(c.PasswordPepper))
	}
	if !c.MigrateOnStart {
		t.Fatal("development should migrate on start by default")
	}
	if c.PublicURL.String() != "https://id.localhost" {
		t.Fatalf("public url = %s", c.PublicURL)
	}
}

func TestProductionRequiresSecretsAndHTTPS(t *testing.T) {
	env := baseEnv()
	env["AUTH_ENV"] = "production"
	env["AUTH_PUBLIC_URL"] = "http://id.example.com"
	_, err := load(fakeSource{env: env})
	if err == nil {
		t.Fatal("expected error")
	}
	for _, want := range []string{"AUTH_KEK", "AUTH_PASSWORD_PEPPER", "AUTH_PUBLIC_URL must be https"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q:\n%v", want, err)
		}
	}
}

func TestProductionValid(t *testing.T) {
	env := baseEnv()
	env["AUTH_ENV"] = "production"
	env["AUTH_PUBLIC_URL"] = "https://id.example.com"
	env["AUTH_ADMIN_URL"] = "https://idadmin.example.com"
	env["AUTH_KEK_FILE"] = "/run/secrets/kek"
	env["AUTH_PASSWORD_PEPPER"] = b64(48)
	env["AUTH_MAIL_DRIVER"] = "http"
	env["AUTH_MAIL_HTTP_URL"] = "https://mail.example.com"
	env["AUTH_MAIL_HTTP_KEY_FILE"] = "/run/secrets/mailkey"
	c, err := load(fakeSource{env: env, files: map[string]string{"/run/secrets/kek": b64(32) + "\n", "/run/secrets/mailkey": "k"}})
	if err != nil {
		t.Fatal(err)
	}
	if c.EphemeralSecrets || c.MigrateOnStart {
		t.Fatalf("ephemeral=%v migrate=%v", c.EphemeralSecrets, c.MigrateOnStart)
	}
}

func TestBothValueAndFileIsAnError(t *testing.T) {
	env := baseEnv()
	env["AUTH_KEK"] = b64(32)
	env["AUTH_KEK_FILE"] = "/x"
	_, err := load(fakeSource{env: env, files: map[string]string{"/x": b64(32)}})
	if err == nil || !strings.Contains(err.Error(), "both set") {
		t.Fatalf("err = %v", err)
	}
}

func TestWrongKEKLength(t *testing.T) {
	env := baseEnv()
	env["AUTH_KEK"] = b64(16)
	_, err := load(fakeSource{env: env})
	if err == nil || !strings.Contains(err.Error(), "want 32") {
		t.Fatalf("err = %v", err)
	}
}

func TestSameHostRejected(t *testing.T) {
	env := baseEnv()
	env["AUTH_ADMIN_URL"] = "https://id.localhost"
	_, err := load(fakeSource{env: env})
	if err == nil || !strings.Contains(err.Error(), "different hostnames") {
		t.Fatalf("err = %v", err)
	}
}

func TestOriginMustBeBare(t *testing.T) {
	env := baseEnv()
	env["AUTH_PUBLIC_URL"] = "https://id.localhost/auth"
	_, err := load(fakeSource{env: env})
	if err == nil || !strings.Contains(err.Error(), "bare origin") {
		t.Fatalf("err = %v", err)
	}
}

func TestDatabaseURLFromParts(t *testing.T) {
	c, err := load(fakeSource{
		env:   map[string]string{"AUTH_DB_PASSWORD_FILE": "/pw", "AUTH_DB_HOST": "db"},
		files: map[string]string{"/pw": "s3cr#t/pw\n"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "postgres://centralauth:s3cr%23t%2Fpw@db:5432/centralauth?application_name=centralauth&sslmode=disable"
	if c.Database.URL != want {
		t.Fatalf("got  %s\nwant %s", c.Database.URL, want)
	}
}

func TestMissingDatabase(t *testing.T) {
	_, err := load(fakeSource{env: map[string]string{}})
	if err == nil || !strings.Contains(err.Error(), "database") {
		t.Fatalf("err = %v", err)
	}
}

func TestTrustedProxies(t *testing.T) {
	env := baseEnv()
	env["AUTH_TRUSTED_PROXIES"] = "172.16.0.0/12, 10.0.0.1 ,"
	c, err := load(fakeSource{env: env})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.TrustedProxies) != 2 || c.TrustedProxies[1].String() != "10.0.0.1/32" {
		t.Fatalf("got %v", c.TrustedProxies)
	}

	env["AUTH_TRUSTED_PROXIES"] = "nope"
	if _, err := load(fakeSource{env: env}); err == nil {
		t.Fatal("expected error")
	}
}

func TestMailAndIdentityValidation(t *testing.T) {
	env := baseEnv()
	env["AUTH_MAIL_DRIVER"] = "smtp"
	if _, err := load(fakeSource{env: env}); err == nil || !strings.Contains(err.Error(), "AUTH_SMTP_HOST") {
		t.Fatalf("smtp without host: %v", err)
	}
	env["AUTH_SMTP_HOST"] = "mailpit"
	env["AUTH_SMTP_TLS"] = "none"
	c, err := load(fakeSource{env: env})
	if err != nil {
		t.Fatal(err)
	}
	if c.Mail.FromAddr != "noreply@id.localhost" || c.Session.AbsoluteTTL != 30*24*time.Hour || c.Password.HIBPURL == "" {
		t.Fatalf("defaults: %+v %+v %+v", c.Mail, c.Session, c.Password)
	}

	env["AUTH_HIBP_URL"] = ""
	env["AUTH_ARGON2_MEMORY_KIB"] = "1024"
	env["AUTH_SESSION_IDLE_TTL"] = "48h"
	env["AUTH_SESSION_ABSOLUTE_TTL"] = "24h"
	_, err = load(fakeSource{env: env})
	if err == nil || !strings.Contains(err.Error(), "AUTH_ARGON2") || !strings.Contains(err.Error(), "AUTH_SESSION_IDLE_TTL") {
		t.Fatalf("err = %v", err)
	}
	delete(env, "AUTH_ARGON2_MEMORY_KIB")
	delete(env, "AUTH_SESSION_IDLE_TTL")
	delete(env, "AUTH_SESSION_ABSOLUTE_TTL")
	if c, _ := load(fakeSource{env: env}); c.Password.HIBPURL != "" {
		t.Fatal("empty AUTH_HIBP_URL must disable the breach check")
	}
}

func TestProductionRejectsUnsafeMail(t *testing.T) {
	env := baseEnv()
	env["AUTH_ENV"] = "production"
	env["AUTH_PUBLIC_URL"] = "https://id.example.com"
	env["AUTH_ADMIN_URL"] = "https://idadmin.example.com"
	env["AUTH_KEK"] = b64(32)
	env["AUTH_PASSWORD_PEPPER"] = b64(32)
	if _, err := load(fakeSource{env: env}); err == nil || !strings.Contains(err.Error(), "AUTH_MAIL_DRIVER=log") {
		t.Fatalf("log driver in prod: %v", err)
	}
	env["AUTH_MAIL_DRIVER"] = "smtp"
	env["AUTH_SMTP_HOST"] = "smtp.example.com"
	env["AUTH_SMTP_TLS"] = "none"
	if _, err := load(fakeSource{env: env}); err == nil || !strings.Contains(err.Error(), "AUTH_SMTP_TLS=none") {
		t.Fatalf("plaintext smtp in prod: %v", err)
	}
}

func TestUnknownEnvFailsSafe(t *testing.T) {
	env := baseEnv()
	env["AUTH_ENV"] = "prod"
	_, err := load(fakeSource{env: env})
	if err == nil || !strings.Contains(err.Error(), "AUTH_KEK") {
		t.Fatalf("an unknown env must get production checks; err = %v", err)
	}
}
