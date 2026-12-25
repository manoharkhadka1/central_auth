package mfa

import (
	"context"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"centralauth/internal/apperr"
	"centralauth/internal/audit"
	"centralauth/internal/crypto/envelope"
	"centralauth/internal/httpx"
	"centralauth/internal/mail"
	"centralauth/internal/store"
	"centralauth/internal/store/dbgen"
)

// Login method names exposed to the portal.
const (
	MethodTOTP     = "totp"
	MethodPasskey  = "passkey"
	MethodEmail    = "email"
	MethodRecovery = "recovery"
)

// Errors with stable API codes.
var (
	ErrInvalidCode  = apperr.New(http.StatusUnauthorized, "invalid_code")
	ErrPasskey      = apperr.New(http.StatusUnauthorized, "passkey_failed")
	ErrNotEnrolled  = apperr.New(http.StatusConflict, "mfa_not_enrolled")
	ErrNotFound     = apperr.New(http.StatusNotFound, "not_found")
	ErrReauthNeeded = apperr.New(http.StatusForbidden, "reauthentication_required")
	ErrNoPasskeys   = apperr.New(http.StatusNotFound, "passkeys_unavailable")
)

const ceremonyTTL = 5 * time.Minute

type Service struct {
	st       *store.Store
	kek      *envelope.Keyring
	pepper   []byte
	wa       *webauthn.WebAuthn
	outbox   *mail.Outbox
	audit    *audit.Writer
	public   *url.URL
	product  func(context.Context) string
	logger   *slog.Logger
	trustTTL time.Duration
}

type Deps struct {
	Store     *store.Store
	KEK       *envelope.Keyring
	Pepper    []byte
	Outbox    *mail.Outbox
	Audit     *audit.Writer
	PublicURL *url.URL
	Product   func(context.Context) string
	Logger    *slog.Logger
	TrustTTL  time.Duration
}

// newWebAuthn configures the relying party for the public origin. It returns
// nil (passkeys unavailable) when the host is an IP address.
func newWebAuthn(public *url.URL) (*webauthn.WebAuthn, error) {
	if _, err := netip.ParseAddr(public.Hostname()); err == nil {
		return nil, nil
	}
	return webauthn.New(&webauthn.Config{
		RPID:          public.Hostname(),
		RPDisplayName: "Central Auth",
		RPOrigins:     []string{public.Scheme + "://" + public.Host},
		// No attestation: we do not restrict authenticator models, and
		// attestation statements are a privacy cost with no benefit to us.
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			// Discoverable credentials (true passkeys) so sign-in needs no
			// username, and user verification (biometric/PIN) so a passkey is
			// two factors by itself.
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
	})
}

// PasskeysAvailable reports whether WebAuthn is configured.
func (s *Service) PasskeysAvailable() bool { return s.wa != nil }

func New(d Deps) (*Service, error) {
	wa, err := newWebAuthn(d.PublicURL)
	if err != nil {
		return nil, err
	}
	if wa == nil {
		d.Logger.Warn("passkeys disabled: the public URL host is an IP address, which WebAuthn does not allow", "host", d.PublicURL.Hostname())
	}
	if d.TrustTTL == 0 {
		d.TrustTTL = 30 * 24 * time.Hour
	}
	// A key of its own for code digests (domain separation from the
	// password hasher, which uses the pepper directly).
	codeKey, err := hkdf.Key(sha256.New, d.Pepper, nil, "centralauth mfa code digests", 32)
	if err != nil {
		return nil, err
	}
	return &Service{st: d.Store, kek: d.KEK, pepper: codeKey, wa: wa, outbox: d.Outbox, audit: d.Audit,
		public: d.PublicURL, product: d.Product, logger: d.Logger, trustTTL: d.TrustTTL}, nil
}

// Pepper is the key for code digests (derived from the deployment pepper).
func (s *Service) Pepper() []byte { return s.pepper }

// --- overview / methods ---

type Passkey struct {
	ID         uuid.UUID
	Name       string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	Synced     bool // backup state: lives in a password manager / platform sync
	Transports []string
}

type Overview struct {
	TOTP              bool
	TOTPSince         *time.Time
	Passkeys          []Passkey
	EmailMFA          bool
	RecoveryRemaining int64
	TrustedDevices    int64
}

// MFAEnabled: any second factor is configured.
func (o Overview) MFAEnabled() bool { return o.TOTP || len(o.Passkeys) > 0 || o.EmailMFA }

func (s *Service) Overview(ctx context.Context, u dbgen.User) (Overview, error) {
	o := Overview{EmailMFA: u.EmailMfa}
	if t, err := s.st.Q.GetTOTP(ctx, u.ID); err == nil && t.ConfirmedAt != nil {
		o.TOTP, o.TOTPSince = true, t.ConfirmedAt
	} else if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return o, err
	}
	creds, err := s.st.Q.ListWebAuthnCredentials(ctx, u.ID)
	if err != nil {
		return o, err
	}
	for _, c := range creds {
		var wc webauthn.Credential
		_ = json.Unmarshal(c.Credential, &wc)
		var tr []string
		for _, t := range wc.Transport {
			tr = append(tr, string(t))
		}
		o.Passkeys = append(o.Passkeys, Passkey{ID: c.ID, Name: c.Name, CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt,
			Synced: wc.Flags.BackupState, Transports: tr})
	}
	if o.RecoveryRemaining, err = s.st.Q.CountUnusedRecoveryCodes(ctx, u.ID); err != nil {
		return o, err
	}
	if o.TrustedDevices, err = s.st.Q.CountTrustedDevices(ctx, u.ID); err != nil {
		return o, err
	}
	return o, nil
}

// Methods lists the second factors available to u at sign-in. exclude drops
// methods already used (a factor cannot count twice).
func (s *Service) Methods(ctx context.Context, u dbgen.User, exclude ...string) ([]string, error) {
	o, err := s.Overview(ctx, u)
	if err != nil {
		return nil, err
	}
	var m []string
	if len(o.Passkeys) > 0 {
		m = append(m, MethodPasskey)
	}
	if o.TOTP {
		m = append(m, MethodTOTP)
	}
	if o.EmailMFA {
		m = append(m, MethodEmail)
	}
	m = slices.DeleteFunc(m, func(x string) bool { return slices.Contains(exclude, x) })
	if len(m) > 0 && o.RecoveryRemaining > 0 {
		m = append(m, MethodRecovery)
	}
	return m, nil
}

// --- TOTP ---

func totpAAD(userID uuid.UUID) []byte { return []byte("totp:" + userID.String()) }

// BeginTOTP creates (or replaces) a pending authenticator-app enrolment.
func (s *Service) BeginTOTP(ctx context.Context, u dbgen.User) (secret, uri string, err error) {
	if t, err := s.st.Q.GetTOTP(ctx, u.ID); err == nil && t.ConfirmedAt != nil {
		return "", "", apperr.New(http.StatusConflict, "totp_already_enabled")
	}
	raw := NewTOTPSecret()
	sealed, err := s.kek.Seal(raw, totpAAD(u.ID))
	if err != nil {
		return "", "", err
	}
	if err := s.st.Q.UpsertPendingTOTP(ctx, dbgen.UpsertPendingTOTPParams{UserID: u.ID, Secret: sealed}); err != nil {
		return "", "", err
	}
	return TOTPSecretString(raw), TOTPURI(s.product(ctx), accountLabel(u), raw), nil
}

func (s *Service) totpSecret(ctx context.Context, userID uuid.UUID) (dbgen.TotpCredential, []byte, error) {
	t, err := s.st.Q.GetTOTP(ctx, userID)
	if err != nil {
		return t, nil, err
	}
	secret, err := s.kek.Open(t.Secret, totpAAD(userID))
	return t, secret, err
}

// ConfirmTOTP activates a pending enrolment once the user proves their app
// produces correct codes. Returns fresh recovery codes if the user had none.
func (s *Service) ConfirmTOTP(ctx context.Context, meta httpx.Meta, u dbgen.User, code string) ([]string, error) {
	t, secret, err := s.totpSecret(ctx, u.ID)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && t.ConfirmedAt != nil) {
		return nil, apperr.New(http.StatusConflict, "no_pending_totp")
	}
	if err != nil {
		return nil, err
	}
	step, ok := VerifyTOTP(secret, code, time.Now())
	if !ok {
		return nil, ErrInvalidCode
	}
	if n, err := s.st.Q.ConfirmTOTP(ctx, dbgen.ConfirmTOTPParams{UserID: u.ID, LastUsedStep: step}); err != nil || n == 0 {
		return nil, apperr.New(http.StatusConflict, "no_pending_totp")
	}
	s.event(ctx, meta, u, audit.MFATOTPEnabled, "totp_enabled", "")
	return s.ensureRecoveryCodes(ctx, u)
}

// VerifyTOTP checks a sign-in code and burns its time step (no replay).
func (s *Service) VerifyTOTP(ctx context.Context, u dbgen.User, code string) error {
	t, secret, err := s.totpSecret(ctx, u.ID)
	if err != nil || t.ConfirmedAt == nil {
		return ErrInvalidCode
	}
	step, ok := VerifyTOTP(secret, code, time.Now())
	if !ok {
		return ErrInvalidCode
	}
	n, err := s.st.Q.UseTOTPStep(ctx, dbgen.UseTOTPStepParams{UserID: u.ID, LastUsedStep: step})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrInvalidCode // replayed code
	}
	return nil
}

func (s *Service) DisableTOTP(ctx context.Context, meta httpx.Meta, u dbgen.User) error {
	n, err := s.st.Q.DeleteTOTP(ctx, u.ID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	s.event(ctx, meta, u, audit.MFATOTPDisabled, "totp_disabled", "")
	return s.afterRemoval(ctx, u)
}

// afterRemoval: once no second factor is left, recovery codes and remembered
// browsers mean nothing and are dropped (a later enrolment starts clean).
func (s *Service) afterRemoval(ctx context.Context, u dbgen.User) error {
	fresh, err := s.st.Q.GetUserByID(ctx, u.ID)
	if err != nil {
		return err
	}
	o, err := s.Overview(ctx, fresh)
	if err != nil || o.MFAEnabled() {
		return err
	}
	if err := s.st.Q.DeleteRecoveryCodes(ctx, u.ID); err != nil {
		return err
	}
	_, err = s.st.Q.ForgetTrustedDevices(ctx, u.ID)
	return err
}

// --- recovery codes ---

func (s *Service) ensureRecoveryCodes(ctx context.Context, u dbgen.User) ([]string, error) {
	n, err := s.st.Q.CountUnusedRecoveryCodes(ctx, u.ID)
	if err != nil || n > 0 {
		return nil, err
	}
	return s.newRecoveryCodes(ctx, u)
}

func (s *Service) newRecoveryCodes(ctx context.Context, u dbgen.User) ([]string, error) {
	codes := NewRecoveryCodes()
	err := s.st.InTx(ctx, func(q *dbgen.Queries) error {
		if err := q.DeleteRecoveryCodes(ctx, u.ID); err != nil {
			return err
		}
		for _, c := range codes {
			if err := q.InsertRecoveryCode(ctx, dbgen.InsertRecoveryCodeParams{UserID: u.ID, CodeHash: RecoveryHash(s.pepper, u.ID.String(), c)}); err != nil {
				return err
			}
		}
		return nil
	})
	return codes, err
}

// RegenerateRecoveryCodes replaces every code (old ones stop working).
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, meta httpx.Meta, u dbgen.User) ([]string, error) {
	codes, err := s.newRecoveryCodes(ctx, u)
	if err == nil {
		s.event(ctx, meta, u, audit.MFARecoveryRegenerated, "recovery_regenerated", "")
	}
	return codes, err
}

// UseRecoveryCode consumes one code (single use) and tells the owner.
func (s *Service) UseRecoveryCode(ctx context.Context, meta httpx.Meta, u dbgen.User, code string) error {
	if len(NormalizeRecoveryCode(code)) != recoveryCodeLen {
		return ErrInvalidCode
	}
	n, err := s.st.Q.UseRecoveryCode(ctx, dbgen.UseRecoveryCodeParams{UserID: u.ID, CodeHash: RecoveryHash(s.pepper, u.ID.String(), code)})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrInvalidCode
	}
	left, _ := s.st.Q.CountUnusedRecoveryCodes(ctx, u.ID)
	s.event(ctx, meta, u, audit.MFARecoveryUsed, "recovery_used", fmt.Sprint(left))
	return nil
}

// --- email MFA ---

func (s *Service) SetEmailMFA(ctx context.Context, meta httpx.Meta, u dbgen.User, enabled bool) ([]string, error) {
	if err := s.st.Q.SetEmailMFA(ctx, dbgen.SetEmailMFAParams{ID: u.ID, EmailMfa: enabled}); err != nil {
		return nil, err
	}
	if enabled {
		s.event(ctx, meta, u, audit.MFAEmailEnabled, "email_mfa_enabled", "")
		return s.ensureRecoveryCodes(ctx, u)
	}
	s.event(ctx, meta, u, audit.MFAEmailDisabled, "email_mfa_disabled", "")
	return nil, s.afterRemoval(ctx, u)
}

// --- WebAuthn ---

type waUser struct {
	u      dbgen.User
	handle []byte
	creds  []webauthn.Credential
}

func (w *waUser) WebAuthnID() []byte                         { return w.handle }
func (w *waUser) WebAuthnName() string                       { return accountLabel(w.u) }
func (w *waUser) WebAuthnDisplayName() string                { return displayName(w.u) }
func (w *waUser) WebAuthnCredentials() []webauthn.Credential { return w.creds }

func displayName(u dbgen.User) string {
	if u.Name != "" {
		return u.Name
	}
	return accountLabel(u)
}

// accountLabel names the account in authenticator apps and passkey managers:
// the email, or for accounts without one, the name (or a fixed label).
func accountLabel(u dbgen.User) string {
	if u.Email != nil {
		return *u.Email
	}
	if u.Name != "" {
		return u.Name
	}
	return "account"
}

func (s *Service) loadWAUser(ctx context.Context, u dbgen.User, createHandle bool) (*waUser, []dbgen.WebauthnCredential, error) {
	handle := u.WebauthnHandle
	if handle == nil && createHandle {
		h := make([]byte, 32)
		_, _ = rand.Read(h)
		var err error
		if handle, err = s.st.Q.SetWebAuthnHandle(ctx, dbgen.SetWebAuthnHandleParams{ID: u.ID, WebauthnHandle: h}); err != nil {
			return nil, nil, err
		}
	}
	rows, err := s.st.Q.ListWebAuthnCredentials(ctx, u.ID)
	if err != nil {
		return nil, nil, err
	}
	w := &waUser{u: u, handle: handle}
	for _, r := range rows {
		var c webauthn.Credential
		if err := json.Unmarshal(r.Credential, &c); err == nil {
			w.creds = append(w.creds, c)
		}
	}
	return w, rows, nil
}

func optionsJSON(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	return m, json.Unmarshal(b, &m)
}

func (s *Service) saveCeremony(ctx context.Context, sessionID uuid.UUID, purpose string, sd *webauthn.SessionData) error {
	b, err := json.Marshal(sd)
	if err != nil {
		return err
	}
	_, err = s.st.Q.CreateWebAuthnCeremony(ctx, dbgen.CreateWebAuthnCeremonyParams{
		SessionID: sessionID, Purpose: purpose, Data: b, ExpiresAt: time.Now().Add(ceremonyTTL),
	})
	return err
}

func (s *Service) takeCeremony(ctx context.Context, sessionID uuid.UUID, purpose string) (webauthn.SessionData, error) {
	var sd webauthn.SessionData
	b, err := s.st.Q.TakeWebAuthnCeremony(ctx, dbgen.TakeWebAuthnCeremonyParams{SessionID: sessionID, Purpose: purpose})
	if err != nil {
		return sd, ErrPasskey
	}
	return sd, json.Unmarshal(b, &sd)
}

// BeginPasskeyRegistration returns creation options for a signed-in user.
// Existing credentials are excluded so the same authenticator is not added twice.
func (s *Service) BeginPasskeyRegistration(ctx context.Context, sessionID uuid.UUID, u dbgen.User) (map[string]any, error) {
	if s.wa == nil {
		return nil, ErrNoPasskeys
	}
	w, _, err := s.loadWAUser(ctx, u, true)
	if err != nil {
		return nil, err
	}
	var exclude []protocol.CredentialDescriptor
	for _, c := range w.creds {
		exclude = append(exclude, c.Descriptor())
	}
	creation, sd, err := s.wa.BeginRegistration(w, webauthn.WithExclusions(exclude),
		webauthn.WithRegistrationRelyingPartyName(s.product(ctx)))
	if err != nil {
		return nil, err
	}
	if err := s.saveCeremony(ctx, sessionID, "register", sd); err != nil {
		return nil, err
	}
	return optionsJSON(creation.Response)
}

// FinishPasskeyRegistration verifies the authenticator's response and stores
// the credential. Returns new recovery codes if this is the first factor.
func (s *Service) FinishPasskeyRegistration(ctx context.Context, meta httpx.Meta, sessionID uuid.UUID, u dbgen.User, name string, response []byte) (Passkey, []string, error) {
	if s.wa == nil {
		return Passkey{}, nil, ErrNoPasskeys
	}
	sd, err := s.takeCeremony(ctx, sessionID, "register")
	if err != nil {
		return Passkey{}, nil, err
	}
	w, _, err := s.loadWAUser(ctx, u, true)
	if err != nil {
		return Passkey{}, nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return Passkey{}, nil, ErrPasskey
	}
	cred, err := s.wa.CreateCredential(w, sd, parsed)
	if err != nil {
		s.logger.Info("passkey registration rejected", "user_id", u.ID, "error", err)
		return Passkey{}, nil, ErrPasskey
	}
	b, _ := json.Marshal(cred)
	if name == "" {
		name = "Passkey"
	}
	row, err := s.st.Q.CreateWebAuthnCredential(ctx, dbgen.CreateWebAuthnCredentialParams{
		UserID: u.ID, CredentialID: cred.ID, Credential: b, Name: truncateRunes(name, 64),
	})
	if err != nil {
		return Passkey{}, nil, apperr.New(http.StatusConflict, "passkey_exists")
	}
	s.event(ctx, meta, u, audit.MFAPasskeyAdded, "passkey_added", row.Name)
	codes, err := s.ensureRecoveryCodes(ctx, u)
	return Passkey{ID: row.ID, Name: row.Name, CreatedAt: row.CreatedAt, Synced: cred.Flags.BackupState}, codes, err
}

func (s *Service) RenamePasskey(ctx context.Context, u dbgen.User, id uuid.UUID, name string) error {
	if name == "" {
		return apperr.BadRequest(apperr.CodeValidationFailed, apperr.FieldError{Field: "name", Code: "invalid_name"})
	}
	n, err := s.st.Q.RenameWebAuthnCredential(ctx, dbgen.RenameWebAuthnCredentialParams{ID: id, UserID: u.ID, Name: truncateRunes(name, 64)})
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

func (s *Service) DeletePasskey(ctx context.Context, meta httpx.Meta, u dbgen.User, id uuid.UUID) error {
	name, err := s.st.Q.DeleteWebAuthnCredential(ctx, dbgen.DeleteWebAuthnCredentialParams{ID: id, UserID: u.ID})
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	s.event(ctx, meta, u, audit.MFAPasskeyRemoved, "passkey_removed", name)
	return s.afterRemoval(ctx, u)
}

// BeginDiscoverableLogin starts a username-less passkey sign-in.
func (s *Service) BeginDiscoverableLogin() (map[string]any, []byte, error) {
	if s.wa == nil {
		return nil, nil, ErrNoPasskeys
	}
	assertion, sd, err := s.wa.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, nil, err
	}
	b, err := json.Marshal(sd)
	if err != nil {
		return nil, nil, err
	}
	opts, err := optionsJSON(assertion.Response)
	return opts, b, err
}

// FinishDiscoverableLogin identifies the user from the credential's user
// handle and verifies the assertion. Returns the user and whether the
// authenticator verified the user (biometric/PIN).
func (s *Service) FinishDiscoverableLogin(ctx context.Context, session []byte, response []byte) (dbgen.User, bool, error) {
	if s.wa == nil {
		return dbgen.User{}, false, ErrNoPasskeys
	}
	var sd webauthn.SessionData
	if err := json.Unmarshal(session, &sd); err != nil {
		return dbgen.User{}, false, ErrPasskey
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return dbgen.User{}, false, ErrPasskey
	}
	var found *waUser
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		u, err := s.st.Q.GetUserByWebAuthnHandle(ctx, userHandle)
		if err != nil {
			return nil, err
		}
		w, _, err := s.loadWAUser(ctx, u, false)
		if err != nil {
			return nil, err
		}
		found = w
		return w, nil
	}
	_, cred, err := s.wa.ValidatePasskeyLogin(handler, sd, parsed)
	if err != nil || found == nil {
		return dbgen.User{}, false, ErrPasskey
	}
	if err := s.recordUse(ctx, cred); err != nil {
		return dbgen.User{}, false, err
	}
	return found.u, cred.Flags.UserVerified, nil
}

// BeginUserLogin starts a passkey assertion for a known user (second factor,
// re-authentication): only that user's credentials are allowed.
func (s *Service) BeginUserLogin(ctx context.Context, u dbgen.User) (map[string]any, []byte, error) {
	if s.wa == nil {
		return nil, nil, ErrNoPasskeys
	}
	w, _, err := s.loadWAUser(ctx, u, false)
	if err != nil {
		return nil, nil, err
	}
	if len(w.creds) == 0 || w.handle == nil {
		return nil, nil, ErrNotEnrolled
	}
	assertion, sd, err := s.wa.BeginLogin(w, webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		return nil, nil, err
	}
	b, err := json.Marshal(sd)
	if err != nil {
		return nil, nil, err
	}
	opts, err := optionsJSON(assertion.Response)
	return opts, b, err
}

// FinishUserLogin verifies an assertion for a known user.
func (s *Service) FinishUserLogin(ctx context.Context, u dbgen.User, session []byte, response []byte) error {
	if s.wa == nil {
		return ErrNoPasskeys
	}
	var sd webauthn.SessionData
	if err := json.Unmarshal(session, &sd); err != nil {
		return ErrPasskey
	}
	w, _, err := s.loadWAUser(ctx, u, false)
	if err != nil || w.handle == nil {
		return ErrPasskey
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return ErrPasskey
	}
	cred, err := s.wa.ValidateLogin(w, sd, parsed)
	if err != nil {
		return ErrPasskey
	}
	return s.recordUse(ctx, cred)
}

// Re-authentication with a passkey for a signed-in session.
func (s *Service) BeginReauthPasskey(ctx context.Context, sessionID uuid.UUID, u dbgen.User) (map[string]any, error) {
	opts, sdb, err := s.BeginUserLogin(ctx, u)
	if err != nil {
		return nil, err
	}
	var sd webauthn.SessionData
	_ = json.Unmarshal(sdb, &sd)
	if err := s.saveCeremony(ctx, sessionID, "reauth", &sd); err != nil {
		return nil, err
	}
	return opts, nil
}

func (s *Service) FinishReauthPasskey(ctx context.Context, sessionID uuid.UUID, u dbgen.User, response []byte) error {
	sd, err := s.takeCeremony(ctx, sessionID, "reauth")
	if err != nil {
		return err
	}
	b, _ := json.Marshal(sd)
	return s.FinishUserLogin(ctx, u, b, response)
}

// recordUse persists the updated sign counter/flags. A clone warning (the
// counter went backwards) is treated as a cloned authenticator: refused.
func (s *Service) recordUse(ctx context.Context, cred *webauthn.Credential) error {
	if cred.Authenticator.CloneWarning {
		s.logger.Warn("passkey sign counter regressed: possible cloned authenticator; refusing")
		return ErrPasskey
	}
	row, err := s.st.Q.GetWebAuthnCredentialByCredentialID(ctx, cred.ID)
	if err != nil {
		return ErrPasskey
	}
	b, _ := json.Marshal(cred)
	return s.st.Q.UpdateWebAuthnCredentialUse(ctx, dbgen.UpdateWebAuthnCredentialUseParams{ID: row.ID, Credential: b})
}

// --- notifications ---

// event audits a factor change and emails the account owner: changes to
// how an account is protected must never happen silently.
func (s *Service) event(ctx context.Context, meta httpx.Meta, u dbgen.User, action, alert, detail string) {
	uid := u.ID
	s.audit.Record(ctx, meta, audit.Event{Action: action, Success: true, Actor: &uid, Subject: &uid,
		Details: map[string]any{"detail": detail}})
	s.Alert(ctx, meta, u, alert, detail)
}

// Alert emails the account owner a security notice (see mail alert events).
func (s *Service) Alert(ctx context.Context, meta httpx.Meta, u dbgen.User, alert, detail string) {
	err := s.outbox.Enqueue(ctx, s.st.Q, mail.Email{
		Template: mail.TplSecurityAlert, To: mail.Addr(u.Email), Locale: u.Locale,
		Data: mail.Data{"name": u.Name, "event": alert, "detail": detail,
			"time": time.Now().UTC().Format("2006-01-02 15:04 UTC"), "device": DeviceSummary(meta.UserAgent),
			"account_link": s.link("/account")},
	})
	if err != nil {
		s.logger.Error("enqueue security alert", "error", err)
	}
}

func (s *Service) link(path string) string {
	u := *s.public
	u.Path = path
	return u.String()
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
