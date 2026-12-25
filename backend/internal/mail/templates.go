package mail

import (
	"bytes"
	_ "embed"
	"fmt"
	htmltemplate "html/template"
	"strings"
	texttemplate "text/template"
)

// Template names. The outbox stores the name; content is produced at delivery
// time in the recipient's language.
const (
	TplVerifyEmail     = "verify_email"
	TplPasswordReset   = "password_reset"
	TplPasswordChanged = "password_changed"
	TplAccountExists   = "account_exists"
	TplAccountLocked   = "account_locked"
	TplLoginCode       = "login_code"
	TplNewDevice       = "new_device"
	TplSecurityAlert   = "security_alert"
)

// Security-alert events and their localized one-line descriptions.
var alertText = map[string][2]string{ // [ja, en]
	"totp_enabled":         {"認証アプリによる 2 段階認証が有効になりました。", "Two-step verification with an authenticator app was turned on."},
	"totp_disabled":        {"認証アプリによる 2 段階認証が無効になりました。", "Two-step verification with an authenticator app was turned off."},
	"passkey_added":        {"パスキー「%s」が追加されました。", "The passkey \"%s\" was added to your account."},
	"passkey_removed":      {"パスキー「%s」が削除されました。", "The passkey \"%s\" was removed from your account."},
	"email_mfa_enabled":    {"メールによる 2 段階認証が有効になりました。", "Two-step verification by email was turned on."},
	"email_mfa_disabled":   {"メールによる 2 段階認証が無効になりました。", "Two-step verification by email was turned off."},
	"recovery_regenerated": {"リカバリーコードが再発行されました。以前のコードは使用できません。", "New recovery codes were generated. Your old codes no longer work."},
	"mfa_failures":         {"パスワードは正しく入力されましたが、2 段階認証に何度も失敗したため、一時的にブロックしました。ご自身の操作でない場合、パスワードが第三者に知られている可能性があります。すぐに変更してください。", "Your password was entered correctly, but the second sign-in step failed repeatedly, so further attempts are blocked for a while. If this wasn't you, someone may know your password: change it now."},
	"identity_linked":      {"%s アカウントがサインイン方法として接続されました。", "Your %s account was connected as a way to sign in."},
	"identity_unlinked":    {"%s アカウントの接続が解除されました。", "Your %s account was disconnected."},
	"recovery_used":        {"リカバリーコードでサインインしました（残り %s 個）。", "A recovery code was used to sign in (%s left)."},
}

// Data is the template input. Plain strings keep the encrypted outbox payload
// simple and the rendering deterministic.
type Data map[string]string

// Content is the structured body every email is built from, rendered into both
// an HTML and a plain-text part by one shared layout.
type Content struct {
	Subject    string
	Preheader  string
	Heading    string
	Greeting   string
	Paragraphs []string
	Button     string
	ButtonURL  string
	After      []string
	Footnote   string
}

func greeting(locale, name string) string {
	if locale == "ja" {
		if name == "" {
			return "こんにちは。"
		}
		return name + " 様"
	}
	if name == "" {
		return "Hello,"
	}
	return "Hi " + name + ","
}

// build returns the localized Content for a template.
func build(tpl, locale, product string, d Data) (Content, error) {
	ja := locale == "ja"
	c := Content{Greeting: greeting(locale, d["name"])}
	switch tpl {
	case TplVerifyEmail:
		if ja {
			c.Subject = fmt.Sprintf("【%s】メールアドレスの確認", product)
			c.Heading = "メールアドレスを確認してください"
			c.Paragraphs = []string{fmt.Sprintf("%s へのご登録ありがとうございます。下のボタンからメールアドレスを確認すると、サインインできるようになります。", product)}
			c.Button = "メールアドレスを確認"
			c.After = []string{fmt.Sprintf("このリンクの有効期限は %s 時間です。", d["expires_hours"])}
			c.Footnote = "このメールに心当たりがない場合は、何もせずに破棄してください。アカウントは作成されません。"
		} else {
			c.Subject = fmt.Sprintf("Confirm your email for %s", product)
			c.Heading = "Confirm your email address"
			c.Paragraphs = []string{fmt.Sprintf("Thanks for signing up for %s. Confirm your email address to finish setting up your account.", product)}
			c.Button = "Confirm email address"
			c.After = []string{fmt.Sprintf("This link expires in %s hours.", d["expires_hours"])}
			c.Footnote = "If you didn't sign up, you can safely ignore this email — no account will be activated."
		}
		c.ButtonURL = d["link"]
	case TplPasswordReset:
		if ja {
			c.Subject = fmt.Sprintf("【%s】パスワードの再設定", product)
			c.Heading = "パスワードを再設定"
			c.Paragraphs = []string{"パスワード再設定のリクエストを受け付けました。下のボタンから新しいパスワードを設定してください。"}
			c.Button = "パスワードを再設定"
			c.After = []string{fmt.Sprintf("このリンクの有効期限は %s 分で、一度だけ使用できます。", d["expires_minutes"])}
			c.Footnote = "このリクエストに心当たりがない場合は、このメールを破棄してください。パスワードは変更されません。"
		} else {
			c.Subject = fmt.Sprintf("Reset your %s password", product)
			c.Heading = "Reset your password"
			c.Paragraphs = []string{"We received a request to reset your password. Use the button below to choose a new one."}
			c.Button = "Reset password"
			c.After = []string{fmt.Sprintf("This link expires in %s minutes and can be used once.", d["expires_minutes"])}
			c.Footnote = "If you didn't request this, ignore this email — your password will not change."
		}
		c.ButtonURL = d["link"]
	case TplPasswordChanged:
		if ja {
			c.Subject = fmt.Sprintf("【%s】パスワードが変更されました", product)
			c.Heading = "パスワードが変更されました"
			c.Paragraphs = []string{
				fmt.Sprintf("%s にアカウントのパスワードが変更され、すべてのデバイスからサインアウトしました。", d["time"]),
				"ご自身で変更していない場合は、すぐにパスワードを再設定してください。",
			}
			c.Button = "パスワードを再設定"
		} else {
			c.Subject = fmt.Sprintf("Your %s password was changed", product)
			c.Heading = "Your password was changed"
			c.Paragraphs = []string{
				fmt.Sprintf("Your password was changed on %s and you were signed out on all devices.", d["time"]),
				"If this wasn't you, reset your password immediately.",
			}
			c.Button = "Reset password"
		}
		c.ButtonURL = d["reset_link"]
	case TplAccountExists:
		if ja {
			c.Subject = fmt.Sprintf("【%s】アカウント登録のリクエストについて", product)
			c.Heading = "このメールアドレスは登録済みです"
			c.Paragraphs = []string{"このメールアドレスで新規登録のリクエストがありましたが、すでにアカウントが存在します。ご本人であれば、そのままサインインしてください。パスワードをお忘れの場合は再設定できます。"}
			c.Button = "サインイン"
			c.After = []string{"パスワードをお忘れの場合: " + d["reset_link"]}
			c.Footnote = "このリクエストに心当たりがない場合は、このメールを破棄してください。アカウントに変更はありません。"
		} else {
			c.Subject = fmt.Sprintf("About a sign-up request for %s", product)
			c.Heading = "You already have an account"
			c.Paragraphs = []string{"Someone tried to sign up with this email address, but an account already exists. If that was you, just sign in — or reset your password if you've forgotten it."}
			c.Button = "Sign in"
			c.After = []string{"Forgot your password? " + d["reset_link"]}
			c.Footnote = "If this wasn't you, ignore this email. Nothing about your account has changed."
		}
		c.ButtonURL = d["login_link"]
	case TplAccountLocked:
		if ja {
			c.Subject = fmt.Sprintf("【%s】サインインの試行が一時的に制限されました", product)
			c.Heading = "サインインを一時的に制限しました"
			c.Paragraphs = []string{
				fmt.Sprintf("短時間にパスワードの誤入力が繰り返されたため、%s 分間サインインを制限しています。", d["minutes"]),
				"ご自身の操作でない場合、第三者がパスワードを推測しようとしている可能性があります。パスワードの再設定をおすすめします。",
			}
			c.Button = "パスワードを再設定"
		} else {
			c.Subject = fmt.Sprintf("Sign-in to %s temporarily limited", product)
			c.Heading = "We paused sign-in attempts"
			c.Paragraphs = []string{
				fmt.Sprintf("After repeated wrong passwords we've paused sign-in to your account for %s minutes.", d["minutes"]),
				"If this wasn't you, someone may be trying to guess your password. We recommend resetting it.",
			}
			c.Button = "Reset password"
		}
		c.ButtonURL = d["reset_link"]
	case TplLoginCode:
		if ja {
			c.Subject = fmt.Sprintf("【%s】確認コード: %s", product, d["code"])
			c.Heading = "確認コード"
			c.Paragraphs = []string{"サインインを続けるには、次のコードを入力してください。", d["code"]}
			c.After = []string{fmt.Sprintf("このコードの有効期限は %s 分です。誰にも教えないでください。", d["minutes"])}
			c.Footnote = "このリクエストに心当たりがない場合は、このメールを破棄し、パスワードの変更をご検討ください。"
		} else {
			c.Subject = fmt.Sprintf("%s is your %s code", d["code"], product)
			c.Heading = "Your verification code"
			c.Paragraphs = []string{"Enter this code to continue signing in:", d["code"]}
			c.After = []string{fmt.Sprintf("It expires in %s minutes. Never share it with anyone.", d["minutes"])}
			c.Footnote = "If you didn't try to sign in, ignore this email and consider changing your password."
		}
	case TplNewDevice:
		if ja {
			c.Subject = fmt.Sprintf("【%s】新しいデバイスからのサインイン", product)
			c.Heading = "新しいデバイスからサインインしました"
			c.Paragraphs = []string{
				fmt.Sprintf("%s に、%s（IP: %s）からアカウントへのサインインがありました。", d["time"], d["device"], d["ip"]),
				"ご自身のサインインであれば対応は不要です。心当たりがない場合は、すぐにパスワードを変更し、2 段階認証を有効にしてください。",
			}
			c.Button = "アカウントを確認"
		} else {
			c.Subject = fmt.Sprintf("New sign-in to your %s account", product)
			c.Heading = "New sign-in from a device"
			c.Paragraphs = []string{
				fmt.Sprintf("Your account was signed in to on %s from %s (IP %s).", d["time"], d["device"], d["ip"]),
				"If this was you, there is nothing to do. If not, change your password now and turn on two-step verification.",
			}
			c.Button = "Review your account"
		}
		c.ButtonURL = d["account_link"]
	case TplSecurityAlert:
		text, ok := alertText[d["event"]]
		if !ok {
			return Content{}, fmt.Errorf("mail: unknown security event %q", d["event"])
		}
		line := text[1]
		if ja {
			line = text[0]
		}
		if strings.Contains(line, "%s") {
			line = fmt.Sprintf(line, d["detail"])
		}
		if ja {
			c.Subject = fmt.Sprintf("【%s】セキュリティ設定が変更されました", product)
			c.Heading = "セキュリティ設定の変更"
			c.Paragraphs = []string{line, fmt.Sprintf("日時: %s ／ デバイス: %s", d["time"], d["device"]),
				"心当たりがない場合は、すぐにアカウントを確認し、パスワードを変更してください。"}
			c.Button = "アカウントを確認"
		} else {
			c.Subject = fmt.Sprintf("Security settings changed on your %s account", product)
			c.Heading = "Your security settings changed"
			c.Paragraphs = []string{line, fmt.Sprintf("When: %s · Device: %s", d["time"], d["device"]),
				"If this wasn't you, review your account and change your password immediately."}
			c.Button = "Review your account"
		}
		c.ButtonURL = d["account_link"]
	default:
		return Content{}, fmt.Errorf("mail: unknown template %q", tpl)
	}
	c.Preheader = c.Heading
	return c, nil
}

//go:embed layout.html
var layoutHTML string

var (
	htmlLayout = htmltemplate.Must(htmltemplate.New("layout").Parse(layoutHTML))
	textLayout = texttemplate.Must(texttemplate.New("text").Parse(`{{.C.Greeting}}

{{range .C.Paragraphs}}{{.}}

{{end}}{{if .C.ButtonURL}}{{.C.Button}}:
{{.C.ButtonURL}}

{{end}}{{range .C.After}}{{.}}
{{end}}{{if .C.Footnote}}
{{.C.Footnote}}
{{end}}
— {{.Product}}
`))
)

type rendered struct {
	Subject string
	HTML    string
	Text    string
}

// Render produces the subject and both bodies for a template.
func Render(tpl, locale, product string, d Data) (rendered, error) {
	c, err := build(tpl, locale, product, d)
	if err != nil {
		return rendered{}, err
	}
	view := struct {
		C       Content
		Product string
		Lang    string
	}{c, product, locale}
	var h, t bytes.Buffer
	if err := htmlLayout.Execute(&h, view); err != nil {
		return rendered{}, err
	}
	if err := textLayout.Execute(&t, view); err != nil {
		return rendered{}, err
	}
	return rendered{Subject: c.Subject, HTML: h.String(), Text: strings.TrimSpace(t.String()) + "\n"}, nil
}
