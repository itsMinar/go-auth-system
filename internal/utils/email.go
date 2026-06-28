package utils

import (
	"fmt"
	"log/slog"
	"net/smtp"
	"strings"
)

// ── HTML Template ─────────────────────────────────────────────────────────────

func baseTemplate(title, body string) string {
	return fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>%s</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #f4f4f5; margin: 0; padding: 0; }
    .container { max-width: 600px; margin: 40px auto; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,.1); }
    .header { background: #18181b; padding: 32px; text-align: center; }
    .header h1 { color: #fff; margin: 0; font-size: 20px; font-weight: 600; letter-spacing: -0.5px; }
    .body { padding: 32px; color: #3f3f46; line-height: 1.6; }
    .body p { margin: 0 0 16px; }
    .button { display: inline-block; background: #18181b; color: #fff !important; text-decoration: none; padding: 12px 24px; border-radius: 6px; font-weight: 500; font-size: 14px; margin: 8px 0; }
    .footer { padding: 24px 32px; background: #fafafa; border-top: 1px solid #e4e4e7; font-size: 12px; color: #a1a1aa; }
  </style>
</head>
<body>
  <div class="container">
    <div class="header"><h1>Auth System</h1></div>
    <div class="body">%s</div>
    <div class="footer">
      <p>If you did not request this email, you can safely ignore it.</p>
      <p>&copy; 2026 Auth System. All rights reserved.</p>
    </div>
  </div>
</body>
</html>`, title, body)
}

type EmailSender struct {
	host     string
	port     int
	secure   bool
	user     string
	pass     string
	from     string
	disabled bool
}

func NewEmailSender(host string, port int, secure bool, user, pass, from string) *EmailSender {
	return &EmailSender{
		host:     host,
		port:     port,
		secure:   secure,
		user:     user,
		pass:     pass,
		from:     from,
		disabled: host == "" || user == "" || pass == "",
	}
}

func (s *EmailSender) sendEmail(to, subject, htmlBody string) error {
	if s.disabled {
		slog.Warn("📧  Email (dev mode - SMTP not configured)",
			"to", to,
			"subject", subject,
		)
		return nil
	}

	headers := make(map[string]string)
	headers["From"] = s.from
	headers["To"] = to
	headers["Subject"] = subject
	headers["MIME-Version"] = "1.0"
	headers["Content-Type"] = "text/html; charset=\"UTF-8\""

	var msg string
	for k, v := range headers {
		msg += fmt.Sprintf("%s: %s\r\n", k, v)
	}
	msg += "\r\n" + htmlBody

	addr := fmt.Sprintf("%s:%d", s.host, s.port)
	auth := smtp.PlainAuth("", s.user, s.pass, s.host)

	if err := smtp.SendMail(addr, auth, s.from, []string{to}, []byte(msg)); err != nil {
		slog.Error("Email send error", "error", err)
		return NewAppError(ErrEmailSendFail, "Failed to send email", 500)
	}

	return nil
}

func (s *EmailSender) SendVerificationEmail(to, name, token, appURL string) error {
	link := strings.TrimRight(appURL, "/") + "/api/auth/verify-email?token=" + token

	body := fmt.Sprintf(`
<p>Hi %s,</p>
<p>Thanks for signing up. Please verify your email address to get started.</p>
<p><a href="%s" class="button">Verify Email Address</a></p>
<p>Or copy and paste this link:<br/><a href="%s">%s</a></p>
<p>This link expires in <strong>24 hours</strong>.</p>
`, name, link, link, link)

	return s.sendEmail(to, "Verify your email address", baseTemplate("Verify your email", body))
}

func (s *EmailSender) SendPasswordResetEmail(to, name, token, clientURL string) error {
	link := strings.TrimRight(clientURL, "/") + "/reset-password?token=" + token

	body := fmt.Sprintf(`
<p>Hi %s,</p>
<p>We received a request to reset the password for your account.</p>
<p><a href="%s" class="button">Reset Password</a></p>
<p>Or copy and paste this link:<br/><a href="%s">%s</a></p>
<p>This link expires in <strong>1 hour</strong>. If you did not request a password reset, please ignore this email — your password will not be changed.</p>
`, name, link, link, link)

	return s.sendEmail(to, "Reset your password", baseTemplate("Reset your password", body))
}
