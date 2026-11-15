package server

import (
	"context"
	"fmt"
	"html"
	"strings"
	"unicode"

	"github.com/italypaleale/go-kit/webhook"

	"github.com/italypaleale/revaulter/internal/actors"
)

// webhookTitle is the title of the notification, for the formats that support one
const webhookTitle = "Revaulter request"

// NewWebhookNotifier returns the notifier that sends the notifications for new requests to the webhook
func NewWebhookNotifier(wh webhook.Webhook) actors.Notifier {
	// Return nil when wh is nil, which disables notifications
	if wh == nil {
		return nil
	}

	return func(ctx context.Context, n actors.RequestNotification) error {
		return wh.SendWebhook(ctx, &webhookRequest{
			BaseURL:       n.BaseURL,
			OperationName: n.Operation,
			AssignedUser:  n.UserDisplayName,
			KeyLabel:      n.KeyLabel,
			Algorithm:     n.Algorithm,
			Requestor:     n.RequestorIP,
			Note:          n.Note,
		})
	}
}

type webhookRequest struct {
	BaseURL string

	OperationName string
	KeyId         string
	Vault         string

	AssignedUser string
	KeyLabel     string
	Algorithm    string

	Requestor string
	Note      string
}

func (wr *webhookRequest) GetPlainMessage() (string, error) {
	var note string
	if wr.Note != "" {
		note = "\n\nNote: " + cleanWebhookText(wr.Note)
	}
	res := fmt.Sprintf(
		`Received a request to %s using key label **%s** for user **%s**.

Open Revaulter: %s

(Client IP: %s)%s`,
		cleanWebhookText(wr.OperationName),
		cleanWebhookText(wr.KeyLabel),
		cleanWebhookText(wr.AssignedUser),
		wr.BaseURL,
		cleanWebhookText(wr.Requestor),
		note,
	)
	return res, nil
}

func (wr *webhookRequest) GetSlackMessage() (webhook.SlackMessage, error) {
	var note string
	if wr.Note != "" {
		note = "Note: *" + escapeSlackText(wr.Note) + "*\n"
	}

	text := fmt.Sprintf(
		"Received a request to %s using key label **%s** for user **%s**.\n%s[Open Revaulter](%s)\n`(Client IP: %s)`",
		escapeSlackText(wr.OperationName),
		escapeSlackText(wr.KeyLabel),
		escapeSlackText(wr.AssignedUser),
		note,
		wr.BaseURL,
		escapeSlackText(wr.Requestor),
	)
	return webhook.SlackMessage{
		Text: text,
	}, nil
}

// GetNtfyMessage returns the message for ntfy
// ntfy shows the body as plain text, so it does not include any formatting, and clicking the notification opens Revaulter
func (wr *webhookRequest) GetNtfyMessage() (webhook.NtfyMessage, error) {
	var note string
	if wr.Note != "" {
		note = "\n\nNote: " + cleanWebhookText(wr.Note)
	}

	msg := fmt.Sprintf(
		"Received a request to %s using key label %s for user %s.%s\n\n(Client IP: %s)",
		cleanWebhookText(wr.OperationName),
		cleanWebhookText(wr.KeyLabel),
		cleanWebhookText(wr.AssignedUser),
		note,
		cleanWebhookText(wr.Requestor),
	)
	return webhook.NtfyMessage{
		Title:   webhookTitle,
		Message: msg,
		Tags:    []string{"key"},
		Click:   wr.BaseURL,
	}, nil
}

// GetTelegramMessage returns the message for Telegram, formatted as HTML
func (wr *webhookRequest) GetTelegramMessage() (webhook.TelegramMessage, error) {
	var note string
	if wr.Note != "" {
		note = "Note: <b>" + escapeTelegramText(wr.Note) + "</b>\n"
	}

	text := fmt.Sprintf(
		"Received a request to %s using key label <b>%s</b> for user <b>%s</b>.\n%s<a href=\"%s\">Open Revaulter</a>\n<code>(Client IP: %s)</code>",
		escapeTelegramText(wr.OperationName),
		escapeTelegramText(wr.KeyLabel),
		escapeTelegramText(wr.AssignedUser),
		note,
		html.EscapeString(wr.BaseURL),
		escapeTelegramText(wr.Requestor),
	)
	return webhook.TelegramMessage{
		Text:               text,
		ParseMode:          webhook.TelegramParseModeHTML,
		DisableLinkPreview: true,
	}, nil
}

// GetGoogleChatMessage returns the message for Google Chat, using the Google Chat formatting syntax
func (wr *webhookRequest) GetGoogleChatMessage() (webhook.GoogleChatMessage, error) {
	var note string
	if wr.Note != "" {
		note = "Note: *" + escapeGoogleChatText(wr.Note) + "*\n"
	}

	text := fmt.Sprintf(
		"Received a request to %s using key label *%s* for user *%s*.\n%s<%s|Open Revaulter>\n`(Client IP: %s)`",
		escapeGoogleChatText(wr.OperationName),
		escapeGoogleChatText(wr.KeyLabel),
		escapeGoogleChatText(wr.AssignedUser),
		note,
		wr.BaseURL,
		escapeGoogleChatText(wr.Requestor),
	)
	return webhook.GoogleChatMessage{
		Text: text,
	}, nil
}

// GetTeamsMessage returns the message for Microsoft Teams, using the Markdown subset supported by Adaptive Cards
func (wr *webhookRequest) GetTeamsMessage() (webhook.TeamsMessage, error) {
	var note string
	if wr.Note != "" {
		note = "\n\nNote: **" + escapeTeamsText(wr.Note) + "**"
	}

	text := fmt.Sprintf(
		"Received a request to %s using key label **%s** for user **%s**.%s\n\n[Open Revaulter](%s)\n\n(Client IP: %s)",
		escapeTeamsText(wr.OperationName),
		escapeTeamsText(wr.KeyLabel),
		escapeTeamsText(wr.AssignedUser),
		note,
		wr.BaseURL,
		escapeTeamsText(wr.Requestor),
	)
	return webhook.TeamsMessage{
		Title: webhookTitle,
		Text:  text,
	}, nil
}

// cleanWebhookText makes a user-controlled value safe to show in a notification, and every format uses it before its own escaping
// It keeps the value on one line, so it can't add lines that look like part of the message, by replacing line breaks and other non-printable characters with U+FFFD
// It also adds a zero-width space after each "@", so the value can't mention anyone, such as with "@everyone" or "<@id>" on Discord
func cleanWebhookText(v string) string {
	if v == "" {
		return ""
	}

	var b strings.Builder
	b.Grow(len(v))
	for _, r := range v {
		switch {
		case r == '@':
			b.WriteString("@\u200b")
		case !unicode.IsPrint(r):
			b.WriteRune(unicode.ReplacementChar)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// escapeSlackText escapes the small set of mrkdwn/meta characters we interpolate
// This prevents user-controlled fields such as display names from changing how the webhook message renders
func escapeSlackText(v string) string {
	if v == "" {
		return ""
	}

	// Slack and Discord Slack-compatible webhooks treat &, <, and > as HTML entities
	// The remaining characters are escaped so user-controlled text cannot inject emphasis, strike-through, code spans, or Discord's Markdown links
	replacer := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"*", "\\*",
		"_", "\\_",
		"~", "\\~",
		"`", "\\`",
		"[", "\\[",
		"]", "\\]",
	)
	return replacer.Replace(cleanWebhookText(v))
}

// escapeTelegramText escapes text we interpolate in Telegram messages, which are formatted as HTML
func escapeTelegramText(v string) string {
	return html.EscapeString(cleanWebhookText(v))
}

// escapeGoogleChatText escapes the angle brackets in text we interpolate in Google Chat messages
// This prevents user-controlled fields such as display names from adding links or mentions, like "<users/all>"
func escapeGoogleChatText(v string) string {
	if v == "" {
		return ""
	}

	// Google Chat does not document how to escape characters in text messages, so angle brackets are replaced with HTML entities, which cannot start a link or a mention even if they are shown as-is
	replacer := strings.NewReplacer(
		"<", "&lt;",
		">", "&gt;",
	)
	return replacer.Replace(cleanWebhookText(v))
}

// escapeTeamsText escapes the square brackets in text we interpolate in Microsoft Teams messages
// This prevents user-controlled fields such as display names from adding links
// Other Markdown characters are not escaped because some Teams clients, such as the mobile apps, show the backslashes in front of them
func escapeTeamsText(v string) string {
	if v == "" {
		return ""
	}

	replacer := strings.NewReplacer(
		"[", "\\[",
		"]", "\\]",
	)
	return replacer.Replace(cleanWebhookText(v))
}
