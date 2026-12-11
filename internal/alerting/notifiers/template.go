// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package notifiers

import (
	"encoding/json"
	"html"
	"net/url"
	"text/template"
	"time"

	"github.com/zone33hq/kissops/internal/alerting"
	"github.com/zone33hq/kissops/internal/domain"
)

// TmplData is the data exposed to webhook url_template, body_template, and
// header value templates. Keep fields stable — they form the user-visible
// templating contract.
type TmplData struct {
	Alert struct {
		ID       string
		Severity string
		Title    string
		Summary  string
		Link     string
		Project  string
		Host     string
		FiredAt  time.Time
	}
	Channel struct {
		Name string
	}
	// Params holds the preset's named params (Config["param_<key>"]), so a
	// url_fixed preset like Telegram can reference {{.Params.token}}.
	Params map[string]string
}

// FuncMap is the templating helper set exposed to user-written webhook
// templates. Three escapers cover the realistic surface:
//
//	urlquery   — url.QueryEscape, for GET URLs / query strings
//	json       — JSON-encode any value, for safe embedding in JSON bodies
//	htmlescape — &lt;-style escape for the rare HTML body case
var FuncMap = template.FuncMap{
	"urlquery": url.QueryEscape,
	"json": func(v any) (string, error) {
		b, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return string(b), nil
	},
	"htmlescape": html.EscapeString,
}

// BuildTmplData converts the channel-agnostic Notification into the user-
// facing TmplData shape. The channel name is exposed so users can prefix
// payloads with the channel they came from; Params is lifted from the
// channel's own config so a preset's {{.Params.<key>}} placeholders resolve.
func BuildTmplData(ch domain.NotificationChannel, n alerting.Notification) TmplData {
	var d TmplData
	d.Alert.ID = string(n.AlertID)
	d.Alert.Severity = string(n.Severity)
	d.Alert.Title = n.Title
	d.Alert.Summary = n.Summary
	d.Alert.Link = n.Link
	d.Alert.Project = n.Project
	d.Alert.Host = n.Host
	d.Alert.FiredAt = n.FiredAt
	d.Channel.Name = ch.Name
	d.Params = ParamsFromConfig(ch.Config)
	return d
}
