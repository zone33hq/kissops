// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/apiclient"
)

// ErrAborted is Run's error when Options.Confirm declines the plan.
var ErrAborted = errors.New("aborted")

// Options control Run.
type Options struct {
	// Prune deletes the managed objects kissops.yaml does not declare instead
	// of reporting them; DryRun plans without changing anything; Rotate
	// replaces the project's ingest token, and so KISSOPS_DSN.
	Prune, DryRun, Rotate bool
	// IngestURL is the base URL applications send to, path included; "" is
	// the client's BaseURL.
	IngestURL string
	// PublicIngestURL is the base URL browsers send to, path included, and so
	// what KISSOPS_PUBLIC_DSN is built from; "" is the client's BaseURL, the
	// host the CLI was pointed at, which is public by construction. It is a
	// separate setting because IngestURL is often a private address — a
	// compose service name, a VPC hostname — that a visitor's browser cannot
	// resolve, and could not use over https anyway.
	PublicIngestURL string
	// Log receives the plan, for humans; nil discards it. It never holds a
	// secret.
	Log io.Writer
	// Confirm, unless nil, is shown the changes before any is made, and Run
	// returns ErrAborted unless it returns true. It is not called on a dry run
	// or when there is nothing to create, update or delete; an ingest token
	// rotation is an update.
	Confirm func([]Change) bool
}

// Result is what Run planned or did, and the environment of the project.
type Result struct {
	ProjectID   string // "" when a dry run plans to create the project
	ProjectSlug string
	Changes     []Change
	// Pending reports a change that is not noop. An undeclared object counts:
	// the server differs from kissops.yaml, even though only --prune acts on it.
	Pending bool
	// Env is what the application needs: KISSOPS_DSN, KISSOPS_PUBLIC_DSN when
	// kissops.yaml declares browser, and KISSOPS_ALERT_ROUTING_KEY_<NAME> per
	// routing key it declares. A dry run reports the server's current values:
	// none for a project still to be created, or without an active ingest
	// token.
	Env map[string]string
	// Extra is for JSON output only: KISSOPS_INGEST_TOKEN,
	// KISSOPS_INGEST_BASE_URL, and the legacy KISSOPS_PING_URL_<NAME> per cron
	// monitor kissops.yaml declares.
	Extra map[string]string
}

// Run makes the server match cfg. It reads the project's state and plans it
// (see Plan). An existing project whose ingest token is to be rotated
// (opt.Rotate), or which has no active one, also gets an ingest_token update
// right after the project change: KISSOPS_DSN changes, and the server revokes
// the old token. Run writes the plan to opt.Log; then, unless it is a dry run
// or opt.Confirm declines, it makes the changes in plan order and returns the
// environment of the resulting state. cfg must be valid and fully resolved.
//
// A change that fails stops the run: the ones before it stay made, and the
// next run plans from there. The Result is nil then, unless the project
// already got a new ingest token in this run — it was created, or its token
// rotated or minted: Run then returns the error together with a partial Result
// (res != nil && err != nil) whose Env is built from the new token, so the
// caller can still hand on a KISSOPS_DSN that works.
func Run(ctx context.Context, cl *apiclient.Client, cfg *Config, opt Options) (*Result, error) {
	logw := opt.Log
	if logw == nil {
		logw = io.Discard
	}
	// Checked first: a bad URL must not surface after the changes are made.
	ingestURL := cmp.Or(opt.IngestURL, cl.BaseURL)
	if _, err := ingestBase(ingestURL); err != nil {
		return nil, err
	}
	publicIngestURL := cmp.Or(opt.PublicIngestURL, cl.BaseURL)
	if _, err := ingestBase(publicIngestURL); err != nil {
		return nil, err
	}

	obs, token, err := observe(ctx, cl, cfg)
	if err != nil {
		return nil, err
	}
	changes, err := Plan(cfg, obs, opt.Prune)
	if err != nil {
		return nil, err
	}
	if c, ok := tokenChange(obs.Project, token, opt.Rotate); ok {
		changes = slices.Insert(changes, 1, c) // Plan's first change is the project
	}
	if err := writePlan(logw, changes); err != nil {
		return nil, err
	}

	res := &Result{
		ProjectSlug: cfg.Project,
		Changes:     changes,
		Pending:     slices.ContainsFunc(changes, func(c Change) bool { return c.Op != OpNoop }),
		Env:         map[string]string{},
		Extra:       map[string]string{},
	}
	cronTokens := observedCronTokens(changes, obs.Monitors)
	if opt.DryRun {
		if obs.Project == nil {
			return res, nil
		}
		res.ProjectID = obs.Project.ID
		if token == "" { // the apply would mint one
			return res, nil
		}
		res.Env, res.Extra, err = BuildEnv(ingestURL, token, obs.Project.DSNID, publicIngestURL, publicKeyToken(cfg, obs.PublicKeys),
			routingKeyTokens(cfg, obs.RoutingKeys), cronTokens)
		if err != nil {
			return nil, err
		}
		return res, nil
	}

	changing := slices.ContainsFunc(changes, func(c Change) bool {
		return c.Op == OpCreate || c.Op == OpUpdate || c.Op == OpDelete
	})
	if changing && opt.Confirm != nil && !opt.Confirm(changes) {
		return nil, ErrAborted
	}

	x := &execution{cl: cl, cfg: cfg, project: obs.Project, token: token, cron: cronTokens, keys: slices.Clone(obs.RoutingKeys),
		pubKeys: slices.Clone(obs.PublicKeys), channels: keptChannelIDs(changes)}
	// fail returns err, with the partial Result documented above once the
	// project has a new token. It makes no further call to the server.
	fail := func(err error) (*Result, error) {
		if !x.newToken {
			return nil, err
		}
		env, extra, envErr := BuildEnv(ingestURL, x.token, x.project.DSNID, publicIngestURL, publicKeyToken(cfg, x.pubKeys),
			routingKeyTokens(cfg, x.keys), x.cron)
		if envErr != nil {
			return nil, errors.Join(err, envErr)
		}
		res.ProjectID, res.Env, res.Extra = x.project.ID, env, extra
		return res, err
	}
	for _, c := range changes {
		if err := x.apply(ctx, c); err != nil {
			return fail(fmt.Errorf("%s %s %q: %w", c.Op, kindLabel(c), c.Name, err))
		}
	}

	var keys []apiclient.RoutingKey
	if cfg.Alerts != nil && cfg.Alerts.RoutingKeys != nil {
		if keys, err = cl.ListRoutingKeys(ctx, x.project.ID); err != nil {
			return fail(fmt.Errorf("list routing keys: %w", err))
		}
	}
	res.ProjectID = x.project.ID
	res.Env, res.Extra, err = BuildEnv(ingestURL, x.token, x.project.DSNID, publicIngestURL, publicKeyToken(cfg, x.pubKeys),
		routingKeyTokens(cfg, keys), x.cron)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// observe reads the server state Plan needs — only this project's monitors of
// the org-wide list — and the project's first active ingest token, "" if it
// has none or does not exist.
func observe(ctx context.Context, cl *apiclient.Client, cfg *Config) (Observed, string, error) {
	var obs Observed
	var token string
	projects, err := cl.ListProjects(ctx)
	if err != nil {
		return obs, "", fmt.Errorf("list projects: %w", err)
	}
	if i := slices.IndexFunc(projects, func(p apiclient.Project) bool { return p.Slug == cfg.Project }); i >= 0 {
		project, tokens, err := cl.GetProject(ctx, projects[i].ID)
		if err != nil {
			return obs, "", fmt.Errorf("get project %q: %w", cfg.Project, err)
		}
		obs.Project = project
		if j := slices.IndexFunc(tokens, func(t apiclient.Token) bool { return t.RevokedAt == nil }); j >= 0 {
			token = tokens[j].Token
		}
		monitors, err := cl.ListMonitors(ctx)
		if err != nil {
			return obs, "", fmt.Errorf("list monitors: %w", err)
		}
		for _, m := range monitors {
			if m.ProjectID == project.ID {
				obs.Monitors = append(obs.Monitors, m)
			}
		}
		if obs.Schedules, err = cl.ListBackupSchedules(ctx, project.ID); err != nil {
			return obs, "", fmt.Errorf("list backup schedules: %w", err)
		}
		if obs.RoutingKeys, err = cl.ListRoutingKeys(ctx, project.ID); err != nil {
			return obs, "", fmt.Errorf("list routing keys: %w", err)
		}
		if cfg.Browser != nil {
			if obs.PublicKeys, err = cl.ListPublicKeys(ctx, project.ID); err != nil {
				return obs, "", fmt.Errorf("list public keys: %w", err)
			}
		}
	}
	if cfg.Alerts != nil && (cfg.Alerts.Policy != "" || cfg.Alerts.Notify != nil) {
		if obs.Policies, err = cl.ListPolicies(ctx); err != nil {
			return obs, "", fmt.Errorf("list policies: %w", err)
		}
	}
	if cfg.Alerts != nil && cfg.Alerts.Notify != nil {
		if obs.Channels, err = cl.ListChannels(ctx); err != nil {
			return obs, "", fmt.Errorf("list channels: %w", err)
		}
		if obs.Rotations, err = cl.ListRotations(ctx); err != nil {
			return obs, "", fmt.Errorf("list rotations: %w", err)
		}
	}
	return obs, token, nil
}

// tokenChange is the ingest_token update an existing project needs when its
// token is to be rotated, or it has no active one to reuse. A project still to
// be created needs none: it comes with a token.
func tokenChange(project *apiclient.Project, token string, rotate bool) (Change, bool) {
	if project == nil || (token != "" && !rotate) {
		return Change{}, false
	}
	verb := "rotate"
	if token == "" {
		verb = "mint"
	}
	return Change{Op: OpUpdate, Kind: KindIngestToken, Name: project.Slug, Detail: verb + " — KISSOPS_DSN will change"}, true
}

// execution carries a run from one change to the next: the project, its
// ingest token, what the environment is built from, and the ids the managed
// policy of alerts.notify needs.
type execution struct {
	cl       *apiclient.Client
	cfg      *Config
	project  *apiclient.Project     // nil until the project is created
	token    string                 // the project's ingest token
	newToken bool                   // the token was created, rotated or minted by this run
	cron     map[string]string      // declared cron monitor → ping token
	keys     []apiclient.RoutingKey // the project's routing keys, as this run leaves them
	pubKeys  []apiclient.PublicKey  // the project's public keys, as this run leaves them
	channels map[string]string      // managed channel name → id, kept by the plan or created by this run
	policyID string                 // the managed policy, once this run creates it
}

// apply makes one change of the plan; noop and undeclared changes make
// nothing. Plan puts the project first, so every other change has a project.
func (x *execution) apply(ctx context.Context, c Change) error {
	if c.Op == OpNoop || c.Op == OpUndeclared {
		return nil
	}
	switch {
	case c.Kind == KindProject && c.Op == OpCreate:
		project, tok, err := x.cl.CreateProject(ctx, cmp.Or(x.cfg.Name, x.cfg.Project), x.cfg.Project)
		if err != nil {
			return err
		}
		x.project, x.token, x.newToken = project, tok.Token, true
	case c.Kind == KindIngestToken && c.Op == OpUpdate:
		tok, err := x.cl.RotateToken(ctx, x.project.ID)
		if err != nil {
			return err
		}
		x.token, x.newToken = tok.Token, true
	case c.Kind == KindMonitor && c.Op == OpCreate:
		req := *c.Monitor
		if req.ProjectID == "" { // planned before the project existed
			req.ProjectID = x.project.ID
		}
		m, err := x.cl.CreateMonitor(ctx, req)
		if err != nil {
			return err
		}
		if m.Kind == "cron" {
			x.cron[c.Name] = m.Token
		}
	case c.Kind == KindMonitor && c.Op == OpUpdate:
		_, err := x.cl.UpdateMonitor(ctx, c.ID, *c.Monitor)
		return err
	case c.Kind == KindMonitor && c.Op == OpDelete:
		return x.cl.DeleteMonitor(ctx, c.ID)
	case c.Kind == KindBackup && (c.Op == OpCreate || c.Op == OpUpdate):
		_, err := x.cl.PutBackupSchedule(ctx, x.project.ID, c.Name, c.Backup.ExpectedEverySeconds, c.Backup.GraceWindowSeconds)
		return err
	case c.Kind == KindBackup && c.Op == OpDelete:
		return x.cl.DeleteBackupSchedule(ctx, x.project.ID, c.Name)
	case c.Kind == KindRoutingKey && c.Op == OpCreate:
		key, err := x.cl.CreateRoutingKey(ctx, x.project.ID, c.Name)
		if err != nil {
			return err
		}
		x.keys = append(x.keys, *key)
	case c.Kind == KindRoutingKey && c.Op == OpDelete:
		if err := x.cl.RevokeRoutingKey(ctx, x.project.ID, c.ID); err != nil {
			return err
		}
		now := time.Now().UTC()
		for i := range x.keys {
			if x.keys[i].ID == c.ID {
				x.keys[i].RevokedAt = &now
			}
		}
	case c.Kind == KindPublicKey && c.Op == OpCreate:
		k, err := x.cl.CreatePublicKey(ctx, x.project.ID, c.Name, c.Origins)
		if err != nil {
			return err
		}
		x.pubKeys = append(x.pubKeys, *k)
	case c.Kind == KindPublicKey && c.Op == OpUpdate:
		k, err := x.cl.UpdatePublicKeyOrigins(ctx, x.project.ID, c.ID, c.Origins)
		if err != nil {
			return err
		}
		for i := range x.pubKeys {
			if x.pubKeys[i].ID == c.ID {
				x.pubKeys[i] = *k
			}
		}
	case c.Kind == KindPublicKey && c.Op == OpDelete:
		if err := x.cl.RevokePublicKey(ctx, x.project.ID, c.ID); err != nil {
			return err
		}
		now := time.Now().UTC()
		for i := range x.pubKeys {
			if x.pubKeys[i].ID == c.ID {
				x.pubKeys[i].RevokedAt = &now
			}
		}
	case c.Kind == KindChannel && c.Op == OpCreate:
		ch, err := x.cl.CreateChannel(ctx, *c.Channel)
		if err != nil {
			return err
		}
		x.channels[c.Name] = ch.ID
	case c.Kind == KindChannel && c.Op == OpDelete:
		return x.cl.DeleteChannel(ctx, c.ID)
	case c.Kind == KindPolicy && c.Op == OpCreate:
		req, err := x.policyRequest(c)
		if err != nil {
			return err
		}
		policy, err := x.cl.CreatePolicy(ctx, req)
		if err != nil {
			return err
		}
		x.policyID = policy.ID
	case c.Kind == KindPolicy && c.Op == OpUpdate:
		req, err := x.policyRequest(c)
		if err != nil {
			return err
		}
		_, err = x.cl.UpdatePolicy(ctx, c.ID, req)
		return err
	case c.Kind == KindPolicyLink && c.Op == OpUpdate:
		id := c.PolicyID
		if id == nil { // the managed policy, created earlier in this run
			if x.policyID == "" {
				return errors.New("the managed policy was not created")
			}
			id = &x.policyID
		}
		_, err := x.cl.SetProjectPolicy(ctx, x.project.ID, id)
		return err
	default:
		return errors.New("unsupported change")
	}
	return nil
}

// observedCronTokens maps each declared cron monitor that already exists to
// its ping token.
func observedCronTokens(changes []Change, monitors []apiclient.Monitor) map[string]string {
	tokens := map[string]string{}
	for _, c := range changes {
		if c.Kind != KindMonitor || (c.Op != OpNoop && c.Op != OpUpdate) {
			continue
		}
		if i := slices.IndexFunc(monitors, func(m apiclient.Monitor) bool { return m.ID == c.ID }); i >= 0 && monitors[i].Kind == "cron" {
			tokens[c.Name] = monitors[i].Token
		}
	}
	return tokens
}

// keptChannelIDs maps each managed channel the plan keeps to its id.
func keptChannelIDs(changes []Change) map[string]string {
	ids := map[string]string{}
	for _, c := range changes {
		if c.Kind == KindChannel && c.Op == OpNoop {
			ids[c.Name] = c.ID
		}
	}
	return ids
}

// policyRequest is the managed policy a policy create or update sends: its
// one stage, delay 0, with the ids of its channels — kept by the plan, or
// created earlier in this run, so never one the server no longer lists.
func (x *execution) policyRequest(c Change) (apiclient.PolicyReq, error) {
	stage := apiclient.PolicyStage{ChannelIDs: []string{}, UserIDs: []string{}, OnCallTargets: []apiclient.OnCallTarget{}}
	for _, name := range c.Stage.Channels {
		id, ok := x.channels[name]
		if !ok {
			return apiclient.PolicyReq{}, fmt.Errorf("channel %q was not created", name)
		}
		stage.ChannelIDs = append(stage.ChannelIDs, id)
	}
	for _, rotationID := range c.Stage.Rotations {
		stage.OnCallTargets = append(stage.OnCallTargets, apiclient.OnCallTarget{RotationID: rotationID})
	}
	return apiclient.PolicyReq{Name: c.Name, Stages: []apiclient.PolicyStage{stage}}, nil
}

// routingKeyTokens maps each routing key kissops.yaml declares to the token of
// its oldest active key, the one Plan keeps; nil when routing keys are not
// managed.
func routingKeyTokens(cfg *Config, keys []apiclient.RoutingKey) map[string]string {
	if cfg.Alerts == nil || cfg.Alerts.RoutingKeys == nil {
		return nil
	}
	active := slices.DeleteFunc(slices.Clone(keys), func(k apiclient.RoutingKey) bool { return k.RevokedAt != nil })
	_, byName := byNameOldestFirst(active, func(k apiclient.RoutingKey) (string, time.Time, string) {
		return k.Name, k.CreatedAt, k.ID
	})
	tokens := map[string]string{}
	for _, name := range *cfg.Alerts.RoutingKeys {
		if same := byName[name]; len(same) > 0 {
			tokens[name] = same[0].Token
		}
	}
	return tokens
}

// publicKeyToken is the token of the managed public key, the oldest active
// one named kissops:browser; "" when browser is not declared or none exists.
func publicKeyToken(cfg *Config, keys []apiclient.PublicKey) string {
	if cfg.Browser == nil {
		return ""
	}
	active := slices.DeleteFunc(slices.Clone(keys), func(k apiclient.PublicKey) bool {
		return k.RevokedAt != nil || k.Name != managedPublicKeyName
	})
	_, byName := byNameOldestFirst(active, func(k apiclient.PublicKey) (string, time.Time, string) {
		return k.Name, k.CreatedAt, k.ID
	})
	if same := byName[managedPublicKeyName]; len(same) > 0 {
		return same[0].Token
	}
	return ""
}

// BuildEnv builds a project's environment from its ingest token and DSN id,
// and the tokens of its routing keys and cron monitors by name. ingestURL is
// where applications send to, and its path is kept:
// https://h/kissops gives KISSOPS_DSN=https://<token>@h/kissops/<dsnID>.
//
// publicIngestURL is where browsers send to, and is a base of its own:
// ingestURL is routinely a private address the application reaches from
// inside the network (a compose service name, a VPC host), which a visitor's
// browser can neither resolve nor call from an https page. Both DSNs name the
// same project, so they share dsnID; only the base and the token differ. It is
// read only when publicToken is set.
//
// env holds KISSOPS_DSN, KISSOPS_PUBLIC_DSN when browser is declared and the
// project has a public key (publicToken, on publicIngestURL), and
// KISSOPS_ALERT_ROUTING_KEY_<EnvKey(name)>. extra holds KISSOPS_INGEST_TOKEN,
// KISSOPS_INGEST_BASE_URL (ingestURL without a trailing slash) and the legacy
// KISSOPS_PING_URL_<EnvKey(name)>, which is <base>/ping/<cron token>.
func BuildEnv(ingestURL, token string, dsnID int64, publicIngestURL, publicToken string, routingKeys map[string]string, cronTokens map[string]string) (env, extra map[string]string, err error) {
	base, err := ingestBase(ingestURL)
	if err != nil {
		return nil, nil, err
	}
	if token == "" {
		return nil, nil, errors.New("no ingest token to build KISSOPS_DSN from")
	}
	env = map[string]string{"KISSOPS_DSN": dsn(base, token, dsnID)}
	if publicToken != "" {
		publicBase, err := ingestBase(publicIngestURL)
		if err != nil {
			return nil, nil, err
		}
		env["KISSOPS_PUBLIC_DSN"] = dsn(publicBase, publicToken, dsnID)
	}
	extra = map[string]string{"KISSOPS_INGEST_TOKEN": token, "KISSOPS_INGEST_BASE_URL": base}
	if err := setByName(env, "KISSOPS_ALERT_ROUTING_KEY_", "routing keys", routingKeys, func(tok string) string { return tok }); err != nil {
		return nil, nil, err
	}
	if err := setByName(extra, "KISSOPS_PING_URL_", "cron monitors", cronTokens, func(tok string) string { return base + "/ping/" + tok }); err != nil {
		return nil, nil, err
	}
	return env, extra, nil
}

// dsn is a Sentry-format DSN: base with the token as its userinfo and the
// project's DSN id as its last path segment.
func dsn(base, token string, dsnID int64) string {
	scheme, hostPath, _ := strings.Cut(base, "://")
	return scheme + "://" + url.User(token).String() + "@" + hostPath + "/" + strconv.FormatInt(dsnID, 10)
}

// ingestBase checks that raw is an http or https URL applications can send to,
// and returns it without a trailing slash. Its errors hide the URL's user info.
func ingestBase(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("ingest URL %s must be http:// or https:// with a host and an optional path, and no credentials, query or fragment", displayURL(raw))
	}
	return u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/"), nil
}

// setByName sets vars[prefix+EnvKey(name)] = value(tokens[name]) for every
// name, refusing two names that make the same variable. The error names them,
// never their tokens.
func setByName(vars map[string]string, prefix, what string, tokens map[string]string, value func(token string) string) error {
	names := map[string]string{} // variable → name
	for _, name := range slices.Sorted(maps.Keys(tokens)) {
		key := prefix + EnvKey(name)
		if other, taken := names[key]; taken {
			return fmt.Errorf("%s %q and %q both become %s", what, other, name, key)
		}
		names[key] = name
		vars[key] = value(tokens[name])
	}
	return nil
}
