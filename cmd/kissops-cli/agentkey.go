// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"text/tabwriter"

	"github.com/zone33hq/kissops/internal/apiclient"
)

//nolint:gosec // G101: usage text, not a credential
const agentKeyUsage = `Usage:
  kissops-cli agent-key create --name NAME --project SLUG[,SLUG] --signals LIST
        [--access read|triage] [--privacy pseudonymize|raw] [--days 7|30|90|365]
        [--host URL] [--email EMAIL]
        Create a personal agent key and print only the key on stdout, e.g.
        kissops-cli agent-key create --name ci-shop --project shop --signals errors,alerts --days 90 | gh secret set KISSOPS_AGENT_TOKEN
  kissops-cli agent-key list [--host URL] [--email EMAIL]
  kissops-cli agent-key revoke ID|NAME [--host URL] [--email EMAIL]

Signals: errors, alerts, monitors, hosts, logs:app, logs:access, logs:audit.
An agent key is yours: it never reads more than you can, and it is revoked
when you leave the organisation. Any member can create a read key for the
projects they see; triage needs responder or above, raw needs admin or above.
Owners and admins list and revoke every key. These commands ask for your email
and password and log out when done. Settings → Agents does the same in the
browser.
`

func (c *cli) agentKey(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(c.stderr, agentKeyUsage)
		return errReported
	}
	sub := args[0]
	switch sub {
	case "create", "list", "revoke":
	case "-h", "-help", "--help", "help":
		fmt.Fprint(c.stdout, agentKeyUsage)
		return nil
	default:
		return fmt.Errorf("agent-key: unknown subcommand %q: want create, list or revoke", sub)
	}
	fl := c.newFlags("agent-key "+sub, agentKeyUsage)
	host := fl.String("host", "", "KissOPS base URL (default: $KISSOPS_HOST, else the saved host)")
	email := fl.String("email", "", "your email (asked when not given)")
	var req apiclient.AgentKeyRequest
	var projects, signals string
	if sub == "create" {
		fl.StringVar(&req.Name, "name", "", "name of the new key, e.g. ci-shop")
		fl.StringVar(&projects, "project", "", "project slugs or ids, comma-separated")
		fl.StringVar(&signals, "signals", "", "signals, comma-separated, e.g. errors,alerts,logs:app")
		fl.StringVar(&req.Access, "access", "read", "read or triage")
		fl.StringVar(&req.Privacy, "privacy", "pseudonymize", "pseudonymize or raw")
		fl.IntVar(&req.Days, "days", 30, "lifetime in days: 7, 30, 90 or 365")
	}
	positional, err := parseArgs(fl, args[1:])
	if err != nil {
		return err
	}
	req.Projects, req.Signals = splitList(projects), splitList(signals)
	switch {
	case sub == "revoke" && len(positional) != 1:
		return errors.New("agent-key revoke: want one key id or name, e.g. kissops-cli agent-key revoke ci-shop")
	case sub != "revoke" && len(positional) > 0:
		return fmt.Errorf("agent-key %s: unexpected argument %q", sub, positional[0])
	case sub == "create" && strings.TrimSpace(req.Name) == "":
		return errors.New("agent-key create: --name is required, e.g. --name ci-shop")
	case sub == "create" && len(req.Projects) == 0:
		return errors.New("agent-key create: --project is required, e.g. --project shop")
	case sub == "create" && len(req.Signals) == 0:
		return errors.New("agent-key create: --signals is required, e.g. --signals errors,alerts")
	}
	h, _ := c.resolve(*host, "")
	if h == "" {
		return errors.New("agent-key: no host: pass --host, set KISSOPS_HOST or run kissops-cli login")
	}
	ask, err := c.prompts("kissops-cli agent-key needs an interactive terminal to ask for your password — or create the key in Settings → Agents")
	if err != nil {
		return err
	}
	// Resolved once, here, rather than left to withSession: revoke-by-name
	// needs the caller's own email to prefer their own keys over an
	// org-wide match (see revokeAgentKey).
	callerEmail := strings.TrimSpace(*email)
	if callerEmail == "" {
		var err error
		if callerEmail, err = ask.email(); err != nil {
			return fmt.Errorf("read email: %w", err)
		}
		callerEmail = strings.TrimSpace(callerEmail)
	}
	if callerEmail == "" {
		return errors.New("an email is required")
	}
	ctx := context.Background()
	return withSession(ctx, h, callerEmail, ask, func(cl *apiclient.Client) error {
		switch sub {
		case "create":
			return c.createAgentKey(ctx, cl, h, req)
		case "list":
			return c.listAgentKeys(ctx, cl)
		default:
			return c.revokeAgentKey(ctx, cl, positional[0], callerEmail)
		}
	})
}

// splitList splits a comma-separated flag value, dropping blanks.
func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// createAgentKey prints only the new key on stdout, so that it can be piped.
// What to do with it goes to stderr, with a placeholder where the key goes:
// the key is printed once.
func (c *cli) createAgentKey(ctx context.Context, cl *apiclient.Client, host string, req apiclient.AgentKeyRequest) error {
	token, key, err := cl.CreateAgentKey(ctx, req)
	if err != nil {
		return agentKeyError(err)
	}
	if !strings.HasPrefix(token, "kagt_") {
		return fmt.Errorf("agent-key create: key %s was created but its token is malformed; revoke it with kissops-cli agent-key revoke %s", key.ID, key.ID)
	}
	if _, err := fmt.Fprintln(c.stdout, token); err != nil {
		return fmt.Errorf("key %s was created but its token could not be written; revoke it with kissops-cli agent-key revoke %s", key.ID, key.ID)
	}
	fmt.Fprintf(c.stderr, "Created agent key %q (%s): %s, %s, %s on %s, expires %s.\n",
		key.Name, key.ID, key.Access, key.Privacy, strings.Join(key.Signals, ","), strings.Join(key.Projects, ","), dateOf(key.ExpiresAt))
	fmt.Fprintln(c.stderr, "The key is printed once, on stdout. For Claude Code, run this with the key in place of kagt_…:")
	fmt.Fprintf(c.stderr, "  claude mcp add kissops -e KISSOPS_HOST=%s -e KISSOPS_AGENT_TOKEN=kagt_… -- kissops-cli mcp\n", host)
	return nil
}

func (c *cli) listAgentKeys(ctx context.Context, cl *apiclient.Client) error {
	keys, err := cl.ListAgentKeys(ctx)
	if err != nil {
		return agentKeyError(err)
	}
	tw := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tOWNER\tPROJECTS\tSIGNALS\tACCESS\tPRIVACY\tSTATUS\tEXPIRES\tLAST USED")
	for _, k := range keys {
		projects := strings.Join(k.Projects, ",")
		if k.HiddenProjects > 0 {
			projects += fmt.Sprintf("(+%d)", k.HiddenProjects)
		}
		status := k.Status
		if k.Reduced {
			status += ",reduced"
		}
		lastUsed := "never"
		if k.LastUsedAt != nil {
			lastUsed = *k.LastUsedAt
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", k.ID, k.Name, k.Owner, projects,
			strings.Join(k.Signals, ","), k.Access, k.Privacy, status, dateOf(k.ExpiresAt), lastUsed)
	}
	return tw.Flush()
}

// revokeAgentKey revokes by id, or by name: first among callerEmail's own
// active keys (an owner or admin lists everyone's, kissops-cli agent-key list
// shows a member only their own), falling back to every active key in the
// org sharing that name only when the caller has none of their own by that
// name. A name several matches still share is refused rather than guessed,
// naming id, owner, created and expires for each so rotation is clear.
func (c *cli) revokeAgentKey(ctx context.Context, cl *apiclient.Client, ref, callerEmail string) error {
	id := ref
	var owner string
	if !strings.HasPrefix(ref, "agk_") {
		keys, err := cl.ListAgentKeys(ctx)
		if err != nil {
			return agentKeyError(err)
		}
		matches := activeAgentKeysNamed(keys, ref, callerEmail)
		if len(matches) == 0 {
			matches = activeAgentKeysNamed(keys, ref, "")
		}
		switch len(matches) {
		case 0:
			return fmt.Errorf("agent-key revoke: no active agent key named %q; kissops-cli agent-key list shows your keys", ref)
		case 1:
			id, owner = matches[0].ID, matches[0].Owner
		default:
			return fmt.Errorf("agent-key revoke: %d active keys are named %q: revoke one by id\n%s",
				len(matches), ref, formatAgentKeyMatches(matches))
		}
	}
	if err := cl.RevokeAgentKey(ctx, id); err != nil {
		return agentKeyError(err)
	}
	if owner != "" {
		fmt.Fprintf(c.stderr, "Revoked agent key %s (%s, owner %s).\n", id, ref, owner)
	} else {
		fmt.Fprintf(c.stderr, "Revoked agent key %s.\n", id)
	}
	return nil
}

// activeAgentKeysNamed returns the active keys named name, restricted to
// ownerEmail's own when ownerEmail is not empty.
func activeAgentKeysNamed(keys []apiclient.AgentKey, name, ownerEmail string) []apiclient.AgentKey {
	var out []apiclient.AgentKey
	for _, k := range keys {
		if k.Name != name || k.Status != "active" {
			continue
		}
		if ownerEmail != "" && k.Owner != ownerEmail {
			continue
		}
		out = append(out, k)
	}
	return out
}

// formatAgentKeyMatches renders keys as an "id owner created expires" table
// for the ambiguous-name refusal.
func formatAgentKeyMatches(keys []apiclient.AgentKey) string {
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tOWNER\tCREATED\tEXPIRES")
	for _, k := range keys {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", k.ID, k.Owner, dateOf(k.CreatedAt), dateOf(k.ExpiresAt))
	}
	_ = tw.Flush()
	return strings.TrimRight(b.String(), "\n")
}

// agentKeyError turns the server's refusals into CLI messages: a 400 carries
// the reason (e.g. "raw needs admin or above"), a 404 is a key that is not
// there or not the caller's to revoke.
func agentKeyError(err error) error {
	var status *apiclient.StatusError
	if errors.As(err, &status) {
		switch status.Code {
		case http.StatusBadRequest:
			return errors.New(status.Message)
		case http.StatusNotFound:
			return errors.New("no such agent key, or not one you can revoke")
		case http.StatusForbidden:
			return errors.New("forbidden: check your role and active organization")
		}
	}
	return err
}

// dateOf is the date part of an RFC3339 time.
func dateOf(rfc3339 string) string {
	if len(rfc3339) >= 10 {
		return rfc3339[:10]
	}
	return rfc3339
}
