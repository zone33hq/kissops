// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/zone33hq/kissops/internal/apiclient"
)

//nolint:gosec // G101: usage text, not a credential
const apikeyUsage = `Usage:
  kissops-cli apikey create --name NAME [--host URL] [--email EMAIL]
        Create an API key and print only the key on stdout, e.g.
        kissops-cli apikey create --name github-ci | gh secret set KISSOPS_TOKEN
  kissops-cli apikey list [--host URL] [--email EMAIL]
  kissops-cli apikey revoke ID [--host URL] [--email EMAIL]

These commands ask for the email and password of an owner or admin, and log
out when done: an API key, the saved one included, cannot create, list or
revoke API keys. Settings → API keys does the same in the browser.
`

func (c *cli) apikey(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(c.stderr, apikeyUsage)
		return errReported
	}
	sub := args[0]
	switch sub {
	case "create", "list", "revoke":
	case "-h", "-help", "--help", "help":
		fmt.Fprint(c.stdout, apikeyUsage)
		return nil
	default:
		return fmt.Errorf("apikey: unknown subcommand %q: want create, list or revoke", sub)
	}
	fl := c.newFlags("apikey "+sub, apikeyUsage)
	host := fl.String("host", "", "KissOPS base URL (default: $KISSOPS_HOST, else the saved host)")
	email := fl.String("email", "", "owner or admin email (asked when not given)")
	name := ""
	if sub == "create" {
		fl.StringVar(&name, "name", "", "name of the new key, e.g. github-ci")
	}
	positional, err := parseArgs(fl, args[1:])
	if err != nil {
		return err
	}
	switch {
	case sub == "revoke" && len(positional) != 1:
		return errors.New("apikey revoke: want one key id, e.g. kissops-cli apikey revoke ak_…")
	case sub != "revoke" && len(positional) > 0:
		return fmt.Errorf("apikey %s: unexpected argument %q", sub, positional[0])
	case sub == "create" && strings.TrimSpace(name) == "":
		return errors.New("apikey create: --name is required, e.g. --name github-ci")
	}
	h, _ := c.resolve(*host, "")
	if h == "" {
		return errors.New("apikey: no host: pass --host, set KISSOPS_HOST or run kissops-cli login")
	}

	ask, err := c.prompts("kissops-cli apikey needs an interactive terminal to ask for your password — or create the key in Settings → API keys")
	if err != nil {
		return err
	}
	ctx := context.Background()
	return withSession(ctx, h, *email, ask, func(cl *apiclient.Client) error {
		switch sub {
		case "create":
			return c.createAPIKey(ctx, cl, name)
		case "list":
			return c.listAPIKeys(ctx, cl)
		default:
			return c.revokeAPIKey(ctx, cl, positional[0])
		}
	})
}

// createAPIKey prints only the new key on stdout, so that it can be piped;
// the rest goes to stderr.
func (c *cli) createAPIKey(ctx context.Context, cl *apiclient.Client, name string) error {
	token, key, err := cl.CreateAPIKey(ctx, name)
	if err != nil {
		return roleError(err, "create")
	}
	if _, err := fmt.Fprintln(c.stdout, token); err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Created API key %q (%s). The key is printed once, on stdout.\n", key.Name, key.ID)
	return nil
}

func (c *cli) listAPIKeys(ctx context.Context, cl *apiclient.Client) error {
	keys, err := cl.ListAPIKeys(ctx)
	if err != nil {
		return roleError(err, "list")
	}
	tw := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tPREFIX\tCREATED\tLAST USED")
	for _, k := range keys {
		lastUsed := "never"
		if k.LastUsedAt != nil {
			lastUsed = *k.LastUsedAt
		}
		fmt.Fprintf(tw, "%s\t%s\t%s…\t%s\t%s\n", k.ID, k.Name, k.Prefix, k.CreatedAt, lastUsed)
	}
	return tw.Flush()
}

func (c *cli) revokeAPIKey(ctx context.Context, cl *apiclient.Client, id string) error {
	if err := cl.RevokeAPIKey(ctx, id); err != nil {
		return roleError(err, "revoke")
	}
	fmt.Fprintf(c.stderr, "Revoked API key %s.\n", id)
	return nil
}
