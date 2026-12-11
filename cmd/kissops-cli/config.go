// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/zone33hq/kissops/internal/apiclient"
)

// fileConfig is ~/.kissops/config.json: the host and API key kissops-cli login
// saved.
type fileConfig struct {
	Host  string `json:"host"`
	Token string `json:"token"`
}

// configPath is ~/.kissops/config.json, ~ being $HOME.
func (c *cli) configPath() (string, error) {
	home := c.getenv("HOME")
	if home == "" {
		return "", errors.New("HOME is not set: cannot find ~/.kissops/config.json")
	}
	return filepath.Join(home, ".kissops", "config.json"), nil
}

// loadConfig reads the config file; a missing or unreadable one is empty.
func (c *cli) loadConfig() fileConfig {
	var fc fileConfig
	path, err := c.configPath()
	if err != nil {
		return fc
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return fc
	}
	_ = json.Unmarshal(b, &fc)
	return fc
}

// saveConfig replaces the config file with fc and returns its path. The new
// content goes to a 0600 temporary file renamed into place, so the key is
// never readable by others, even over an existing file that was.
func (c *cli) saveConfig(fc fileConfig) (string, error) {
	path, err := c.configPath()
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	b, err := json.MarshalIndent(fc, "", "  ")
	if err != nil {
		return "", err
	}
	f, err := os.CreateTemp(dir, ".config-*.json")
	if err != nil {
		return "", err
	}
	_, err = f.Write(append(b, '\n'))
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return path, nil
}

// resolve returns the host and API key to use: the flags, else KISSOPS_HOST
// and KISSOPS_TOKEN, else the config file.
func (c *cli) resolve(flagHost, flagToken string) (host, token string) {
	fc := c.loadConfig()
	return cmp.Or(flagHost, c.getenv("KISSOPS_HOST"), fc.Host), cmp.Or(flagToken, c.getenv("KISSOPS_TOKEN"), fc.Token)
}

const loginUsage = `Usage: kissops-cli login [--host URL] [--email EMAIL] [--token KEY]

Ask for your email and password, create an API key named cli-<hostname>, save
the host and the key to ~/.kissops/config.json (mode 0600), revoke the cli- key
a previous login saved there for the same host (a key saved with --token is
kept), and log out. The password only goes to the server: it is never stored.
Creating a key takes an owner or admin. Without a terminal, pass --token with a
key from Settings → API keys.
`

func (c *cli) login(args []string) error {
	fl := c.newFlags("login", loginUsage)
	host := fl.String("host", "", "KissOPS base URL, e.g. https://kissops.example.com (default: $KISSOPS_HOST, else the saved host)")
	email := fl.String("email", "", "your email (asked when not given)")
	token := fl.String("token", "", "save this API key (kops_…) instead of logging in")
	if err := parseNoArgs(fl, args); err != nil {
		return err
	}
	h, _ := c.resolve(*host, "")
	if h == "" {
		return errors.New("login: --host is required, e.g. --host https://kissops.example.com")
	}
	if *token != "" {
		path, err := c.saveConfig(fileConfig{Host: h, Token: *token})
		if err != nil {
			return err
		}
		fmt.Fprintf(c.stderr, "wrote %s\n", path)
		return nil
	}

	ask, err := c.prompts("kissops-cli login needs an interactive terminal to ask for your password — or pass --token with an API key from Settings → API keys")
	if err != nil {
		return err
	}
	ctx := context.Background()
	name := apiKeyName()
	saved := c.loadConfig()
	var key *apiclient.APIKey
	err = withSession(ctx, h, *email, ask, func(cl *apiclient.Client) error {
		secret, created, err := cl.CreateAPIKey(ctx, name)
		if err != nil {
			return roleError(err, "create")
		}
		key = created
		if _, err := c.saveConfig(fileConfig{Host: h, Token: secret}); err != nil {
			return fmt.Errorf("API key %q was created but not saved: %w (revoke it: kissops-cli apikey revoke %s)", name, err, created.ID)
		}
		// Only once the new key is saved: until then, the saved key is the
		// one this machine has.
		if saved.Host == h {
			c.revokeSavedKey(ctx, cl, saved.Token, created.ID)
		}
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(c.stderr, "Logged in to %s. API key %q saved to ~/.kissops/config.json (revoke: kissops-cli apikey revoke %s)\n", h, name, key.ID)
	return nil
}

// revokeSavedKey revokes token, the API key a previous login to the same host
// saved, when it is a key login created. The server keeps a key's first 13
// characters as its prefix, so the key is found among the active ones by
// that: it is revoked only when exactly one active key other than the one just
// created (newID) has the prefix, and its name starts with cli-. A key saved
// with --token — a CI key copied from Settings, say — or a prefix several keys
// share is left alone, and nothing is said about it (Ruling 31). Best effort:
// a failure is a note naming the prefix, never either key.
func (c *cli) revokeSavedKey(ctx context.Context, cl *apiclient.Client, token, newID string) {
	const prefixLen = 13 // mintAPIKey's, in internal/web/handlers
	if len(token) <= prefixLen {
		return // no key the server mints is this short
	}
	prefix := token[:prefixLen]
	keys, err := cl.ListAPIKeys(ctx)
	if err == nil {
		match := slices.DeleteFunc(keys, func(k apiclient.APIKey) bool { return k.Prefix != prefix || k.ID == newID })
		if len(match) != 1 || !strings.HasPrefix(match[0].Name, "cli-") {
			return
		}
		if err = cl.RevokeAPIKey(ctx, match[0].ID); err == nil {
			fmt.Fprintf(c.stderr, "Revoked the API key saved before (prefix %s).\n", prefix)
			return
		}
	}
	fmt.Fprintf(c.stderr, "note: the API key saved before (prefix %s) was not revoked: %v — revoke it in Settings → API keys\n", prefix, err)
}

// withSession logs in to host as a person, with an email (asked for unless
// given) and a password, runs fn with the session, then logs it out, also
// when fn fails. The password only goes to the server: it is never stored or
// printed.
func withSession(ctx context.Context, host, email string, ask prompter, fn func(*apiclient.Client) error) error {
	if email == "" {
		var err error
		if email, err = ask.email(); err != nil {
			return fmt.Errorf("read email: %w", err)
		}
	}
	if email = strings.TrimSpace(email); email == "" {
		return errors.New("an email is required")
	}
	password, err := ask.password()
	if err != nil {
		return fmt.Errorf("read password: %w", err)
	}
	if password == "" {
		return errors.New("a password is required")
	}
	cl, err := apiclient.Login(ctx, host, email, password)
	if err != nil {
		return fmt.Errorf("log in to %s: %w", host, err)
	}
	err = fn(cl)
	_ = cl.Logout(ctx) // best effort: the session expires anyway
	return err
}

// roleError explains a 403 from the API keys endpoints, which a session gets
// when its user is not an owner or admin; verb is create, list or revoke.
func roleError(err error, verb string) error {
	var status *apiclient.StatusError
	if errors.As(err, &status) && status.Code == http.StatusForbidden {
		return fmt.Errorf("your role cannot %s API keys — ask an owner or admin", verb)
	}
	return err
}

// apiKeyName names the key login creates after this machine, cli-<hostname>,
// within the server's 100-character limit.
func apiKeyName() string {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "unknown"
	}
	name := "cli-" + hostname
	return name[:min(len(name), 100)]
}
