// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package apply

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// WriteDotenv writes env as KEY=VALUE lines, sorted by key.
func WriteDotenv(w io.Writer, env map[string]string) error {
	if err := checkEnv(env); err != nil {
		return err
	}
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(env)) {
		b.WriteString(k + "=" + env[k] + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// checkEnv refuses a variable that would not stay one KEY=VALUE line: a line
// break in a value would let it add variables of its own. The error names the
// key only, since values are secrets.
func checkEnv(env map[string]string) error {
	for _, k := range slices.Sorted(maps.Keys(env)) {
		if k == "" || strings.ContainsAny(k, "= \t\r\n#") || strings.ContainsAny(env[k], "\r\n") {
			return fmt.Errorf("environment variable %q cannot be written as one KEY=VALUE line", k)
		}
	}
	return nil
}

// UpsertDotenv sets env in the .env file at path, creating the file if need
// be. A line assigning one of env's keys — KEY=… or export KEY=…, as
// DotenvLookup reads it — takes the new value in place, keeping its export
// prefix and indentation; keys the file lacks are appended, sorted. Every
// other line, comments included, stays as it is.
//
// The file holds secrets. An existing one is first made readable by its owner
// only (0600); the new content then goes to a 0600 temporary file beside it,
// renamed over it, so a failed write leaves the file as it was. A symlinked
// .env is updated where it points.
func UpsertDotenv(path string, env map[string]string) error {
	if err := checkEnv(env); err != nil {
		return err
	}
	target := path
	raw, err := os.ReadFile(path)
	switch {
	case err == nil:
		if target, err = filepath.EvalSymlinks(path); err != nil {
			return err
		}
		if err := os.Chmod(target, 0o600); err != nil {
			return err
		}
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}

	var lines []string
	if len(raw) > 0 {
		lines = strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	}
	set := map[string]bool{}
	for i, line := range lines {
		key, _, export, ok := dotenvAssignment(line)
		value, wanted := env[key]
		if !ok || !wanted {
			continue
		}
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		if export {
			indent += "export "
		}
		eol := ""
		if strings.HasSuffix(line, "\r") {
			eol = "\r"
		}
		lines[i] = indent + key + "=" + value + eol
		set[key] = true
	}
	for _, k := range slices.Sorted(maps.Keys(env)) {
		if !set[k] {
			lines = append(lines, k+"="+env[k])
		}
	}
	var content string
	if len(lines) > 0 {
		content = strings.Join(lines, "\n") + "\n"
	}

	return replaceFile(target, content)
}

// replaceFile writes content to a temporary file beside path, created 0600,
// and renames it onto path. On any error the temporary file is removed and
// path is untouched.
func replaceFile(path, content string) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".env.kissops-*")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(f.Name())
		}
	}()
	if _, err = f.WriteString(content); err != nil {
		return errors.Join(err, f.Close())
	}
	if err = f.Sync(); err != nil {
		return errors.Join(err, f.Close())
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// jsonResult is the JSON of a Result. A change is its op, kind, name, detail
// and id: never the desired settings, since a monitor's URL may hold
// credentials and a channel holds an email address or a webhook URL.
type jsonResult struct {
	Project   string            `json:"project"`
	ProjectID string            `json:"project_id"`
	Env       map[string]string `json:"env"`
	Extra     map[string]string `json:"extra"`
	Changes   []jsonChange      `json:"changes"`
}

type jsonChange struct {
	Op     Op     `json:"op"`
	Kind   Kind   `json:"kind"`
	Name   string `json:"name"`
	Detail string `json:"detail,omitempty"`
	ID     string `json:"id,omitempty"`
}

// WriteJSON writes res as an indented JSON object: project (the slug),
// project_id, env, extra and changes.
func WriteJSON(w io.Writer, res *Result) error {
	out := jsonResult{
		Project:   res.ProjectSlug,
		ProjectID: res.ProjectID,
		Env:       nonNil(res.Env),
		Extra:     nonNil(res.Extra),
		Changes:   make([]jsonChange, 0, len(res.Changes)),
	}
	for _, c := range res.Changes {
		out.Changes = append(out.Changes, jsonChange{Op: c.Op, Kind: c.Kind, Name: c.Name, Detail: c.Detail, ID: c.ID})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func nonNil(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// WriteGitHub hands res to the next steps of a GitHub Actions job. It masks
// every value of Env in the job log (::add-mask:: on stdout for KISSOPS_DSN
// and the routing-key tokens), plus the ingest token. KISSOPS_PUBLIC_DSN is
// masked with them although it is not a secret: one rule is simpler than a
// per-variable exception, and a masked non-secret costs nothing. It appends
// Env to envFile ($GITHUB_ENV) as KEY=VALUE lines and, unless summaryFile
// ($GITHUB_STEP_SUMMARY) is "", appends the plan to it as markdown. The
// summary is made of kinds, names and details only, so it holds no secret.
func WriteGitHub(stdout io.Writer, envFile, summaryFile string, res *Result) error {
	if envFile == "" {
		return errors.New("GITHUB_ENV is not set")
	}
	var env bytes.Buffer
	if err := WriteDotenv(&env, res.Env); err != nil {
		return err
	}

	secrets := slices.Collect(maps.Values(res.Env))
	secrets = append(secrets, res.Extra["KISSOPS_INGEST_TOKEN"])
	slices.Sort(secrets)
	var masks strings.Builder
	for _, s := range slices.Compact(secrets) {
		if s != "" {
			masks.WriteString("::add-mask::" + workflowData.Replace(s) + "\n")
		}
	}
	// Masks first: nothing may print a value before the runner hides it.
	if _, err := io.WriteString(stdout, masks.String()); err != nil {
		return err
	}
	if err := appendFile(envFile, env.Bytes(), 0o600); err != nil {
		return fmt.Errorf("GITHUB_ENV: %w", err)
	}
	return WriteGitHubSummary(summaryFile, res)
}

// WriteGitHubSummary appends the plan of res to summaryFile
// ($GITHUB_STEP_SUMMARY) as markdown, or does nothing when summaryFile is "".
// It is the summary WriteGitHub writes, on its own, for a result without an
// environment: a dry run of a project still to be created has a plan for the
// job summary and nothing for GITHUB_ENV. The summary holds kinds, names and
// details only, so no secret.
func WriteGitHubSummary(summaryFile string, res *Result) error {
	if summaryFile == "" {
		return nil
	}
	if err := appendFile(summaryFile, []byte(githubSummary(res)), 0o644); err != nil {
		return fmt.Errorf("GITHUB_STEP_SUMMARY: %w", err)
	}
	return nil
}

// workflowData escapes the data of a workflow command.
var workflowData = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")

func appendFile(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

// githubSummary is the plan as markdown: a heading, a table of the changes
// that are not noop and the plan's last line.
func githubSummary(res *Result) string {
	var b strings.Builder
	b.WriteString("### kissops-cli apply — " + res.ProjectSlug + "\n\n")
	table := false
	for _, c := range res.Changes {
		symbol, ok := opSymbols[c.Op]
		if !ok {
			continue
		}
		if !table {
			b.WriteString("| | Kind | Name | Detail |\n|---|---|---|---|\n")
			table = true
		}
		detail := c.Detail
		if c.Op == OpUndeclared {
			detail = undeclaredHint(c)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", symbol, kindLabel(c), markdownCell.Replace(c.Name), markdownCell.Replace(detail))
	}
	if table {
		b.WriteString("\n")
	}
	b.WriteString(planFooter(res.Changes) + "\n")
	return b.String()
}

// markdownCell keeps a value inside one cell of a markdown table.
var markdownCell = strings.NewReplacer("|", `\|`, "\r", " ", "\n", " ")

// opSymbols marks each op that changes, or reports, something; noop has none.
var opSymbols = map[Op]string{OpCreate: "+", OpUpdate: "~", OpDelete: "-", OpUndeclared: "!"}

// writePlan writes a line per change that is not noop, then the plan's last
// line: `+ monitor cron "x" (every 1m, grace 30s)`, `- backup "y"`, …,
// `Plan: 1 to create, 0 to update, 1 to delete, 0 undeclared.`
func writePlan(w io.Writer, changes []Change) error {
	var b strings.Builder
	for _, c := range changes {
		if line := planLine(c); line != "" {
			b.WriteString(line + "\n")
		}
	}
	b.WriteString(planFooter(changes) + "\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func planLine(c Change) string {
	symbol, ok := opSymbols[c.Op]
	if !ok {
		return ""
	}
	line := symbol + " " + kindLabel(c) + " " + strconv.Quote(c.Name)
	switch c.Op {
	case OpCreate:
		if c.Detail != "" {
			line += " (" + c.Detail + ")"
		}
	case OpUpdate:
		line += ": " + c.Detail
	case OpUndeclared:
		line += " is " + undeclaredHint(c)
	}
	return line
}

// kindLabel names a change's kind for humans. A monitor create or update
// carries its kind, "monitor cron"; the other monitor changes do not.
func kindLabel(c Change) string {
	switch c.Kind {
	case KindMonitor:
		if c.Monitor != nil {
			return "monitor " + c.Monitor.Kind
		}
	case KindRoutingKey:
		return "routing key"
	case KindPolicyLink:
		return "policy link"
	case KindIngestToken:
		return "ingest token"
	case KindPublicKey:
		return "public DSN"
	}
	return string(c.Kind)
}

func undeclaredHint(c Change) string {
	switch c.Kind {
	case KindRoutingKey, KindPublicKey:
		return "not in kissops.yaml (--prune revokes it)"
	case KindPolicy: // apply deletes no policy, prune or not
		return "a duplicate of the managed policy (delete it in KissOPS)"
	}
	return "not in kissops.yaml (--prune deletes it)"
}

func planFooter(changes []Change) string {
	n := map[Op]int{}
	for _, c := range changes {
		n[c.Op]++
	}
	if n[OpCreate]+n[OpUpdate]+n[OpDelete]+n[OpUndeclared] == 0 {
		return "No changes."
	}
	return fmt.Sprintf("Plan: %d to create, %d to update, %d to delete, %d undeclared.",
		n[OpCreate], n[OpUpdate], n[OpDelete], n[OpUndeclared])
}
