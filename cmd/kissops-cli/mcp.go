// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/zone33hq/kissops/internal/mcpserver"
)

const mcpUsage = `Usage: kissops-cli mcp [--host URL] [--token KEY]

Serve KissOPS to an AI agent over MCP, on stdin and stdout, read-only. Start it
from an MCP client, for example:

  claude mcp add kissops -e KISSOPS_AGENT_TOKEN=kagt_… -- kissops-cli mcp

The agent key (kagt_…) comes from --token or KISSOPS_AGENT_TOKEN, never from
~/.kissops/config.json, which holds the admin key kissops-cli login saved. Prefer
KISSOPS_AGENT_TOKEN over --token: flags are visible to other users on the
machine (ps, /proc) in a way environment variables are not. The host comes
from --host, else KISSOPS_HOST, else the host saved by kissops-cli login. Create
an agent key in Settings → Agents, or with kissops-cli agent-key create. The
server decides what the key can read and records every call.
`

func (c *cli) mcpServe(args []string) error {
	fl := c.newFlags("mcp", mcpUsage)
	host := fl.String("host", "", "KissOPS base URL (default: $KISSOPS_HOST, else the host saved by kissops-cli login)")
	token := fl.String("token", "", "agent key, kagt_… (default and preferred: $KISSOPS_AGENT_TOKEN — a flag is visible in ps)")
	if err := parseNoArgs(fl, args); err != nil {
		return err
	}
	tok := cmp.Or(*token, c.getenv("KISSOPS_AGENT_TOKEN"))
	if tok == "" {
		return errors.New("mcp: no agent key: set KISSOPS_AGENT_TOKEN or pass --token (create one in Settings → Agents or with `kissops-cli agent-key create`)")
	}
	tok, err := mcpserver.CheckToken(tok)
	if err != nil {
		return err
	}
	// Only the host may come from the config file: the key saved there is the
	// admin key kissops-cli login created.
	h := cmp.Or(*host, c.getenv("KISSOPS_HOST"), c.loadConfig().Host)
	if h == "" {
		return errors.New("mcp: no KissOPS host: pass --host or set KISSOPS_HOST")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv, err := mcpserver.New(ctx, mcpserver.Options{Host: h, Token: tok, Version: cliVersion()})
	if err != nil {
		return err
	}
	if c.interactive {
		fmt.Fprintln(c.stderr, "kissops-cli mcp talks MCP on stdin and stdout. Start it from an MCP client instead, e.g.\n  claude mcp add kissops -e KISSOPS_AGENT_TOKEN=kagt_… -- kissops-cli mcp")
	}
	err = srv.Run(ctx, &mcp.IOTransport{Reader: io.NopCloser(c.stdin), Writer: nopWriteCloser{c.stdout}})
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

// nopWriteCloser gives the MCP transport a stdout it can close without
// closing the real one.
type nopWriteCloser struct{ io.Writer }

func (nopWriteCloser) Close() error { return nil }

// cliVersion is the module version this binary was built at, or "dev".
func cliVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "dev"
}
