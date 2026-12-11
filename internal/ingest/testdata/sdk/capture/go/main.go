// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

//go:build ignore

package main

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/getsentry/sentry-go"
)

func loadConfig(path string) error {
	_, err := os.Open(path)
	return fmt.Errorf("load config: %w", err)
}

func main() {
	err := sentry.Init(sentry.ClientOptions{
		Dsn:         "http://cafebabe@127.0.0.1:" + os.Args[1] + "/1",
		Environment: "capture", Release: "capture-1.0.0", ServerName: "capture-host",
		AttachStacktrace: true,
	})
	if err != nil {
		panic(err)
	}
	if e := loadConfig("/etc/kissops/missing.toml"); e != nil {
		sentry.CaptureException(errors.Unwrap(e))
	}
	sentry.Flush(5 * time.Second)
}
