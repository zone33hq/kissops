// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

// Package shipper sends agent payloads to the KissOPS server.
//
// Strategy: simple bearer-token POST with up to 3 attempts and exponential
// backoff. No on-disk queue — a dropped 60s tick is acceptable; the next
// tick carries fresh state.
package shipper

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"
)

// Client posts batches to the agent ingest endpoints.
type Client struct {
	base    string
	token   string
	http    *http.Client
	backoff []time.Duration
	// sleep waits d or until ctx is done. Injected so tests run the retry
	// loop without waiting 21 seconds.
	sleep func(ctx context.Context, d time.Duration) error
}

// New constructs a Client. baseURL has no trailing slash.
func New(baseURL, token string, httpTimeout time.Duration) *Client {
	c := &Client{
		base:    baseURL,
		token:   token,
		http:    &http.Client{Timeout: httpTimeout},
		backoff: []time.Duration{1 * time.Second, 4 * time.Second, 16 * time.Second},
	}
	c.sleep = func(ctx context.Context, d time.Duration) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
			return nil
		}
	}
	return c
}

// Post serializes body as JSON and POSTs it to base+path with retries.
// Errors are logged but not returned: ingest failures must not crash the
// agent.
func (c *Client) Post(ctx context.Context, path string, body any) {
	buf, err := json.Marshal(body)
	if err != nil {
		log.Printf("shipper: marshal %s: %v", path, err)
		return
	}
	var lastErr error
	for attempt := 0; attempt < len(c.backoff)+1; attempt++ {
		if attempt > 0 {
			if err := c.sleep(ctx, c.backoff[attempt-1]); err != nil {
				return
			}
		}
		err := c.do(ctx, path, buf)
		if err == nil {
			return
		}
		lastErr = err
	}
	log.Printf("shipper: POST %s failed after retries: %v", path, lastErr)
}

func (c *Client) do(ctx context.Context, path string, buf []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(buf))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	// 4xx is permanent — don't retry. 5xx is transient.
	if resp.StatusCode >= 500 {
		return fmt.Errorf("server %d", resp.StatusCode)
	}
	if resp.StatusCode >= 400 {
		// Log and stop retrying.
		log.Printf("shipper: POST %s rejected %d (permanent, not retrying)", path, resp.StatusCode)
		return nil
	}
	return nil
}
