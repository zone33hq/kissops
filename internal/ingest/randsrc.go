// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import "crypto/rand"

// cryptoRandReader is the source of randomness for generating placeholder
// event IDs. Kept in its own file so the sentry.go can stay focused on
// payload parsing.
var cryptoRandReader = rand.Reader
