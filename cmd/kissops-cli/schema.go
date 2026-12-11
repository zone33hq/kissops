// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package main

import "github.com/zone33hq/kissops/internal/apply"

const schemaUsage = `Usage: kissops-cli schema

Print the JSON Schema of kissops.yaml, the one editors fetch from
<host>/schema/kissops.json.
`

func (c *cli) schema(args []string) error {
	if err := parseNoArgs(c.newFlags("schema", schemaUsage), args); err != nil {
		return err
	}
	_, err := c.stdout.Write(apply.SchemaJSON)
	return err
}
