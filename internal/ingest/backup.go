// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Zone33 Technologies SASU

package ingest

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zone33hq/kissops/internal/domain"
	"github.com/zone33hq/kissops/internal/privacy"
	"github.com/zone33hq/kissops/internal/storage/tenant"
)

// BackupReportHandler accepts POST /v1/backup/report — arbitrary text or JSON
// describing the outcome of a backup job. Inserts an append-only,
// hash-chained row keyed to the source. The body is shielded before the row
// is hashed or stored: job output often echoes connection strings and
// environment variables.
type BackupReportHandler struct {
	tokens  TokenLookup
	backups domain.BackupStore
}

func NewBackupReportHandler(tokens TokenLookup, backups domain.BackupStore) *BackupReportHandler {
	return &BackupReportHandler{tokens: tokens, backups: backups}
}

func (h *BackupReportHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := extractToken(r)
	if token == "" {
		http.Error(w, "missing token", http.StatusUnauthorized)
		return
	}
	tok, err := h.tokens.LookupIngestToken(r.Context(), token)
	if err != nil || tok == nil {
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}
	if !requireServerToken(w, tok) {
		return
	}
	// The token is what yields the org, so the storage tenant scope can only
	// be bound now — everything below this line writes as that tenant.
	ctx := tenant.With(r.Context(), tok.OrgID)
	r = r.WithContext(ctx)
	body, err := readBody(r)
	if err != nil {
		writeBodyError(w, err)
		return
	}
	const maxBytes = 64 * 1024
	if len(body) > maxBytes {
		body = body[:maxBytes]
	}
	source := r.Header.Get("X-Source")
	if source == "" {
		source = r.URL.Query().Get("source")
	}
	var sizeBytes int64
	if s := r.Header.Get("X-Size-Bytes"); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			sizeBytes = n
		}
	}

	format := "text"
	bodyStr := string(body)
	trimmed := strings.TrimSpace(bodyStr)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var parsed any
		if err := json.Unmarshal([]byte(trimmed), &parsed); err == nil {
			format = "json"
			pretty, _ := json.MarshalIndent(privacy.ShieldValue(parsed), "", "  ")
			bodyStr = string(pretty)
			// Source / size_bytes may be inside the JSON body — extract if not
			// already supplied via headers.
			if m, ok := parsed.(map[string]any); ok {
				if source == "" {
					if s, ok := m["source"].(string); ok {
						source = s
					}
				}
				if sizeBytes == 0 {
					if f, ok := m["size_bytes"].(float64); ok {
						sizeBytes = int64(f)
					}
				}
			}
		}
	}
	if format == "text" {
		bodyStr = privacy.ShieldString(bodyStr)
	}
	if source == "" {
		source = "default"
	}

	rec := &domain.BackupReport{
		OrgID:     tok.OrgID,
		ProjectID: tok.ProjectID,
		Source:    source,
		Format:    format,
		Body:      bodyStr,
		SizeBytes: sizeBytes,
		Timestamp: time.Now().UTC(),
	}
	out, err := h.backups.IngestReport(r.Context(), rec)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id":       out.ID,
		"ts":       out.Timestamp.Format(time.RFC3339),
		"row_hash": out.RowHash,
		"source":   out.Source,
	})
}

// BackupInventoryHandler accepts POST /v1/backup/inventory — a JSON inventory
// or a free-text format (ls -lR, aws s3 ls --recursive). Replaces the
// previous inventory for (org, project, source).
type BackupInventoryHandler struct {
	tokens  TokenLookup
	backups domain.BackupStore
}

func NewBackupInventoryHandler(tokens TokenLookup, backups domain.BackupStore) *BackupInventoryHandler {
	return &BackupInventoryHandler{tokens: tokens, backups: backups}
}

type jsonInventoryPayload struct {
	Source string `json:"source"`
	Items  []struct {
		Name       string `json:"name"`
		SizeBytes  int64  `json:"size_bytes"`
		ModifiedTS string `json:"modified_ts"`
	} `json:"items"`
}

func (h *BackupInventoryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := extractToken(r)
	if token == "" {
		http.Error(w, "missing token", http.StatusUnauthorized)
		return
	}
	tok, err := h.tokens.LookupIngestToken(r.Context(), token)
	if err != nil || tok == nil {
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}
	if !requireServerToken(w, tok) {
		return
	}
	// The token is what yields the org, so the storage tenant scope can only
	// be bound now — everything below this line writes as that tenant.
	ctx := tenant.With(r.Context(), tok.OrgID)
	r = r.WithContext(ctx)
	body, err := readBody(r)
	if err != nil {
		writeBodyError(w, err)
		return
	}
	source := r.Header.Get("X-Source")
	if source == "" {
		source = r.URL.Query().Get("source")
	}
	trimmed := bytes.TrimSpace(body)
	var items []domain.BackupInventoryItem
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var p jsonInventoryPayload
		if err := json.Unmarshal(trimmed, &p); err != nil {
			http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
			return
		}
		if source == "" {
			source = p.Source
		}
		for _, it := range p.Items {
			ts, _ := time.Parse(time.RFC3339, it.ModifiedTS)
			if ts.IsZero() {
				ts = time.Now().UTC()
			}
			items = append(items, domain.BackupInventoryItem{
				Name: it.Name, SizeBytes: it.SizeBytes, ModifiedAt: ts,
			})
		}
	} else {
		items = parseInventoryText(string(body), time.Now().UTC())
	}
	if source == "" {
		source = "default"
	}

	if len(items) == 0 {
		// Fall back to storing as a report so the data isn't lost.
		_, _ = h.backups.IngestReport(r.Context(), &domain.BackupReport{
			OrgID:     tok.OrgID,
			ProjectID: tok.ProjectID,
			Source:    source,
			Format:    "text",
			Body:      privacy.ShieldString(string(body)),
			Timestamp: time.Now().UTC(),
		})
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"items":0,"warning":"unrecognised format; stored as report instead"}`))
		return
	}

	snap := &domain.BackupInventorySnapshot{
		OrgID: tok.OrgID, ProjectID: tok.ProjectID, Source: source, Items: items,
	}
	if err := h.backups.ReplaceInventory(r.Context(), snap, time.Now().UTC()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"items":  len(items),
		"source": source,
	})
}

// parseInventoryText handles two free-text formats: `ls -lR` output and
// `aws s3 ls --recursive --human-readable` output. Unknown lines are skipped.
// We do not need precise mtime parsing for the demo — best-effort is fine.
func parseInventoryText(in string, fallbackTS time.Time) []domain.BackupInventoryItem {
	var out []domain.BackupInventoryItem
	for _, line := range strings.Split(in, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// aws s3 ls --recursive --human-readable
		//   2026-01-02 03:04:05  12.3 KiB  path/to/file.tar.gz
		if it, ok := parseS3Line(line); ok {
			out = append(out, it)
			continue
		}
		// ls -lR style:
		//   -rw-r--r-- 1 user grp 12345 Jan  2 03:04 backup.sql.gz
		if it, ok := parseLsLine(line, fallbackTS); ok {
			out = append(out, it)
			continue
		}
	}
	return out
}

func parseS3Line(line string) (domain.BackupInventoryItem, bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 {
		return domain.BackupInventoryItem{}, false
	}
	ts, err := time.Parse("2006-01-02 15:04:05", fields[0]+" "+fields[1])
	if err != nil {
		return domain.BackupInventoryItem{}, false
	}
	size, err := parseHumanSize(fields[2] + " " + fields[3])
	if err != nil {
		return domain.BackupInventoryItem{}, false
	}
	name := strings.Join(fields[4:], " ")
	return domain.BackupInventoryItem{Name: name, SizeBytes: size, ModifiedAt: ts}, true
}

func parseLsLine(line string, fallback time.Time) (domain.BackupInventoryItem, bool) {
	fields := strings.Fields(line)
	if len(fields) < 9 {
		return domain.BackupInventoryItem{}, false
	}
	// ls -l first byte: -|d|l, skip directories and links.
	if !strings.HasPrefix(fields[0], "-") {
		return domain.BackupInventoryItem{}, false
	}
	size, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil {
		return domain.BackupInventoryItem{}, false
	}
	name := strings.Join(fields[8:], " ")
	return domain.BackupInventoryItem{Name: name, SizeBytes: size, ModifiedAt: fallback}, true
}

func parseHumanSize(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, ' '); i > 0 {
		num, err := strconv.ParseFloat(s[:i], 64)
		if err != nil {
			return 0, err
		}
		unit := strings.ToLower(s[i+1:])
		switch unit {
		case "b", "bytes":
			return int64(num), nil
		case "kib", "kb":
			return int64(num * 1024), nil
		case "mib", "mb":
			return int64(num * 1024 * 1024), nil
		case "gib", "gb":
			return int64(num * 1024 * 1024 * 1024), nil
		case "tib", "tb":
			return int64(num * 1024 * 1024 * 1024 * 1024), nil
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

// guard against unused imports if some branches are removed in future refactors
var _ context.Context
