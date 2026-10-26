// Package cache provides a disk-backed JSON cache keyed by source and CVE ID.
//
// Layout on disk:
//
//	<dir>/<version>/<key>.json
//
// where <key> is typically "<source>/<cve-id>" (e.g. "nvd/CVE-2023-38408").
// Slashes in the key become path separators, so each source gets its own
// subdirectory automatically.
//
// Each file stores a JSON envelope:
//
//	{"expires_at":"2026-10-26T09:00:00Z","data":<raw json>}
//
// Eviction is TTL-only: expired entries are detected on read and treated as a
// cache miss; no background sweep is needed for a CLI tool.
//
// Cache versioning: the <version> path component equals internal/version.Version,
// so every lyntel upgrade automatically invalidates all prior entries.
package cache

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ErrMiss is returned by Get when no valid cached value exists.
var ErrMiss = errors.New("cache miss")

// Cache is the minimal interface consumed by the enrichers.
type Cache interface {
	// Get deserialises the cached value into v.
	// Returns ErrMiss if the entry is absent or expired.
	Get(key string, v any) error
	// Set serialises v and stores it with the given TTL.
	Set(key string, v any, ttl time.Duration) error
}

// envelope is what we write to disk.
type envelope struct {
	ExpiresAt time.Time       `json:"expires_at"`
	Data      json.RawMessage `json:"data"`
}

// Disk implements Cache using the local filesystem.
type Disk struct {
	baseDir string // <dir>/<version>
}

// NewDisk creates a Disk cache rooted at filepath.Join(dir, version).
// Neither dir nor version are created eagerly; directories are created on the
// first Set call that needs them.
func NewDisk(dir, version string) *Disk {
	return &Disk{baseDir: filepath.Join(dir, version)}
}

// path converts a key like "nvd/CVE-2023-38408" into an absolute file path.
func (d *Disk) path(key string) string {
	// filepath.Join handles the "/" in the key as a path separator.
	return filepath.Join(d.baseDir, filepath.FromSlash(key)+".json")
}

// Get reads the cached entry. Returns ErrMiss on absence, expiry, or any
// I/O / decode error (no reason to propagate transient read errors to callers).
func (d *Disk) Get(key string, v any) error {
	data, err := os.ReadFile(d.path(key))
	if err != nil {
		return ErrMiss
	}

	var env envelope
	if err := json.Unmarshal(data, &env); err != nil {
		return ErrMiss
	}

	if time.Now().After(env.ExpiresAt) {
		return ErrMiss
	}

	if err := json.Unmarshal(env.Data, v); err != nil {
		return fmt.Errorf("cache decode: %w", err)
	}
	return nil
}

// Set serialises v and writes it atomically (write-then-rename) to avoid
// leaving a partial file if the process is interrupted.
func (d *Disk) Set(key string, v any, ttl time.Duration) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("cache marshal: %w", err)
	}

	env := envelope{
		ExpiresAt: time.Now().Add(ttl),
		Data:      raw,
	}
	payload, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("cache marshal envelope: %w", err)
	}

	dest := d.path(key)
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return fmt.Errorf("cache mkdir: %w", err)
	}

	// Write to a sibling temp file, then rename for atomicity.
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".tmp-")
	if err != nil {
		return fmt.Errorf("cache tempfile: %w", err)
	}
	tmpName := tmp.Name()

	if _, err := tmp.Write(payload); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("cache write: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("cache close: %w", err)
	}
	if err := os.Rename(tmpName, dest); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("cache rename: %w", err)
	}
	return nil
}
