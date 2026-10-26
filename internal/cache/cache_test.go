package cache

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// ---- helpers ----------------------------------------------------------------

func newTempCache(t *testing.T) *Disk {
	t.Helper()
	return NewDisk(t.TempDir(), "v0.1.0")
}

// ---- Get / Set roundtrip ----------------------------------------------------

func TestSetGet_Roundtrip(t *testing.T) {
	c := newTempCache(t)

	type payload struct {
		Score float64 `json:"score"`
	}

	if err := c.Set("nvd/CVE-2023-0001", payload{Score: 9.8}, time.Hour); err != nil {
		t.Fatalf("Set: %v", err)
	}

	var got payload
	if err := c.Get("nvd/CVE-2023-0001", &got); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Score != 9.8 {
		t.Errorf("Score=%v, want 9.8", got.Score)
	}
}

// ---- ErrMiss on absent key --------------------------------------------------

func TestGet_MissOnAbsent(t *testing.T) {
	c := newTempCache(t)
	var v any
	err := c.Get("nvd/CVE-9999-0000", &v)
	if !errors.Is(err, ErrMiss) {
		t.Fatalf("expected ErrMiss, got %v", err)
	}
}

// ---- ErrMiss on expired entry -----------------------------------------------

func TestGet_MissOnExpired(t *testing.T) {
	c := newTempCache(t)

	if err := c.Set("epss/CVE-2023-0002", map[string]float64{"epss": 0.5}, -time.Second); err != nil {
		t.Fatalf("Set: %v", err)
	}

	var v any
	if err := c.Get("epss/CVE-2023-0002", &v); !errors.Is(err, ErrMiss) {
		t.Fatalf("expected ErrMiss for expired entry, got %v", err)
	}
}

// ---- Version isolation ------------------------------------------------------

func TestVersionIsolation(t *testing.T) {
	dir := t.TempDir()
	c1 := NewDisk(dir, "v0.1.0")
	c2 := NewDisk(dir, "v0.2.0")

	if err := c1.Set("nvd/CVE-2023-0003", "old", time.Hour); err != nil {
		t.Fatalf("Set c1: %v", err)
	}

	var v string
	// c2 must not see c1's entry.
	if err := c2.Get("nvd/CVE-2023-0003", &v); !errors.Is(err, ErrMiss) {
		t.Fatalf("c2 should miss c1 entry, got err=%v value=%q", err, v)
	}
}

// ---- Directory structure ----------------------------------------------------

func TestPathLayout(t *testing.T) {
	c := NewDisk("/var/cache/lyntel", "v1.2.3")
	got := c.path("nvd/CVE-2023-38408")
	want := filepath.Join("/var/cache/lyntel", "v1.2.3", "nvd", "CVE-2023-38408.json")
	if got != want {
		t.Errorf("path=%q, want %q", got, want)
	}
}

// ---- Overwrite existing entry -----------------------------------------------

func TestSet_Overwrite(t *testing.T) {
	c := newTempCache(t)

	c.Set("nvd/CVE-2023-0004", "first", time.Hour)  //nolint:errcheck
	c.Set("nvd/CVE-2023-0004", "second", time.Hour) //nolint:errcheck

	var v string
	if err := c.Get("nvd/CVE-2023-0004", &v); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if v != "second" {
		t.Errorf("got %q, want second", v)
	}
}
