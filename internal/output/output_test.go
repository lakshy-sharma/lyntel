package output

import (
	"testing"
)

func TestNewWriter_Table(t *testing.T) {
	w, err := NewWriter("table", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if w == nil {
		t.Error("writer is nil")
	}
}

func TestNewWriter_JSON(t *testing.T) {
	w, err := NewWriter("json", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if w == nil {
		t.Error("writer is nil")
	}
}

func TestNewWriter_Markdown(t *testing.T) {
	w, err := NewWriter("markdown", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if w == nil {
		t.Error("writer is nil")
	}
}

func TestNewWriter_EmptyFormatDefaultsToTable(t *testing.T) {
	w, err := NewWriter("", "")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if w == nil {
		t.Error("writer is nil")
	}
}

func TestNewWriter_UnknownFormat(t *testing.T) {
	_, err := NewWriter("xml", "")
	if err == nil {
		t.Error("expected error for unknown format 'xml'")
	}
}

func TestNewWriter_BadOutPath(t *testing.T) {
	// Writing to a non-existent directory should fail
	_, err := NewWriter("json", "/nonexistent/dir/output.json")
	if err == nil {
		t.Error("expected error for bad output path")
	}
}
