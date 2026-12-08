package collect_logs

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tooLongName is over the zip format's 65535-byte name limit, so the zip writer refuses it.
var tooLongName = strings.Repeat("n", 1<<16)

func TestWriteZipArchive_NeverOverwritesAnExistingFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "bundle.zip")
	if err := os.WriteFile(out, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}

	n, err := writeZipArchive(out, nil, []archiveBlob{{Name: "a.txt", Content: "a"}})

	if err == nil || !strings.Contains(err.Error(), "failed to create archive file") {
		t.Fatalf("writeZipArchive over an existing file = %d, %v; want a create error", n, err)
	}
	if got, _ := os.ReadFile(out); string(got) != "keep me" {
		t.Errorf("existing file changed to %q", got)
	}
}

func TestWriteZipArchive_SkipsEntriesThatCannotBeArchived(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.log")
	if err := os.WriteFile(good, []byte("good line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "bundle.zip")

	n, err := writeZipArchive(out, []archiveEntry{
		{Name: "missing.log", Path: filepath.Join(dir, "missing.log")}, // cannot be opened
		{Name: "good.log", Path: good},
	}, []archiveBlob{{Name: "info.txt", Content: "info"}})

	if err != nil {
		t.Fatalf("writeZipArchive: %v", err)
	}
	if n != 1 {
		t.Errorf("written = %d, want 1 (only the readable entry)", n)
	}
	members := readZipMembers(t, out)
	if string(members["good.log"]) != "good line\n" || string(members["info.txt"]) != "info" {
		t.Errorf("archive members = %v, want good.log and info.txt", zipMemberNames(members))
	}
	if _, ok := members["missing.log"]; ok {
		t.Error("archive holds the missing entry")
	}
}

func TestWriteZipArchive_BlobThatCannotBeAddedFailsTheArchive(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.log")
	if err := os.WriteFile(good, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "bundle.zip")

	n, err := writeZipArchive(out, []archiveEntry{{Name: "good.log", Path: good}},
		[]archiveBlob{{Name: tooLongName, Content: "y"}})

	if err == nil || !strings.Contains(err.Error(), "failed to add") {
		t.Fatalf("writeZipArchive with a bad blob = %v, want a failed-to-add error", err)
	}
	if n != 1 {
		t.Errorf("written = %d, want 1: the entry before the failing blob is counted", n)
	}
}

func zipMemberNames(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
