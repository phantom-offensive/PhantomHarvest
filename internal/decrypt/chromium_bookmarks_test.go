//go:build decrypt

package decrypt

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func TestDumpChromiumBookmarks(t *testing.T) {
	dir := t.TempDir()

	bm := `{
	  "roots": {
	    "bookmark_bar": {
	      "name": "Bookmarks bar",
	      "type": "folder",
	      "children": [
	        {"name": "Google", "type": "url", "url": "https://google.com/"},
	        {"name": "Work", "type": "folder", "children": [
	          {"name": "GitHub", "type": "url", "url": "https://github.com/"}
	        ]}
	      ]
	    },
	    "other": {
	      "name": "Other bookmarks",
	      "type": "folder",
	      "children": [
	        {"name": "Example", "type": "url", "url": "https://example.com/"}
	      ]
	    }
	  }
	}`

	if err := os.WriteFile(filepath.Join(dir, "Bookmarks"), []byte(bm), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := DumpChromiumBookmarks(dir, "Chrome")
	if err != nil {
		t.Fatal(err)
	}

	if len(got) != 3 {
		t.Fatalf("expected 3 bookmarks, got %d", len(got))
	}

	urls := map[string]bool{}
	var keys []string
	for _, f := range got {
		if f.Type != "chromium_bookmark" {
			t.Fatalf("unexpected type %q", f.Type)
		}
		if f.Category != "Browser" {
			t.Fatalf("unexpected category %q", f.Category)
		}
		urls[f.Value] = true
		keys = append(keys, f.Key)
	}
	sort.Strings(keys)

	for _, want := range []string{"https://google.com/", "https://github.com/", "https://example.com/"} {
		if !urls[want] {
			t.Errorf("missing bookmark url %q", want)
		}
	}
	if !strings.Contains(strings.Join(keys, "|"), "Google") {
		t.Errorf("expected Google in keys, got %v", keys)
	}
	if !strings.Contains(strings.Join(keys, "|"), "Chrome") {
		t.Errorf("expected browser name in keys, got %v", keys)
	}
}
