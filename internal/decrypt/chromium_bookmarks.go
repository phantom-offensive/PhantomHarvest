//go:build decrypt

package decrypt

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// chromiumBookmarkNode mirrors a node in the Chromium "Bookmarks" JSON file.
// Folders have Children; leaf bookmarks have a URL and Type == "url".
type chromiumBookmarkNode struct {
	Name     string                 `json:"name"`
	Type     string                 `json:"type"`
	URL      string                 `json:"url"`
	Children []chromiumBookmarkNode `json:"children"`
}

type chromiumBookmarksFile struct {
	Roots map[string]chromiumBookmarkNode `json:"roots"`
}

// DumpChromiumBookmarks reads a Chromium-family profile's Bookmarks JSON file
// and returns one DecryptedFinding per bookmark (name + URL). Chrome, Edge,
// Brave and Opera all store bookmarks in the same JSON layout, so this works
// for every Chromium-based browser without any browser-specific code.
func DumpChromiumBookmarks(profileDir, browserName string) ([]DecryptedFinding, error) {
	path := filepath.Join(profileDir, "Bookmarks")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read Bookmarks: %w", err)
	}

	var bf chromiumBookmarksFile
	if err := json.Unmarshal(data, &bf); err != nil {
		return nil, fmt.Errorf("parse Bookmarks: %w", err)
	}

	var out []DecryptedFinding
	for _, root := range bf.Roots {
		walkChromiumBookmarks(root, browserName, path, &out)
	}
	return out, nil
}

func walkChromiumBookmarks(node chromiumBookmarkNode, browserName, path string, out *[]DecryptedFinding) {
	if node.Type == "url" && node.URL != "" {
		*out = append(*out, DecryptedFinding{
			Category:   "Browser",
			Type:       "chromium_bookmark",
			File:       path,
			Key:        browserName + " | " + node.Name,
			Value:      node.URL,
			Confidence: ConfHigh,
		})
	}
	for _, child := range node.Children {
		walkChromiumBookmarks(child, browserName, path, out)
	}
}
