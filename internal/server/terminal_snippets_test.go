package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/NotPeppa/ZeroPanel/internal/store"
)

func TestTerminalSnippetsDefaultSaveAndMergeReset(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "panel.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open temp store: %v", err)
	}
	defer st.Close()

	srv := &CoreServer{
		opts: Options{
			Store: st,
		},
	}

	// 1. Initial GET returns curated built-in defaults
	req1 := httptest.NewRequest(http.MethodGet, "/api/v1/terminal/snippets", nil)
	rec1 := httptest.NewRecorder()
	srv.handleGetTerminalSnippets(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 on initial GET, got %d", rec1.Code)
	}
	var resp1 struct {
		Items      []TerminalSnippet `json:"items"`
		Customized bool              `json:"customized"`
	}
	if err := json.Unmarshal(rec1.Body.Bytes(), &resp1); err != nil {
		t.Fatalf("decode initial GET: %v", err)
	}
	if resp1.Customized || len(resp1.Items) < 10 {
		t.Fatalf("expected uncustomized defaults (>=10 items), got customized=%v len=%d", resp1.Customized, len(resp1.Items))
	}

	// 2. Save custom list (preserving trailing space on parameterized command)
	savePayload := map[string]any{
		"items": []TerminalSnippet{
			{
				Title:       "重启 Nginx",
				Category:    "Web 运维",
				Command:     "nginx -t && systemctl reload nginx",
				Description: "先校验配置再平滑重载",
				AutoEnter:   true,
			},
			{
				Title:     "查看指定端口占用",
				Category:  "网络与端口",
				Command:   "ss -tulnp | grep :",
				AutoEnter: false,
			},
		},
	}
	rawSave, _ := json.Marshal(savePayload)
	req2 := httptest.NewRequest(http.MethodPut, "/api/v1/terminal/snippets", bytes.NewReader(rawSave))
	rec2 := httptest.NewRecorder()
	srv.handleSaveTerminalSnippets(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 on PUT, got %d: %s", rec2.Code, rec2.Body.String())
	}

	// 3. Subsequent GET returns saved custom list with generated IDs and intact trailing colon/space
	req3 := httptest.NewRequest(http.MethodGet, "/api/v1/terminal/snippets", nil)
	rec3 := httptest.NewRecorder()
	srv.handleGetTerminalSnippets(rec3, req3)
	var resp3 struct {
		Items      []TerminalSnippet `json:"items"`
		Customized bool              `json:"customized"`
	}
	_ = json.Unmarshal(rec3.Body.Bytes(), &resp3)
	if !resp3.Customized || len(resp3.Items) != 2 || resp3.Items[0].ID == "" {
		t.Fatalf("unexpected saved items: %+v", resp3)
	}
	if resp3.Items[1].Command != "ss -tulnp | grep :" || resp3.Items[1].AutoEnter {
		t.Fatalf("expected parameterized snippet preserved, got %+v", resp3.Items[1])
	}

	// 4. Merge reset restores built-in presets while retaining user custom snippets
	req4 := httptest.NewRequest(http.MethodPost, "/api/v1/terminal/snippets/reset", bytes.NewReader([]byte(`{"mode":"merge"}`)))
	rec4 := httptest.NewRecorder()
	srv.handleResetTerminalSnippets(rec4, req4)
	if rec4.Code != http.StatusOK {
		t.Fatalf("expected 200 on reset merge, got %d", rec4.Code)
	}
	var resp4 struct {
		Items []TerminalSnippet `json:"items"`
	}
	_ = json.Unmarshal(rec4.Body.Bytes(), &resp4)
	if len(resp4.Items) < 12 || resp4.Items[0].Title != "重启 Nginx" {
		t.Fatalf("expected custom snippet kept at front and defaults merged, got len=%d first=%+v", len(resp4.Items), resp4.Items[0])
	}
}
