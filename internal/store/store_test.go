package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreMigrationsUserAndVacuumBackup(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "panel.db")

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	if err := st.IntegrityCheck(ctx); err != nil {
		t.Fatalf("IntegrityCheck: %v", err)
	}

	u, err := st.CreateUser(ctx, "admin", "$argon2id$v=19$m=65536,t=3,p=2$salt$hash")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if u.Username != "admin" {
		t.Fatalf("unexpected user: %+v", u)
	}

	if err := st.WriteAudit(ctx, "admin", "127.0.0.1", "test.action", "panel", "success", ""); err != nil {
		t.Fatalf("WriteAudit: %v", err)
	}
	logs, err := st.ListRecentAudit(ctx, 10)
	if err != nil || len(logs) != 1 {
		t.Fatalf("expected 1 audit log, got %d (err=%v)", len(logs), err)
	}

	snapPath := filepath.Join(dir, "snap.db")
	if err := st.VacuumInto(snapPath); err != nil {
		t.Fatalf("VacuumInto: %v", err)
	}
	snapStore, err := Open(snapPath)
	if err != nil {
		t.Fatalf("Open snapshot: %v", err)
	}
	defer snapStore.Close()
	admin2, err := snapStore.GetPrimaryAdmin(ctx)
	if err != nil || admin2.Username != "admin" {
		t.Fatalf("snapshot missing admin user: %v", err)
	}

	// Verify join-token note extraction & non-destructive node display alias updates (preserving raw OS hostname)
	now := time.Now().UTC()
	if err := st.CreateJoinToken(ctx, "tok-hash-1", "香港边缘-01", "admin", now.Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	note, err := st.ConsumeJoinTokenReturningNote(ctx, "tok-hash-1", "node-hk01", now)
	if err != nil || note != "香港边缘-01" {
		t.Fatalf("expected join token note '香港边缘-01', got %q (err=%v)", note, err)
	}
	if err := st.UpsertNode(ctx, &NodeRecord{
		ID:       "node-hk01",
		Name:     note,
		Hostname: "ecs-hk-raw-host",
		OS:       "debian",
		Arch:     "amd64",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateNodeName(ctx, "node-hk01", "香港生产网关-A"); err != nil {
		t.Fatal(err)
	}
	gotNode, err := st.GetNode(ctx, "node-hk01")
	if err != nil || gotNode.Name != "香港生产网关-A" || gotNode.Hostname != "ecs-hk-raw-host" {
		t.Fatalf("expected alias updated while preserving raw OS hostname, got %+v (err=%v)", gotNode, err)
	}
}
