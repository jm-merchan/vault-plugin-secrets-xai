// SPDX-License-Identifier: MPL-2.0

package xaisecrets

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestClientValidateCreateDelete(t *testing.T) {
	mock := newMockXAI("mgmt-secret", "team-1")
	srv := mock.start(t)
	client := newClient(srv.URL, "mgmt-secret", "team-1", nil)
	client.pollWait = time.Millisecond

	info, err := client.Validate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if info.TeamID != "team-1" {
		t.Fatalf("team id = %q", info.TeamID)
	}

	exp := time.Now().Add(time.Hour)
	key, err := client.CreateAPIKey(context.Background(), CreateAPIKeyRequest{
		Name:       "vault-lumen-abcd1234",
		ACLs:       []string{"api-key:model:*", "api-key:endpoint:chat"},
		ExpireTime: &exp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if key.APIKey == "" || key.APIKeyID == "" {
		t.Fatalf("incomplete key: %+v", key)
	}
	if err := client.WaitForPropagation(context.Background(), key.APIKeyID, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteAPIKey(context.Background(), key.APIKeyID); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteAPIKey(context.Background(), key.APIKeyID); err != nil {
		t.Fatalf("second delete should be idempotent: %v", err)
	}
}

func TestClientUnauthorized(t *testing.T) {
	mock := newMockXAI("mgmt-secret", "team-1")
	srv := mock.start(t)
	client := newClient(srv.URL, "wrong", "team-1", nil)
	_, err := client.Validate(context.Background())
	if err == nil {
		t.Fatal("expected unauthorized error")
	}
}

func TestWaitForPropagationTimeout(t *testing.T) {
	mock := newMockXAI("mgmt-secret", "team-1")
	srv := mock.start(t)
	client := newClient(srv.URL, "mgmt-secret", "team-1", nil)
	client.pollWait = time.Millisecond

	key, err := client.CreateAPIKey(context.Background(), CreateAPIKeyRequest{
		Name: "vault-timeout",
		ACLs: defaultACLs,
	})
	if err != nil {
		t.Fatal(err)
	}
	mock.mu.Lock()
	mock.propagated[key.APIKeyID] = false
	mock.mu.Unlock()

	err = client.WaitForPropagation(context.Background(), key.APIKeyID, 20*time.Millisecond)
	if err == nil {
		t.Fatal("expected timeout")
	}
}

func TestCreateAPIKeyDeletesUnusableKey(t *testing.T) {
	tests := map[string]struct {
		setup   func(*mockXAI)
		wantErr string
	}{
		"ACLs dropped": {
			setup:   func(m *mockXAI) { m.dropACLs = true },
			wantErr: "without the requested ACLs",
		},
		"secret missing": {
			setup:   func(m *mockXAI) { m.dropSecret = true },
			wantErr: "missing apiKey",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			mock := newMockXAI("mgmt-secret", "team-1")
			tc.setup(mock)
			srv := mock.start(t)
			client := newClient(srv.URL, "mgmt-secret", "team-1", nil)

			key, err := client.CreateAPIKey(context.Background(), CreateAPIKeyRequest{
				Name: "vault-rejected",
				ACLs: defaultACLs,
			})
			if err == nil {
				t.Fatalf("expected an error, got key %+v", key)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}

			mock.mu.Lock()
			defer mock.mu.Unlock()
			if len(mock.createBodies) != 1 {
				t.Fatalf("create calls = %d", len(mock.createBodies))
			}
			if len(mock.keys) != 0 || len(mock.deleted) != 1 {
				t.Fatalf("keys left in xAI = %d, deleted = %v", len(mock.keys), mock.deleted)
			}
		})
	}
}

func TestCreateAPIKeyReportsFailedCleanup(t *testing.T) {
	mock := newMockXAI("mgmt-secret", "team-1")
	mock.dropACLs = true
	mock.failDelete = true
	srv := mock.start(t)
	client := newClient(srv.URL, "mgmt-secret", "team-1", nil)

	_, err := client.CreateAPIKey(context.Background(), CreateAPIKeyRequest{
		Name: "vault-rejected",
		ACLs: defaultACLs,
	})
	if err == nil {
		t.Fatal("expected an error")
	}
	// The operator needs the cause and the ID to delete the key by hand.
	for _, want := range []string{"without the requested ACLs", "key-1", "HTTP 503"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error = %v, want it to contain %q", err, want)
		}
	}
}

func TestSanitizeKeyName(t *testing.T) {
	got := sanitizeKeyName("vault lumen/role!")
	if got != "vault-lumen-role" {
		t.Fatalf("got %q", got)
	}
	if sanitizeKeyName("***") != "vault-key" {
		t.Fatalf("empty sanitize = %q", sanitizeKeyName("***"))
	}
}
