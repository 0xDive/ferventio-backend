//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/0xDive/ferventio-backend/internal/domain"
	"github.com/0xDive/ferventio-backend/internal/security"
	"github.com/0xDive/ferventio-backend/internal/storage/memory"
)

func contractAuthKey() string {
	return base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
}

func contractCredential(id string) domain.AuthCredential {
	now := time.Now().UTC()
	return domain.AuthCredential{
		ID:              id,
		ClientID:        "client",
		UserID:          "user-" + id,
		Login:           "tester",
		Scopes:          []string{"user:read:chat"},
		AccessToken:     "test-access",
		RefreshToken:    "test-refresh",
		AccessExpiresAt: now.Add(time.Hour),
		LastValidatedAt: now,
		UpdatedAt:       now,
	}
}

func cleanupAuthFixture(t *testing.T, store *PostgresStorage, installation, credentialID string) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := store.pool.Exec(ctx, "DELETE FROM auth_sessions WHERE installation_id = $1", installation); err != nil {
			t.Errorf("clean auth sessions: %v", err)
		}
		if _, err := store.pool.Exec(ctx, "DELETE FROM auth_pending WHERE installation_id = $1", installation); err != nil {
			t.Errorf("clean pending auth: %v", err)
		}
		if _, err := store.pool.Exec(ctx, "DELETE FROM auth_handoffs WHERE installation_id = $1", installation); err != nil {
			t.Errorf("clean auth handoffs: %v", err)
		}
		if _, err := store.pool.Exec(ctx, "DELETE FROM auth_credentials WHERE id = $1", credentialID); err != nil {
			t.Errorf("clean auth credential: %v", err)
		}
	})
}

func TestAuthSessionRepositoryContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		store, err := memory.NewAuthStore(contractAuthKey())
		if err != nil {
			t.Fatal(err)
		}
		checkAuthSessionContract(t, store, "test-installation", contractCredential("test-credential"))
	})
	t.Run("postgres", func(t *testing.T) {
		store := openIntegrationStorage(t, contractAuthKey())
		installation := fmt.Sprintf("contract-auth-%d", time.Now().UnixNano())
		credential := contractCredential(installation + "-credential")
		cleanupAuthFixture(t, store, installation, credential.ID)
		checkAuthSessionContract(t, store, installation, credential)
	})
}

func checkAuthSessionContract(t *testing.T, store domain.AuthRepository, installation string, credential domain.AuthCredential) {
	t.Helper()
	const secret = "device-secret-for-contract"
	if err := store.PutCredential(credential); err != nil {
		t.Fatal(err)
	}
	loaded, err := store.GetCredential(credential.ID)
	if err != nil || loaded.AccessToken != credential.AccessToken || loaded.RefreshToken != credential.RefreshToken {
		t.Fatalf("credential round-trip failed: %v", err)
	}
	first, _, err := store.CreateSession(credential.ID, installation, secret, time.Hour)
	if err != nil || first == "" {
		t.Fatalf("create first session: %v", err)
	}
	if err := store.CheckSessionBinding(installation, secret); err != nil {
		t.Fatal(err)
	}
	if err := store.CheckSessionBinding(installation, "wrong-secret"); !errors.Is(err, domain.ErrAuthDeviceMismatch) {
		t.Fatalf("mismatched installation preflight: %v", err)
	}
	if err := store.CheckSessionBinding(installation+"-new", "new-secret"); err != nil {
		t.Fatalf("fresh installation: %v", err)
	}
	if _, _, err := store.CreateSession(credential.ID, installation, "wrong-secret", time.Hour); !errors.Is(err, domain.ErrAuthDeviceMismatch) {
		t.Fatalf("secret replacement: %v", err)
	}
	if _, err := store.ResolveSession(first, installation, secret, 0); err != nil {
		t.Fatalf("rejected replacement invalidated original session: %v", err)
	}
	second, _, err := store.CreateSession(credential.ID, installation, secret, time.Hour)
	if err != nil || second == "" || second == first {
		t.Fatalf("same-device session rotation: %v", err)
	}
	if _, err := store.ResolveSession(first, installation, secret, 0); !errors.Is(err, domain.ErrAuthNotFound) {
		t.Fatalf("old session survived rotation: %v", err)
	}
	if _, err := store.ResolveSession(second, installation, "wrong-secret", 0); !errors.Is(err, domain.ErrAuthDeviceMismatch) {
		t.Fatalf("wrong secret accepted by session: %v", err)
	}
	if session, err := store.ResolveSession(second, installation, secret, 0); err != nil || session.CredentialID != credential.ID {
		t.Fatalf("new session missing or incorrect: %v", err)
	}
	if err := store.DeleteSession(second, installation, "wrong-secret"); !errors.Is(err, domain.ErrAuthDeviceMismatch) {
		t.Fatalf("wrong secret could delete session: %v", err)
	}
	if err := store.DeleteSession(second, installation, secret); err != nil {
		t.Fatalf("delete bound session: %v", err)
	}
	if _, err := store.ResolveSession(second, installation, secret, 0); !errors.Is(err, domain.ErrAuthNotFound) {
		t.Fatalf("deleted session remained valid: %v", err)
	}
}

func TestPostgresAuthSessionConcurrentFirstWrite(t *testing.T) {
	store := openIntegrationStorage(t, contractAuthKey())
	for _, tc := range []struct {
		name       string
		sameSecret bool
	}{
		{name: "different secret is rejected"},
		{name: "same secret can rotate", sameSecret: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			installation := fmt.Sprintf("auth-first-write-%d", time.Now().UnixNano())
			credential := contractCredential(installation + "-credential")
			if err := store.PutCredential(credential); err != nil {
				t.Fatal(err)
			}
			cleanupAuthFixture(t, store, installation, credential.ID)
			const originalSecret = "original-device-secret"
			const originalToken = "original-session-token"
			tx, err := store.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(context.Background()) }()
			var pid int32
			if err := tx.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			if _, err := tx.Exec(ctx, `
				INSERT INTO auth_sessions(token_hash, credential_id, installation_id, device_hash, created_at, expires_at)
				VALUES ($1,$2,$3,$4,$5,$6)`, security.HashSecret(originalToken), credential.ID, installation,
				security.HashSecret(originalSecret), now, now.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			contenderSecret := "different-device-secret"
			if tc.sameSecret {
				contenderSecret = originalSecret
			}
			type outcome struct {
				token string
				err   error
			}
			result := make(chan outcome, 1)
			go func() {
				token, _, err := store.CreateSession(credential.ID, installation, contenderSecret, time.Hour)
				result <- outcome{token: token, err: err}
			}()
			waitCtx, waitCancel := context.WithTimeout(ctx, 5*time.Second)
			waitErr := waitForBlockedWriter(waitCtx, store, pid)
			waitCancel()
			if waitErr != nil {
				_ = tx.Rollback(ctx)
				<-result
				t.Fatalf("concurrent session did not reach conflict: %v", waitErr)
			}
			if err := tx.Commit(ctx); err != nil {
				_ = tx.Rollback(ctx)
				<-result
				t.Fatal(err)
			}
			got := <-result
			if tc.sameSecret {
				if got.err != nil || got.token == "" {
					t.Fatalf("same-device rotation failed: %v", got.err)
				}
				if _, err := store.ResolveSession(originalToken, installation, originalSecret, 0); !errors.Is(err, domain.ErrAuthNotFound) {
					t.Fatalf("old token survived rotation: %v", err)
				}
				if _, err := store.ResolveSession(got.token, installation, originalSecret, 0); err != nil {
					t.Fatalf("rotated token invalid: %v", err)
				}
			} else {
				if !errors.Is(got.err, domain.ErrAuthDeviceMismatch) || got.token != "" {
					t.Fatalf("different binding: got %v, want device mismatch", got.err)
				}
				if _, err := store.ResolveSession(originalToken, installation, originalSecret, 0); err != nil {
					t.Fatalf("original session invalidated: %v", err)
				}
			}
		})
	}
}

func TestAuthRevocationValidationContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		store, err := memory.NewAuthStore(contractAuthKey())
		if err != nil {
			t.Fatal(err)
		}
		checkAuthRevocationValidation(t, store, "test-revocation", contractCredential("revocation-credential"))
	})
	t.Run("postgres", func(t *testing.T) {
		store := openIntegrationStorage(t, contractAuthKey())
		installation := fmt.Sprintf("contract-revoke-%d", time.Now().UnixNano())
		credential := contractCredential(installation + "-credential")
		cleanupAuthFixture(t, store, installation, credential.ID)
		checkAuthRevocationValidation(t, store, installation, credential)
	})
}

func checkAuthRevocationValidation(t *testing.T, store domain.AuthRepository, installation string, credential domain.AuthCredential) {
	t.Helper()
	const secret = "current-device-secret"
	const otherSecret = "other-device-secret"
	if err := store.PutCredential(credential); err != nil {
		t.Fatal(err)
	}
	token, _, err := store.CreateSession(credential.ID, installation, secret, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	state := installation + "-pending"
	now := time.Now().UTC()
	pending := domain.PendingAuthRecord{
		InstallationID: installation,
		DeviceHash:     security.HashSecret(otherSecret),
		AppCallbackURI: "ferventio://auth/callback",
		CreatedAt:      now,
		ExpiresAt:      now.Add(time.Hour),
	}
	if err := store.PutPending(state, pending); err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{secret, otherSecret} {
		if removed, err := store.RevokeInstallation(installation, candidate); removed != 0 || !errors.Is(err, domain.ErrAuthDeviceMismatch) {
			t.Fatalf("mixed binding revoke: removed=%d err=%v", removed, err)
		}
		if _, err := store.ResolveSession(token, installation, secret, 0); err != nil {
			t.Fatalf("rejected revoke removed a valid session: %v", err)
		}
		if got, err := store.GetPending(state); err != nil || got.DeviceHash != pending.DeviceHash {
			t.Fatalf("rejected revoke changed pending authorization: %v", err)
		}
	}
	if _, err := store.ConsumePending(state); err != nil {
		t.Fatal(err)
	}
	if removed, err := store.RevokeInstallation(installation, secret); removed != 1 || err != nil {
		t.Fatalf("valid revoke: removed=%d err=%v", removed, err)
	}
	if _, err := store.ResolveSession(token, installation, secret, 0); !errors.Is(err, domain.ErrAuthNotFound) {
		t.Fatalf("revoked session survived: %v", err)
	}
}

func TestCredentialUpdateRepositoryContract(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		store, err := memory.NewAuthStore(contractAuthKey())
		if err != nil {
			t.Fatal(err)
		}
		checkCredentialUpdate(t, store, contractCredential("refresh-contract"))
	})
	t.Run("postgres", func(t *testing.T) {
		store := openIntegrationStorage(t, contractAuthKey())
		credential := contractCredential(fmt.Sprintf("refresh-contract-%d", time.Now().UnixNano()))
		cleanupAuthFixture(t, store, "", credential.ID)
		checkCredentialUpdate(t, store, credential)
	})
}

func checkCredentialUpdate(t *testing.T, store domain.AuthRepository, credential domain.AuthCredential) {
	t.Helper()
	if err := store.UpdateCredential(credential); !errors.Is(err, domain.ErrAuthNotFound) {
		t.Fatalf("update created a missing credential: %v", err)
	}
	if err := store.PutCredential(credential); err != nil {
		t.Fatal(err)
	}
	rotated := credential
	rotated.AccessToken = "rotated-access"
	rotated.RefreshToken = "rotated-refresh"
	rotated.Login = "new-login"
	rotated.UpdatedAt = time.Now().UTC()
	if err := store.UpdateCredential(rotated); err != nil {
		t.Fatal(err)
	}
	wrongOwner := rotated
	wrongOwner.UserID = "another-user"
	if err := store.UpdateCredential(wrongOwner); !errors.Is(err, domain.ErrAuthNotFound) {
		t.Fatalf("update changed credential ownership: %v", err)
	}
	loaded, err := store.GetCredential(credential.ID)
	if err != nil || loaded.UserID != credential.UserID || loaded.AccessToken != rotated.AccessToken ||
		loaded.RefreshToken != rotated.RefreshToken || loaded.Login != rotated.Login {
		t.Fatalf("credential update failed or changed identity: %v", err)
	}
	if err := store.DeleteCredentialIfUnused(credential.ID); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateCredential(rotated); !errors.Is(err, domain.ErrAuthNotFound) {
		t.Fatalf("late refresh restored deleted credential: %v", err)
	}
	if _, err := store.GetCredential(credential.ID); !errors.Is(err, domain.ErrAuthNotFound) {
		t.Fatalf("deleted credential reappeared: %v", err)
	}
}
