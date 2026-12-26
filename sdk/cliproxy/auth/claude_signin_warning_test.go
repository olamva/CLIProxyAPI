package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRefreshAuthForRequest_ClaudeInvalidGrantWarnsOncePerRefreshToken(t *testing.T) {
	type notice struct {
		message   string
		command   string
		loginArgs []string
	}
	var notices []notice
	previous := notifyClaudeSignIn
	notifyClaudeSignIn = func(message, command string, loginArgs []string) {
		notices = append(notices, notice{message: message, command: command, loginArgs: loginArgs})
	}
	t.Cleanup(func() { notifyClaudeSignIn = previous })

	ctx := context.Background()
	manager := NewManager(nil, &RoundRobinSelector{}, nil)
	manager.RegisterExecutor(&mockOAuthErrorExecutor{
		id:          "claude",
		errToReturn: errors.New(`token refresh failed with status 400: {"error":"invalid_grant","error_description":"Refresh token not found or invalid"}`),
	})
	auth := &Auth{
		ID:       "claude-warn-once",
		Provider: "claude",
		Status:   StatusActive,
		Metadata: map[string]any{
			"type":          "claude",
			"email":         "owner@example.com",
			"access_token":  "expired-token",
			"refresh_token": "refresh-warn-once",
			"expired":       time.Now().Add(-time.Hour).Format(time.RFC3339),
		},
	}
	if _, err := manager.Register(ctx, auth); err != nil {
		t.Fatalf("Register error: %v", err)
	}

	_, _ = manager.refreshAuthForRequest(ctx, auth.ID, "")
	_, _ = manager.refreshAuthForRequest(withForceRefresh(ctx), auth.ID, "")

	if len(notices) != 1 {
		t.Fatalf("notifications = %d, want 1: %+v", len(notices), notices)
	}
	got := notices[0]
	if !strings.Contains(got.message, "owner@example.com") || !strings.HasSuffix(got.message, "Run: "+got.command) {
		t.Fatalf("notification = %q, command = %q, want the account and matching login command", got.message, got.command)
	}
	if !strings.HasSuffix(got.command, " -claude-login") || len(got.loginArgs) == 0 || got.loginArgs[len(got.loginArgs)-1] != "-claude-login" {
		t.Fatalf("command = %q, loginArgs = %v, want trailing -claude-login", got.command, got.loginArgs)
	}
}
