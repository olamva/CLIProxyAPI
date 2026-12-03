package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRefreshAuthForRequest_ClaudeInvalidGrantWarnsOncePerRefreshToken(t *testing.T) {
	var messages []string
	previous := notifyClaudeSignIn
	notifyClaudeSignIn = func(message string) { messages = append(messages, message) }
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

	if len(messages) != 1 {
		t.Fatalf("notifications = %d, want 1: %q", len(messages), messages)
	}
	if !strings.Contains(messages[0], "owner@example.com") || !strings.HasSuffix(messages[0], " -claude-login") {
		t.Fatalf("notification = %q, want the account and the login command", messages[0])
	}
}
