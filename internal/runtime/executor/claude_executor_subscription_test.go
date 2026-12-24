package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	claudeauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/claude"
	sdkauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/auth"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type claudeSubscriptionRefreshExecutor struct {
	*ClaudeExecutor
	plan   string
	status string
}

func (e *claudeSubscriptionRefreshExecutor) Refresh(_ context.Context, auth *cliproxyauth.Auth) (*cliproxyauth.Auth, error) {
	applyClaudeSubscription(auth, &claudeauth.ClaudeTokenData{OrganizationType: e.plan, SubscriptionStatus: e.status})
	return auth, nil
}

func TestClaudeSubscriptionTogglesAccount(t *testing.T) {
	type step struct {
		manual       *bool
		plan         string
		status       string
		wantDisabled bool
	}
	on, off := false, true
	testCases := map[string][]step{
		"lapse and renewal": {
			{plan: "claude_pro", status: "active"},
			{plan: "claude_free", wantDisabled: true},
			{plan: "claude_free", wantDisabled: true},
			{plan: "claude_max", status: "active"},
		},
		"ended subscription": {
			{plan: "claude_pro", status: "canceled", wantDisabled: true},
			{plan: "claude_pro", status: "active"},
		},
		"manual disable survives lapse and renewal": {
			{manual: &off, wantDisabled: true},
			{plan: "claude_free", wantDisabled: true},
			{plan: "claude_pro", status: "active", wantDisabled: true},
		},
		"manual disable after automatic disable": {
			{plan: "claude_free", wantDisabled: true},
			{manual: &on},
			{manual: &off, wantDisabled: true},
			{plan: "claude_pro", status: "active", wantDisabled: true},
		},
		"unknown state changes nothing": {
			{},
			{plan: "claude_pro", status: "past_due"},
			{plan: "claude_free", wantDisabled: true},
			{wantDisabled: true},
			{plan: "claude_pro", status: "past_due", wantDisabled: true},
		},
	}

	for name, steps := range testCases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			store := sdkauth.NewFileTokenStore()
			store.SetBaseDir(dir)
			manager := cliproxyauth.NewManager(store, nil, nil)
			executor := &claudeSubscriptionRefreshExecutor{ClaudeExecutor: &ClaudeExecutor{}}
			manager.RegisterExecutor(executor)
			const id = "claude-subscription.json"
			if _, errRegister := manager.Register(t.Context(), &cliproxyauth.Auth{
				ID:       id,
				FileName: id,
				Provider: "claude",
				Status:   cliproxyauth.StatusActive,
				Metadata: map[string]any{"type": "claude", "access_token": "access", "refresh_token": "refresh"},
			}); errRegister != nil {
				t.Fatal(errRegister)
			}

			for i, current := range steps {
				if current.manual != nil {
					auth, _ := manager.GetByID(id)
					auth.Disabled = *current.manual
					auth.Status = cliproxyauth.StatusActive
					if auth.Disabled {
						auth.Status = cliproxyauth.StatusDisabled
					}
					if _, errUpdate := manager.Update(t.Context(), auth); errUpdate != nil {
						t.Fatal(errUpdate)
					}
				} else {
					executor.plan, executor.status = current.plan, current.status
					if _, errRefresh := manager.ForceRefreshAuth(t.Context(), id); errRefresh != nil {
						t.Fatal(errRefresh)
					}
				}

				auth, _ := manager.GetByID(id)
				if auth.Disabled != current.wantDisabled || (auth.Status == cliproxyauth.StatusDisabled) != current.wantDisabled {
					t.Fatalf("step %d: disabled = %t, status = %q, want disabled %t", i, auth.Disabled, auth.Status, current.wantDisabled)
				}
				raw, errRead := os.ReadFile(filepath.Join(dir, id))
				if errRead != nil {
					t.Fatal(errRead)
				}
				var saved struct {
					Disabled bool `json:"disabled"`
				}
				if errUnmarshal := json.Unmarshal(raw, &saved); errUnmarshal != nil {
					t.Fatal(errUnmarshal)
				}
				if saved.Disabled != current.wantDisabled {
					t.Fatalf("step %d: saved disabled = %t, want %t", i, saved.Disabled, current.wantDisabled)
				}
			}
		})
	}
}
