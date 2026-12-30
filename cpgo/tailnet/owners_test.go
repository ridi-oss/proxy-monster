package tailnet

import (
	"context"
	"strings"
	"testing"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func TestOwnersFailBeforeJoining(t *testing.T) {
	if got, err := new(Owners).Owner(context.Background(), "100.64.0.1"); err == nil || !strings.Contains(err.Error(), "not joined") {
		t.Fatalf("got %q %v", got, err)
	}
}

func TestOwner(t *testing.T) {
	alice := &tailcfg.UserProfile{LoginName: "alice@example.com"}
	for _, tc := range []struct {
		name, want, err string
		who             *apitype.WhoIsResponse
	}{
		{"a person's device", "alice@example.com", "", &apitype.WhoIsResponse{Node: &tailcfg.Node{Name: "laptop."}, UserProfile: alice}},
		{"tagged", "", "tagged device", &apitype.WhoIsResponse{Node: &tailcfg.Node{Name: "ci.", Tags: []string{"tag:ci"}},
			UserProfile: &tailcfg.UserProfile{LoginName: "tagged-devices"}}},
		{"shared in", "", "shared in", &apitype.WhoIsResponse{Node: &tailcfg.Node{Name: "guest.", Sharer: 7}, UserProfile: alice}},
		{"no login name", "", "no owner", &apitype.WhoIsResponse{Node: &tailcfg.Node{Name: "x."}, UserProfile: &tailcfg.UserProfile{}}},
		{"no node", "", "no device", &apitype.WhoIsResponse{UserProfile: alice}},
		{"nothing", "", "no device", nil},
	} {
		got, err := owner(tc.who)
		if got != tc.want || (tc.err == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.err)) {
			t.Errorf("%s: got %q %v, want %q %q", tc.name, got, err, tc.want, tc.err)
		}
	}
}
