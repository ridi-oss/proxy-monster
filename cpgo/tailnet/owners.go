package tailnet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"

	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tsnet"
)

// Owners names the person owning a tailnet device by its address, once Set has the joined node; before
// that every lookup fails.
type Owners struct {
	node atomic.Pointer[tsnet.Server]
}

// Set is the joined node to look devices up through.
func (o *Owners) Set(s *tsnet.Server) { o.node.Store(s) }

// Owner is the login name of the person owning the device at ip.
func (o *Owners) Owner(ctx context.Context, ip string) (string, error) {
	s := o.node.Load()
	if s == nil {
		return "", errors.New("tailnet: not joined")
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", fmt.Errorf("tailnet: requester %q is not an address", ip)
	}
	lc, err := s.LocalClient()
	if err != nil {
		return "", fmt.Errorf("tailnet: %w", err)
	}
	who, err := lc.WhoIs(ctx, addr.String())
	if err != nil {
		return "", fmt.Errorf("tailnet: who is %s: %w", addr, err)
	}
	return owner(who)
}

// owner refuses a tagged device, which belongs to its tags rather than a person, and one shared in from
// another tailnet.
func owner(who *apitype.WhoIsResponse) (string, error) {
	switch {
	case who == nil || who.Node == nil || who.UserProfile == nil:
		return "", errors.New("tailnet: no device")
	case who.Node.IsTagged():
		return "", fmt.Errorf("tailnet: %s is a tagged device", who.Node.Name)
	case !who.Node.Sharer.IsZero():
		return "", fmt.Errorf("tailnet: %s is shared in from another tailnet", who.Node.Name)
	case who.UserProfile.LoginName == "":
		return "", fmt.Errorf("tailnet: %s has no owner", who.Node.Name)
	}
	return who.UserProfile.LoginName, nil
}
