//go:build with_tailscale

package tailscale

import (
	"context"
	"maps"
	"net/netip"
	"os"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-tailscale"
	"github.com/sagernet/sing-tailscale/control"
	"github.com/sagernet/sing-tailscale/taildrop"
	"github.com/sagernet/sing/common"
)

var _ adapter.TailscaleEndpoint = (*Endpoint)(nil)

func (t *Endpoint) SubscribeTailscaleStatus(ctx context.Context, fn func(*adapter.TailscaleEndpointStatus)) error {
	filesChanged := make(chan struct{}, 1)
	err := t.taildrop.watch(t.taildrop.fileWatchers, filesChanged)
	if err != nil {
		return err
	}
	defer t.taildrop.unwatch(t.taildrop.fileWatchers, filesChanged)
	for {
		snapshot := t.client.Snapshot()
		fn(t.status(snapshot))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-snapshot.Changed:
		case <-filesChanged:
			if t.taildrop.isClosed() {
				return os.ErrClosed
			}
		}
	}
}

func (t *Endpoint) status(snapshot *tailscale.Snapshot) *adapter.TailscaleEndpointStatus {
	result := &adapter.TailscaleEndpointStatus{
		BackendState:       snapshot.State,
		AuthURL:            snapshot.AuthURL,
		KeyAuth:            t.keyAuth,
		WaitingFileCount:   t.taildrop.waitingFileCount(),
		ReceivingFileCount: t.taildrop.receivingFileCount(),
		UnreadFileCount:    t.taildrop.unreadFileCount(),
	}
	network := snapshot.Network
	if network == nil {
		return result
	}
	result.NetworkName = network.Domain
	result.Self = statusPeer(network.Self)
	result.Self.Online = snapshot.Online
	result.MagicDNSSuffix = snapshot.DNS.Suffix
	if network.DNS != nil {
		result.CertDomains = network.DNS.CertDomains
	}
	result.CanShareFiles = taildrop.Enabled(snapshot)
	groups := make(map[int64]*adapter.TailscaleUserGroup)
	for _, id := range slices.Sorted(maps.Keys(network.Peers)) {
		node := network.Peers[id]
		group := groups[node.User]
		if group == nil {
			profile := network.UserProfiles[node.User]
			group = &adapter.TailscaleUserGroup{
				UserID:        node.User,
				LoginName:     profile.LoginName,
				DisplayName:   profile.DisplayName,
				ProfilePicURL: profile.ProfilePicURL,
			}
			groups[node.User] = group
			result.UserGroups = append(result.UserGroups, group)
		}
		peer := statusPeer(node)
		stats := t.client.Stats(node.Key)
		peer.Active = stats.Active
		peer.RxBytes = stats.RxBytes
		peer.TxBytes = stats.TxBytes
		_, err := taildrop.Target(snapshot, node.StableID)
		peer.CanReceiveFiles = err == nil
		if snapshot.ExitNode != nil && snapshot.ExitNode.ID == node.ID {
			peer.ExitNode = true
			result.ExitNode = peer
		}
		group.Peers = append(group.Peers, peer)
	}
	for _, group := range result.UserGroups {
		slices.SortStableFunc(group.Peers, func(a, b *adapter.TailscalePeer) int {
			if a.Online == b.Online {
				return 0
			}
			if a.Online {
				return -1
			}
			return 1
		})
	}
	return result
}

func statusPeer(node *control.Node) *adapter.TailscalePeer {
	peer := &adapter.TailscalePeer{
		StableID:       node.StableID,
		HostName:       node.Hostinfo.Hostname,
		DNSName:        node.Name,
		OS:             node.Hostinfo.OS,
		SSHHostKeys:    node.Hostinfo.SSHHostKeys,
		Online:         common.PtrValueOrDefault(node.Online),
		ExitNodeOption: node.ExitNodeOption(),
		ShareeNode:     node.Hostinfo.ShareeNode,
		Expired:        node.Expired,
		UserID:         node.User,
		TailscaleIPs: common.Map(node.Addresses, func(prefix netip.Prefix) string {
			return prefix.Addr().String()
		}),
	}
	if !node.KeyExpiry.IsZero() {
		peer.KeyExpiry = node.KeyExpiry.Unix()
	}
	if node.LastSeen != nil {
		peer.LastSeen = node.LastSeen.Unix()
	}
	return peer
}
