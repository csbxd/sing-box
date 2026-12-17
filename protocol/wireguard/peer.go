package wireguard

import (
	"encoding/base64"
	"time"

	"github.com/sagernet/sing-box/option"
	wg "github.com/sagernet/sing-wireguard"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"

	"go4.org/netipx"
)

type peerOptions struct {
	wg.PeerOptions
	address  M.Socksaddr
	reserved [3]byte
}

func decodeKey(encoded string) ([32]byte, error) {
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return [32]byte{}, err
	}
	if len(data) != 32 {
		return [32]byte{}, E.New("expected 32 bytes, got ", len(data))
	}
	return [32]byte(data), nil
}

func (w *Endpoint) configurePeers(options []option.WireGuardPeer) error {
	var routes netipx.IPSetBuilder
	for index, raw := range options {
		if len(raw.AllowedIPs) == 0 {
			return E.New("missing allowed IPs for peer ", index)
		}
		publicKey, err := decodeKey(raw.PublicKey)
		if err != nil {
			return E.Cause(err, "decode public key for peer ", index)
		}
		peer := peerOptions{PeerOptions: wg.PeerOptions{
			PublicKey:           publicKey,
			AllowedIPs:          raw.AllowedIPs,
			PersistentKeepalive: time.Duration(raw.PersistentKeepaliveInterval) * time.Second,
		}}
		if raw.PreSharedKey != "" {
			peer.PreSharedKey, err = decodeKey(raw.PreSharedKey)
			if err != nil {
				return E.Cause(err, "decode pre-shared key for peer ", index)
			}
		}
		if raw.Address != "" {
			peer.address = M.ParseSocksaddrHostPort(raw.Address, raw.Port).Unwrap()
			w.hasDomain = w.hasDomain || peer.address.IsDomain()
		}
		if len(raw.Reserved) > 0 {
			if len(raw.Reserved) != 3 {
				return E.New("invalid reserved field for peer ", index, ", expected 3 bytes")
			}
			peer.reserved = [3]byte(raw.Reserved)
		}
		w.peers = append(w.peers, peer)
		if w.deviceOptions.System {
			for _, prefix := range peer.AllowedIPs {
				routes.AddPrefix(prefix)
			}
		}
	}
	if w.deviceOptions.System {
		set, err := routes.IPSet()
		if err != nil {
			return err
		}
		w.deviceOptions.Configuration.Routes = set.Prefixes()
	}
	return nil
}
