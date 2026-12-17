//go:build with_tailscale

package main

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/pkg/stdcopy"
	"github.com/docker/go-connections/nat"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTailscaleDocker(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	docker := newDockerClient(t)
	if _, err := docker.Ping(ctx); err != nil {
		t.Skipf("Docker is unavailable: %v", err)
	}
	exec := func(t require.TestingT, id string, args ...string) string {
		cmd, err := docker.ContainerExecCreate(ctx, id, container.ExecOptions{
			Cmd:          args,
			AttachStdout: true,
			AttachStderr: true,
		})
		require.NoError(t, err)
		attach, err := docker.ContainerExecAttach(ctx, cmd.ID, container.ExecAttachOptions{})
		require.NoError(t, err)
		defer attach.Close()
		var stdout, stderr bytes.Buffer
		_, err = stdcopy.StdCopy(&stdout, &stderr, attach.Reader)
		require.NoError(t, err)
		result, err := docker.ContainerExecInspect(ctx, cmd.ID)
		require.NoError(t, err)
		require.Zero(t, result.ExitCode, "%s", stderr.String())
		return strings.TrimSpace(stdout.String())
	}

	loopback := netip.MustParseAddr("127.0.0.1")
	port := F.ToString(reserveTCPPort(t, loopback))
	stunPort := F.ToString(reserveUDPPort(t, loopback))
	controlURL := "https://localhost:" + port
	ca, cert, key := createSelfSignedCertificate(t, "localhost")
	server := startDockerContainer(t, DockerOptions{
		Image:       "headscale/headscale:0.29.7",
		Cmd:         []string{"serve"},
		NetworkMode: "bridge",
		PortBindings: nat.PortMap{
			nat.Port(port + "/tcp"):     {{HostIP: loopback.String(), HostPort: port}},
			nat.Port(stunPort + "/udp"): {{HostIP: loopback.String(), HostPort: stunPort}},
		},
		Bind: map[string]string{
			"headscale.yml": "/etc/headscale/config.yaml:ro",
			cert:            "/etc/headscale/cert.pem:ro",
			key:             "/etc/headscale/key.pem:ro",
		},
		Env: []string{
			"HEADSCALE_SERVER_URL=" + controlURL,
			"HEADSCALE_LISTEN_ADDR=0.0.0.0:" + port,
			"HEADSCALE_DERP_SERVER_STUN_LISTEN_ADDR=0.0.0.0:" + stunPort,
		},
	})
	require.EventuallyWithT(t, func(check *assert.CollectT) {
		exec(check, server, "/ko-app/headscale", "health")
	}, 15*time.Second, 200*time.Millisecond)
	exec(t, server, "/ko-app/headscale", "users", "create", "test")
	authKey := exec(t, server, "/ko-app/headscale", "preauthkeys", "create", "--reusable", "--user", "1")
	official := startDockerContainer(t, DockerOptions{
		Image:       "tailscale/tailscale:v1.106.3",
		NetworkMode: container.NetworkMode("container:" + server),
		Bind:        map[string]string{ca: "/ca.pem:ro"},
		Env:         []string{"SSL_CERT_FILE=/ca.pem"},
		EntryPoint:  "sh",
		Cmd: []string{"-ec", `
for host in 127.0.0.1 ::1; do
  nc -lk -s "$host" -p 18080 -e cat &
  nc -lu -s "$host" -p 18080 -e cat &
  nc -lu -s "$host" -p 18081 -e cat &
done
exec tailscaled --tun=userspace-networking --no-logs-no-support --statedir=/var/lib/tailscale`},
	})
	exec(t, official, "tailscale", "up", "--login-server="+controlURL, "--authkey="+authKey, "--hostname=official", "--accept-dns=false", "--timeout=20s")
	instance := startInstance(t, option.Options{
		Certificate: &option.CertificateOptions{CertificatePath: []string{ca}},
		DNS: &option.DNSOptions{RawDNSOptions: option.RawDNSOptions{
			Servers: []option.DNSServerOptions{
				{Type: C.DNSTypeTailscale, Tag: "mesh-dns", Options: &option.TailscaleDNSServerOptions{Endpoint: "mesh", AcceptSearchDomain: true}},
				{Type: C.DNSTypeLocal, Tag: "local", Options: &option.LocalDNSServerOptions{}},
			},
		}},
		Route: &option.RouteOptions{Final: "mesh", DefaultDomainResolver: &option.DomainResolveOptions{Server: "local"}},
		Endpoints: []option.Endpoint{{
			Type: C.TypeTailscale,
			Tag:  "mesh",
			Options: &option.TailscaleEndpointOptions{
				StateDirectory:    t.TempDir(),
				TaildropDirectory: t.TempDir(),
				ControlURL:        controlURL,
				Hostname:          "box",
				AuthKey:           authKey,
				OnDemand:          true,
			},
		}},
	})
	endpoint, loaded := instance.Endpoint().Get("mesh")
	require.True(t, loaded)
	provider := endpoint.(adapter.TailscaleEndpoint)
	waitState := func(state string) *adapter.TailscaleEndpointStatus {
		t.Helper()
		waitCtx, stop := context.WithTimeout(ctx, 30*time.Second)
		defer stop()
		var result *adapter.TailscaleEndpointStatus
		err := provider.SubscribeTailscaleStatus(waitCtx, func(status *adapter.TailscaleEndpointStatus) {
			if status.BackendState == state {
				result = status
				stop()
			}
		})
		require.ErrorIs(t, err, context.Canceled)
		return result
	}
	status := waitState("Running")
	require.Len(t, status.UserGroups, 1)
	require.Len(t, status.UserGroups[0].Peers, 1)
	peer := status.UserGroups[0].Peers[0]
	local := status.Self.TailscaleIPs[0]
	require.Len(t, peer.TailscaleIPs, 2)
	testTCP := func(host string) {
		t.Helper()
		conn, err := endpoint.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(host, 18080))
		require.NoError(t, err, "TCP %s", host)
		require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
		require.NoError(t, writeAndReadEcho(conn, bytes.Repeat([]byte("tailscale"), 8192)))
		conn.Close()
	}
	for _, host := range []string{"official", "official.mesh.test", peer.TailscaleIPs[0], peer.TailscaleIPs[1]} {
		testTCP(host)
	}
	for index, address := range peer.TailscaleIPs {
		conn, err := endpoint.DialContext(ctx, N.NetworkUDP, M.ParseSocksaddrHostPort(address, 18080+uint16(index)))
		require.NoError(t, err, "UDP %s", address)
		require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
		require.NoError(t, writeAndReadPacketEcho(conn, bytes.Repeat([]byte("tailscale"), 128)))
		conn.Close()
	}
	exec(t, official, "tailscale", "ping", "--tsmp", "--c=1", "--until-direct=false", local)
	require.EventuallyWithT(t, func(check *assert.CollectT) {
		targets := exec(check, official, "tailscale", "file", "cp", "--targets")
		require.Contains(check, strings.Fields(targets), local)
	}, 15*time.Second, 200*time.Millisecond)
	exec(t, official, "tailscale", "file", "cp", "/ca.pem", local+":")
	file, size, err := provider.OpenTaildropFile("ca.pem")
	require.NoError(t, err)
	defer file.Close()
	require.NoError(t, provider.SendTaildropFile(ctx, peer.StableID, "copy.pem", size, file, func(int64) {}))
	exec(t, official, "tailscale", "file", "get", "/")
	exec(t, official, "cmp", "/ca.pem", "/copy.pem")

	endpoint.(adapter.OnDemandEndpoint).SetKeepIdleConnections(false)
	waitState("Stopped")
	testTCP(peer.TailscaleIPs[0])
}
