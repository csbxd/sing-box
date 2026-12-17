package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/sing/common/debug"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/rw"

	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/client"
	"github.com/docker/docker/errdefs"
	"github.com/docker/docker/pkg/stdcopy"
	"github.com/docker/go-connections/nat"
	"github.com/stretchr/testify/require"
)

type DockerOptions struct {
	Image        string
	EntryPoint   string
	Ports        []uint16
	Cmd          []string
	Env          []string
	Bind         map[string]string
	Stdin        []byte
	Cap          []string
	NetworkMode  container.NetworkMode
	PortBindings nat.PortMap
}

func newDockerClient(t *testing.T) *client.Client {
	t.Helper()
	dockerClient, err := client.NewClientWithOpts(client.FromEnv, client.WithAPIVersionNegotiation())
	require.NoError(t, err)
	t.Cleanup(func() { dockerClient.Close() })
	return dockerClient
}

func startDockerContainer(t *testing.T, options DockerOptions) string {
	t.Helper()
	dockerClient := newDockerClient(t)
	_, _, err := dockerClient.ImageInspectWithRaw(t.Context(), options.Image)
	if errdefs.IsNotFound(err) {
		imageStream, pullErr := dockerClient.ImagePull(t.Context(), options.Image, image.PullOptions{})
		require.NoError(t, pullErr)
		_, err = io.Copy(io.Discard, imageStream)
		imageStream.Close()
	}
	require.NoError(t, err)

	writeStdin := len(options.Stdin) > 0

	var containerOptions container.Config

	if writeStdin {
		containerOptions.OpenStdin = true
		containerOptions.StdinOnce = true
	}

	containerOptions.Image = options.Image
	if options.EntryPoint != "" {
		containerOptions.Entrypoint = []string{options.EntryPoint}
	}
	containerOptions.Cmd = options.Cmd
	containerOptions.Env = options.Env
	containerOptions.ExposedPorts = make(nat.PortSet)

	var hostOptions container.HostConfig
	hostOptions.NetworkMode = options.NetworkMode
	if hostOptions.NetworkMode == "" {
		hostOptions.NetworkMode = "host"
	}
	hostOptions.CapAdd = options.Cap
	hostOptions.PortBindings = make(nat.PortMap)
	for port, bindings := range options.PortBindings {
		hostOptions.PortBindings[port] = bindings
	}
	for _, port := range options.Ports {
		for _, protocol := range []string{"tcp", "udp"} {
			hostOptions.PortBindings[nat.Port(F.ToString(port, "/", protocol))] = []nat.PortBinding{
				{HostPort: F.ToString(port), HostIP: "0.0.0.0"},
			}
		}
	}
	for port := range hostOptions.PortBindings {
		containerOptions.ExposedPorts[port] = struct{}{}
	}

	if len(options.Bind) > 0 {
		hostOptions.Binds = []string{}
		for path, internalPath := range options.Bind {
			if !rw.FileExists(path) {
				path = filepath.Join("config", path)
			}
			path, _ = filepath.Abs(path)
			hostOptions.Binds = append(hostOptions.Binds, path+":"+internalPath)
		}
	}

	dockerContainer, err := dockerClient.ContainerCreate(context.Background(), &containerOptions, &hostOptions, nil, nil, "")
	require.NoError(t, err)
	t.Cleanup(func() {
		dockerClient.ContainerRemove(context.Background(), dockerContainer.ID, container.RemoveOptions{Force: true})
	})

	require.NoError(t, dockerClient.ContainerStart(context.Background(), dockerContainer.ID, container.StartOptions{}))

	if writeStdin {
		stdinAttach, err := dockerClient.ContainerAttach(context.Background(), dockerContainer.ID, container.AttachOptions{
			Stdin:  writeStdin,
			Stream: true,
		})
		require.NoError(t, err)
		_, err = stdinAttach.Conn.Write(options.Stdin)
		require.NoError(t, err)
		stdinAttach.Close()
	}
	if debug.Enabled {
		attach, err := dockerClient.ContainerAttach(context.Background(), dockerContainer.ID, container.AttachOptions{
			Stdout: true,
			Stderr: true,
			Logs:   true,
			Stream: true,
		})
		require.NoError(t, err)
		go func() {
			stdcopy.StdCopy(os.Stderr, os.Stderr, attach.Reader)
		}()
	}
	time.Sleep(time.Second)
	return dockerContainer.ID
}
