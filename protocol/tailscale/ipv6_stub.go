//go:build with_tailscale && (!linux || android)

package tailscale

func systemIPv6Available() bool {
	return true
}
