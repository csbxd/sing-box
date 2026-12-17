package main

import (
	"crypto/rand"
	"os"

	"github.com/sagernet/sing-tailscale/key"
	"github.com/sagernet/sing-tailscale/tailcat/identity"

	"github.com/spf13/cobra"
)

func init() {
	commandGenerate.AddCommand(commandGenerateTailcatKeyPair)
}

var commandGenerateTailcatKeyPair = &cobra.Command{
	Use:   "tailcat-keypair",
	Short: "Generate Tailcat key pair",
	Args:  cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		privateKey := key.NewNode()
		publicKey := privateKey.Public()
		var presharedKey [32]byte
		rand.Read(presharedKey[:])
		os.Stdout.WriteString("PrivateKey: " + identity.EncodeKey(privateKey) + "\n")
		os.Stdout.WriteString("PublicKey: " + identity.EncodeKey(publicKey) + "\n")
		os.Stdout.WriteString("DiscoKey: " + identity.EncodeKey(identity.DiscoKey(privateKey).Public()) + "\n")
		os.Stdout.WriteString("PreSharedKey: " + identity.EncodeKey(presharedKey) + "\n")
		os.Stdout.WriteString("Address: " + identity.Address(publicKey).String() + "\n")
	},
}
