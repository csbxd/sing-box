//go:build with_tailscale && unix && !android

package tailssh

import (
	"os"
	"os/user"
	"strconv"

	"github.com/sagernet/sing-box/adapter"
)

func resolveLocalUserNative(username string) (*adapter.PlatformUser, error) {
	account, err := user.Lookup(username)
	if err != nil {
		return nil, err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return nil, err
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return nil, err
	}
	shell, err := loginShell(account)
	if err != nil {
		return nil, err
	}
	groupIDs, err := account.GroupIds()
	if err != nil {
		return nil, err
	}
	groups := make([]int, len(groupIDs))
	for i, groupID := range groupIDs {
		groups[i], err = strconv.Atoi(groupID)
		if err != nil {
			return nil, err
		}
	}
	return &adapter.PlatformUser{
		Username: account.Username,
		Uid:      uid,
		Gid:      gid,
		HomeDir:  account.HomeDir,
		Shell:    shell,
		Groups:   groups,
	}, nil
}

func defaultShell() string {
	for _, shell := range []string{"/bin/zsh", "/bin/bash", "/bin/sh"} {
		if _, err := os.Stat(shell); err == nil {
			return shell
		}
	}
	return "/bin/sh"
}
