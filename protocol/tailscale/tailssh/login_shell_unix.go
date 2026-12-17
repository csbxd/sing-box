//go:build with_tailscale && unix && !android && !cgo

package tailssh

import (
	std_bufio "bufio"
	"os"
	"os/exec"
	"os/user"
	"runtime"
	"strings"
)

func loginShell(account *user.User) (string, error) {
	if runtime.GOOS == "darwin" {
		output, err := exec.Command("/usr/bin/dscl", ".", "-read", "/Users/"+account.Username, "UserShell").Output()
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(strings.TrimPrefix(string(output), "UserShell:")), nil
	}
	file, err := os.Open("/etc/passwd")
	if err != nil {
		return "", err
	}
	defer file.Close()
	scanner := std_bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		if len(fields) >= 7 && fields[0] == account.Username {
			return fields[6], nil
		}
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", user.UnknownUserError(account.Username)
}
