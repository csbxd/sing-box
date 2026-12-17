//go:build with_tailscale && unix && !android && cgo

package tailssh

/*
#include <pwd.h>
#include <stdlib.h>
*/
import "C"

import (
	"os/user"
	"syscall"
	"unsafe"
)

func loginShell(account *user.User) (string, error) {
	name := C.CString(account.Username)
	defer C.free(unsafe.Pointer(name))
	for size := 1024; ; size *= 2 {
		var entry C.struct_passwd
		var result *C.struct_passwd
		buffer := make([]byte, size)
		code := C.getpwnam_r(name, &entry, (*C.char)(unsafe.Pointer(&buffer[0])), C.size_t(size), &result)
		switch syscall.Errno(code) {
		case syscall.ERANGE:
			continue
		case 0:
			if result == nil {
				return "", user.UnknownUserError(account.Username)
			}
			return C.GoString(entry.pw_shell), nil
		default:
			return "", syscall.Errno(code)
		}
	}
}
