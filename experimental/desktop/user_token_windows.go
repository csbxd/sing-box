//go:build windows

// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package desktop

import (
	"io"
	"os/user"
	"strings"
	"syscall"
	"unsafe"

	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	winio "github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"
)

const (
	profileNoUI                = 1
	windowsLogonSource         = "singbox"
	kerberosPackageName        = "Kerberos"
	msv1PackageName            = "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0"
	s4uLogonMessage     int32  = 12
	s4uCheckLogonHours  uint32 = 0x2
	networkLogon        int32  = 3
	tokenSourceLength          = 8
	seTcbPrivilege             = "SeTcbPrivilege"
	seBackupPrivilege          = "SeBackupPrivilege"
	seRestorePrivilege         = "SeRestorePrivilege"
)

type (
	lsaHandle          windows.Handle
	lsaOperationalMode uint32
)

type s4uLogon struct {
	MessageType int32
	Flags       uint32
	Username    windows.NTUnicodeString
	Domain      windows.NTUnicodeString
}

type profileInfo struct {
	Size        uint32
	Flags       uint32
	Username    *uint16
	ProfilePath *uint16
	DefaultPath *uint16
	ServerName  *uint16
	PolicyPath  *uint16
	Profile     windows.Handle
}

type tokenSource struct {
	SourceName       [tokenSourceLength]byte
	SourceIdentifier windows.LUID
}

type quotaLimits struct {
	PagedPoolLimit        uintptr
	NonPagedPoolLimit     uintptr
	MinimumWorkingSetSize uintptr
	MaximumWorkingSetSize uintptr
	PagefileLimit         uintptr
	TimeLimit             int64
}

func acquireWindowsUserSession(requestedUser *user.User) (windows.Token, io.Closer, error) {
	var (
		primaryToken windows.Token
		profile      profileInfo
	)
	err := winio.RunWithPrivileges([]string{seTcbPrivilege, seBackupPrivilege, seRestorePrivilege}, func() error {
		impersonationToken, err := logonWindowsUserS4U(requestedUser)
		if err != nil {
			return err
		}
		defer impersonationToken.Close()
		primaryToken, err = duplicatePrimaryToken(impersonationToken)
		if err != nil {
			return err
		}
		tokenUser, err := primaryToken.GetTokenUser()
		if err != nil {
			return E.Cause(err, "query S4U token user")
		}
		if !strings.EqualFold(tokenUser.User.Sid.String(), requestedUser.Uid) {
			return E.New("S4U token identity does not match requested Windows user")
		}
		profile.Size = uint32(unsafe.Sizeof(profile))
		profile.Flags = profileNoUI
		profile.Username, err = windows.UTF16PtrFromString(requestedUser.Username)
		if err != nil {
			return err
		}
		result, _, callErr := procLoadUserProfile.Call(uintptr(primaryToken), uintptr(unsafe.Pointer(&profile)))
		if result == 0 {
			return E.Cause(callErr, "load Windows user profile")
		}
		return nil
	})
	if err != nil {
		if primaryToken != 0 {
			err = E.Errors(err, primaryToken.Close())
		}
		return 0, nil, err
	}
	return primaryToken, common.Closer(func() error {
		profileError := winio.RunWithPrivileges([]string{seBackupPrivilege, seRestorePrivilege}, func() error {
			result, _, callErr := procUnloadUserProfile.Call(uintptr(primaryToken), uintptr(profile.Profile))
			if result == 0 {
				return E.Cause(callErr, "unload Windows user profile")
			}
			return nil
		})
		return E.Errors(profileError, primaryToken.Close())
	}), nil
}

func logonWindowsUserS4U(requestedUser *user.User) (token windows.Token, err error) {
	processName, err := windows.NewNTString(windowsLogonSource)
	if err != nil {
		return 0, err
	}
	var (
		handle lsaHandle
		mode   lsaOperationalMode
	)
	status := lsaRegisterLogonProcess(processName, &handle, &mode)
	if status != 0 {
		return 0, E.Cause(status, "register LSA logon process")
	}
	defer func() {
		closeStatus := lsaDeregisterLogonProcess(handle)
		if closeStatus != 0 {
			err = E.Errors(err, E.Cause(closeStatus, "deregister LSA logon process"))
		}
	}()

	username, domainUser, err := classifyWindowsUser(requestedUser.Username)
	if err != nil {
		return 0, err
	}
	packageName := msv1PackageName
	domain := []uint16{'.', 0}
	if domainUser {
		var joinedName *uint16
		var joinStatus uint32
		err = windows.NetGetJoinInformation(nil, &joinedName, &joinStatus)
		if err != nil {
			return 0, E.Cause(err, "query Windows domain")
		}
		windows.NetApiBufferFree((*byte)(unsafe.Pointer(joinedName)))
		if joinStatus != windows.NetSetupDomainName {
			return 0, E.New("cannot log on as a domain user from a Windows device that is not domain joined")
		}
		username, err = samAccountNameToUPN(username)
		if err != nil {
			return 0, E.Cause(err, "resolve Windows user principal name")
		}
		packageName = kerberosPackageName
		domain = nil
	}
	username16, err := windows.UTF16FromString(username)
	if err != nil {
		return 0, err
	}
	const headerSize = int(unsafe.Sizeof(s4uLogon{})) / 2
	data := make([]uint16, headerSize+len(username16)+len(domain))
	logon := (*s4uLogon)(unsafe.Pointer(&data[0]))
	logon.MessageType = s4uLogonMessage
	logon.Flags = s4uCheckLogonHours
	logon.Username = s4uString(data[headerSize:], username16)
	if domain != nil {
		logon.Domain = s4uString(data[headerSize+len(username16):], domain)
	}

	packageString, err := windows.NewNTString(packageName)
	if err != nil {
		return 0, err
	}
	var packageID uint32
	status = lsaLookupAuthenticationPackage(handle, packageString, &packageID)
	if status != 0 {
		return 0, E.Cause(status, "lookup LSA authentication package")
	}

	var source tokenSource
	copy(source.SourceName[:], windowsLogonSource)
	err = allocateLocallyUniqueID(&source.SourceIdentifier)
	if err != nil {
		return 0, E.Cause(err, "allocate LSA logon identifier")
	}
	originName, err := windows.NewNTString(windowsLogonSource)
	if err != nil {
		return 0, err
	}
	var (
		profileBuffer       uintptr
		profileBufferLength uint32
		logonID             windows.LUID
		quotas              quotaLimits
		subStatus           windows.NTStatus
	)
	status = lsaLogonUser(
		handle,
		originName,
		networkLogon,
		packageID,
		unsafe.Pointer(logon),
		uint32(len(data)*2),
		nil,
		&source,
		&profileBuffer,
		&profileBufferLength,
		&logonID,
		&token,
		&quotas,
		&subStatus,
	)
	if profileBuffer != 0 {
		defer lsaFreeReturnBuffer(profileBuffer)
	}
	if status != 0 {
		return 0, E.New("S4U logon for ", requestedUser.Username, " failed: ", status, ", substatus: ", subStatus)
	}
	return token, nil
}

func s4uString(dst, value []uint16) windows.NTUnicodeString {
	size := uint16(copy(dst, value) * 2)
	return windows.NTUnicodeString{
		Length:        size - 2,
		MaximumLength: size,
		Buffer:        &dst[0],
	}
}

func classifyWindowsUser(username string) (sanitizedUsername string, domainUser bool, err error) {
	domain, account, hasDomain := strings.Cut(username, `\`)
	if !hasDomain {
		return username, false, nil
	}
	if domain == "." {
		return account, false, nil
	}
	computerName, err := windows.ComputerName()
	if err != nil {
		return "", false, E.Cause(err, "query Windows computer name")
	}
	if strings.EqualFold(domain, computerName) {
		return account, false, nil
	}
	return username, true, nil
}

func samAccountNameToUPN(samAccountName string) (string, error) {
	_, account, _ := strings.Cut(samAccountName, `\`)
	upn, err := windows.TranslateAccountName(samAccountName, windows.NameSamCompatible, windows.NameUserPrincipal, 50)
	if err == nil {
		return upn, nil
	}
	canonicalName, canonicalError := windows.TranslateAccountName(samAccountName, windows.NameSamCompatible, windows.NameCanonical, 50)
	if canonicalError != nil {
		return "", E.Errors(err, canonicalError)
	}
	domain, _, found := strings.Cut(canonicalName, "/")
	if !found || domain == "" {
		return "", E.New("invalid canonical domain name for ", samAccountName)
	}
	return account + "@" + domain, nil
}

func duplicatePrimaryToken(impersonationToken windows.Token) (windows.Token, error) {
	securityDescriptor, err := windows.GetSecurityInfo(
		windows.Handle(impersonationToken),
		windows.SE_KERNEL_OBJECT,
		windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return 0, E.Cause(err, "query S4U token security")
	}
	securityAttributes := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: securityDescriptor,
	}
	var primaryToken windows.Token
	err = windows.DuplicateTokenEx(
		impersonationToken,
		0,
		&securityAttributes,
		windows.SecurityImpersonation,
		windows.TokenPrimary,
		&primaryToken,
	)
	if err != nil {
		return 0, E.Cause(err, "duplicate S4U primary token")
	}
	return primaryToken, nil
}

var (
	modAdvapi32 = windows.NewLazySystemDLL("advapi32.dll")
	modSecur32  = windows.NewLazySystemDLL("secur32.dll")
	modUserenv  = windows.NewLazySystemDLL("userenv.dll")

	procLoadUserProfile   = modUserenv.NewProc("LoadUserProfileW")
	procUnloadUserProfile = modUserenv.NewProc("UnloadUserProfile")

	procAllocateLocallyUniqueID        = modAdvapi32.NewProc("AllocateLocallyUniqueId")
	procLsaDeregisterLogonProcess      = modSecur32.NewProc("LsaDeregisterLogonProcess")
	procLsaFreeReturnBuffer            = modSecur32.NewProc("LsaFreeReturnBuffer")
	procLsaLogonUser                   = modSecur32.NewProc("LsaLogonUser")
	procLsaLookupAuthenticationPackage = modSecur32.NewProc("LsaLookupAuthenticationPackage")
	procLsaRegisterLogonProcess        = modSecur32.NewProc("LsaRegisterLogonProcess")
)

func allocateLocallyUniqueID(luid *windows.LUID) error {
	result, _, callError := syscall.SyscallN(procAllocateLocallyUniqueID.Addr(), uintptr(unsafe.Pointer(luid)))
	if result == 0 {
		if callError == 0 {
			return syscall.EINVAL
		}
		return callError
	}
	return nil
}

func lsaDeregisterLogonProcess(handle lsaHandle) windows.NTStatus {
	result, _, _ := syscall.SyscallN(procLsaDeregisterLogonProcess.Addr(), uintptr(handle))
	return windows.NTStatus(result)
}

func lsaFreeReturnBuffer(buffer uintptr) windows.NTStatus {
	result, _, _ := syscall.SyscallN(procLsaFreeReturnBuffer.Addr(), buffer)
	return windows.NTStatus(result)
}

func lsaLookupAuthenticationPackage(handle lsaHandle, packageName *windows.NTString, packageID *uint32) windows.NTStatus {
	result, _, _ := syscall.SyscallN(
		procLsaLookupAuthenticationPackage.Addr(),
		uintptr(handle),
		uintptr(unsafe.Pointer(packageName)),
		uintptr(unsafe.Pointer(packageID)),
	)
	return windows.NTStatus(result)
}

func lsaRegisterLogonProcess(processName *windows.NTString, handle *lsaHandle, mode *lsaOperationalMode) windows.NTStatus {
	result, _, _ := syscall.SyscallN(
		procLsaRegisterLogonProcess.Addr(),
		uintptr(unsafe.Pointer(processName)),
		uintptr(unsafe.Pointer(handle)),
		uintptr(unsafe.Pointer(mode)),
	)
	return windows.NTStatus(result)
}

func lsaLogonUser(
	handle lsaHandle,
	originName *windows.NTString,
	logonType int32,
	authenticationPackage uint32,
	authenticationInformation unsafe.Pointer,
	authenticationInformationLength uint32,
	localGroups *windows.Tokengroups,
	sourceContext *tokenSource,
	profileBuffer *uintptr,
	profileBufferLength *uint32,
	logonID *windows.LUID,
	token *windows.Token,
	quotas *quotaLimits,
	subStatus *windows.NTStatus,
) windows.NTStatus {
	result, _, _ := syscall.SyscallN(
		procLsaLogonUser.Addr(),
		uintptr(handle),
		uintptr(unsafe.Pointer(originName)),
		uintptr(logonType),
		uintptr(authenticationPackage),
		uintptr(authenticationInformation),
		uintptr(authenticationInformationLength),
		uintptr(unsafe.Pointer(localGroups)),
		uintptr(unsafe.Pointer(sourceContext)),
		uintptr(unsafe.Pointer(profileBuffer)),
		uintptr(unsafe.Pointer(profileBufferLength)),
		uintptr(unsafe.Pointer(logonID)),
		uintptr(unsafe.Pointer(token)),
		uintptr(unsafe.Pointer(quotas)),
		uintptr(unsafe.Pointer(subStatus)),
	)
	return windows.NTStatus(result)
}
