//go:build with_tailscale && windows

package tailssh

import (
	"cmp"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/tailscale/go-winio"
	"golang.org/x/sys/windows"
)

const (
	seAssignPrimaryToken = "SeAssignPrimaryTokenPrivilege"
	seIncreaseQuota      = "SeIncreaseQuotaPrivilege"
)

type windowsUserTokenProvider interface {
	AcquireWindowsUserToken(user *adapter.PlatformUser) (windows.Token, io.Closer, error)
}

func selectShellBackend(platformInterface adapter.PlatformInterface) shellBackend {
	backend := &windowsShellBackend{}
	if platformInterface != nil && platformInterface.UsePlatformShell() {
		backend.userTokenProvider, _ = platformInterface.(windowsUserTokenProvider)
	}
	return backend
}

func CheckServerSupport(platformInterface adapter.PlatformInterface) (string, error) {
	if platformInterface != nil && platformInterface.UsePlatformShell() {
		_, loaded := platformInterface.(windowsUserTokenProvider)
		if !loaded {
			return "", E.New("platform shell does not provide Windows user tokens")
		}
		err := platformInterface.CheckPlatformShell()
		if err != nil {
			return "", err
		}
	}
	return "", nil
}

func lookupSFTPServer(platformInterface adapter.PlatformInterface) (string, error) {
	if platformInterface != nil && platformInterface.UsePlatformShell() {
		return platformInterface.LookupSFTPServer()
	}
	sftpPath, err := exec.LookPath("sftp-server")
	if err != nil {
		return "", E.New("sftp-server not found")
	}
	return sftpPath, nil
}

type windowsShellBackend struct {
	userTokenProvider windowsUserTokenProvider
}

func (b *windowsShellBackend) OpenSession(request shellRequest) (session shellSession, err error) {
	var (
		userToken    windows.Token
		userResource io.Closer
	)
	if b.userTokenProvider != nil {
		userToken, userResource, err = b.userTokenProvider.AcquireWindowsUserToken(request.User)
		if err != nil {
			return nil, err
		}
		defer func() {
			if err != nil {
				err = E.Errors(err, userResource.Close())
			}
		}()
		userEnvironment, err := userToken.Environ(false)
		if err != nil {
			return nil, E.Cause(err, "query user environment")
		}
		request.Env = mergeWindowsEnvironment(userEnvironment, request.Env)
	}
	shell, err := openWindowsSession(request, userToken)
	if err != nil {
		return nil, err
	}
	shell.resource = userResource
	return shell, nil
}

func (b *windowsShellBackend) Close() error {
	return nil
}

func buildCommandLine(shell, command string) string {
	if command == "" {
		return `"` + shell + `"`
	}
	if isPowerShell(shell) {
		// -NoProfile/-NonInteractive keep the invoking user's PowerShell profile from
		// writing into the (binary) SFTP/stdout stream and corrupting it.
		return `"` + shell + `" -NoLogo -NoProfile -NonInteractive -Command ` + command
	}
	return `"` + shell + `" /c ` + command
}

func isPowerShell(shell string) bool {
	switch strings.ToLower(filepath.Base(shell)) {
	case "pwsh", "pwsh.exe", "powershell", "powershell.exe":
		return true
	default:
		return false
	}
}

func mergeWindowsEnvironment(baseEnvironment, overrideEnvironment []string) []string {
	environment := make([]string, 0, len(baseEnvironment)+len(overrideEnvironment))
	variableIndex := make(map[string]int, len(baseEnvironment)+len(overrideEnvironment))
	for _, variables := range [][]string{baseEnvironment, overrideEnvironment} {
		for _, variable := range variables {
			name := windowsEnvironmentName(variable)
			index, loaded := variableIndex[name]
			if loaded {
				environment[index] = variable
			} else {
				variableIndex[name] = len(environment)
				environment = append(environment, variable)
			}
		}
	}
	return environment
}

func windowsEnvironmentName(variable string) string {
	start := 0
	if strings.HasPrefix(variable, "=") {
		start = 1
	}
	separator := strings.IndexByte(variable[start:], '=')
	if separator == -1 {
		return strings.ToLower(variable)
	}
	return strings.ToLower(variable[:start+separator])
}

func consoleSize(cols, rows uint16) windows.Coord {
	return windows.Coord{
		X: int16(min(cmp.Or(cols, 80), 0x7fff)),
		Y: int16(min(cmp.Or(rows, 24), 0x7fff)),
	}
}

func createShellProcess(request shellRequest, userToken windows.Token, startupInfo *windows.StartupInfo, inheritHandles bool) (windows.Handle, error) {
	shell := request.User.Shell
	cmdLine := buildCommandLine(shell, request.Command)
	cmdLine16, err := windows.UTF16PtrFromString(cmdLine)
	if err != nil {
		return 0, E.Cause(err, "encode command line")
	}
	exe16, err := windows.UTF16PtrFromString(shell)
	if err != nil {
		return 0, E.Cause(err, "encode shell path")
	}
	// Pass a nil lpCurrentDirectory for an empty HomeDir so the child inherits the
	// parent's working directory; a non-nil empty path makes CreateProcess fail.
	var dir16 *uint16
	if request.User.HomeDir != "" {
		dir16, err = windows.UTF16PtrFromString(request.User.HomeDir)
		if err != nil {
			return 0, E.Cause(err, "encode home directory")
		}
	}
	slices.SortFunc(request.Env, func(a, b string) int {
		return strings.Compare(windowsEnvironmentName(a), windowsEnvironmentName(b))
	})
	var envBlock []uint16
	for _, variable := range request.Env {
		encoded, err := windows.UTF16FromString(variable)
		if err != nil {
			return 0, E.Cause(err, "encode environment variable")
		}
		envBlock = append(envBlock, encoded...)
	}
	envBlock = append(envBlock, 0)
	const flags = windows.EXTENDED_STARTUPINFO_PRESENT | windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_UNICODE_ENVIRONMENT
	var processInfo windows.ProcessInformation
	if userToken == 0 {
		err = windows.CreateProcess(
			exe16,
			cmdLine16,
			nil,
			nil,
			inheritHandles,
			flags,
			&envBlock[0],
			dir16,
			startupInfo,
			&processInfo,
		)
	} else {
		err = winio.RunWithPrivileges([]string{seAssignPrimaryToken, seIncreaseQuota}, func() error {
			return windows.CreateProcessAsUser(
				userToken,
				exe16,
				cmdLine16,
				nil,
				nil,
				inheritHandles,
				flags,
				&envBlock[0],
				dir16,
				startupInfo,
				&processInfo,
			)
		})
	}
	if err != nil {
		return 0, E.Cause(err, "create process")
	}
	windows.CloseHandle(processInfo.Thread)
	return processInfo.Process, nil
}

var createPseudoConsole = windows.NewLazySystemDLL("kernel32.dll").NewProc("CreatePseudoConsole")

type windowsSession struct {
	input    *os.File
	output   *os.File
	stderr   *os.File
	process  windows.Handle
	resource io.Closer
	done     chan struct{}
	exitCode uint32

	access  sync.Mutex
	console windows.Handle
}

func openWindowsSession(request shellRequest, userToken windows.Token) (*windowsSession, error) {
	inputReader, inputWriter, err := os.Pipe()
	if err != nil {
		return nil, E.Cause(err, "create stdin pipe")
	}
	defer inputReader.Close()
	outputReader, outputWriter, err := os.Pipe()
	if err != nil {
		inputWriter.Close()
		return nil, E.Cause(err, "create stdout pipe")
	}
	defer outputWriter.Close()

	session := &windowsSession{input: inputWriter, output: outputReader, done: make(chan struct{})}
	defer func() {
		if session.process == 0 {
			inputWriter.Close()
			outputReader.Close()
			if session.stderr != nil {
				session.stderr.Close()
			}
			if session.console != 0 {
				windows.ClosePseudoConsole(session.console)
			}
		}
	}()
	attributes, err := windows.NewProcThreadAttributeList(1)
	if err != nil {
		return nil, E.Cause(err, "create process attributes")
	}
	defer attributes.Delete()
	var startup windows.StartupInfoEx
	startup.Cb = uint32(unsafe.Sizeof(startup))
	startup.ProcThreadAttributeList = attributes.List()
	input := windows.Handle(inputReader.Fd())
	output := windows.Handle(outputWriter.Fd())
	if request.Term != "" && createPseudoConsole.Find() == nil {
		var console unsafe.Pointer
		err = windows.CreatePseudoConsole(consoleSize(request.Cols, request.Rows), input, output, 0, (*windows.Handle)(unsafe.Pointer(&console)))
		if err != nil {
			return nil, E.Cause(err, "create pseudo console")
		}
		session.console = windows.Handle(uintptr(console))
		err = attributes.Update(windows.PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, console, unsafe.Sizeof(console))
	} else {
		handles := []windows.Handle{input, output}
		startup.Flags = windows.STARTF_USESTDHANDLES
		startup.StdInput = input
		startup.StdOutput = output
		startup.StdErr = output
		if request.Term == "" {
			stderrReader, stderrWriter, err := os.Pipe()
			if err != nil {
				return nil, E.Cause(err, "create stderr pipe")
			}
			defer stderrWriter.Close()
			session.stderr = stderrReader
			startup.StdErr = windows.Handle(stderrWriter.Fd())
			handles = append(handles, startup.StdErr)
		}
		for _, handle := range handles {
			err = windows.SetHandleInformation(handle, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT)
			if err != nil {
				return nil, E.Cause(err, "make shell pipe inheritable")
			}
		}
		err = attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), uintptr(len(handles))*unsafe.Sizeof(handles[0]))
	}
	if err != nil {
		return nil, E.Cause(err, "configure shell process attributes")
	}
	session.process, err = createShellProcess(request, userToken, &startup.StartupInfo, session.console == 0)
	if err != nil {
		return nil, err
	}
	go session.waitProcess()
	return session, nil
}

func (s *windowsSession) waitProcess() {
	windows.WaitForSingleObject(s.process, windows.INFINITE)
	windows.GetExitCodeProcess(s.process, &s.exitCode)
	close(s.done)
	s.access.Lock()
	console := s.console
	s.console = 0
	s.access.Unlock()
	if console != 0 {
		windows.ClosePseudoConsole(console)
	}
}

func (s *windowsSession) Read(p []byte) (int, error) {
	return s.output.Read(p)
}

func (s *windowsSession) WriteTo(w io.Writer) (int64, error) {
	defer s.output.Close()
	return io.Copy(w, s.output)
}

func (s *windowsSession) Write(p []byte) (int, error) {
	return s.input.Write(p)
}

func (s *windowsSession) Stderr() *os.File {
	return s.stderr
}

func (s *windowsSession) Resize(rows, cols, _, _ uint16) error {
	s.access.Lock()
	defer s.access.Unlock()
	if s.console == 0 {
		return nil
	}
	return windows.ResizePseudoConsole(s.console, consoleSize(cols, rows))
}

func (s *windowsSession) Signal(signal int) error {
	switch signal {
	case 2:
		s.access.Lock()
		interactive := s.console != 0
		s.access.Unlock()
		if interactive {
			_, err := s.input.Write([]byte{0x03})
			return err
		}
	case 9, 15:
		return s.Kill()
	}
	return nil
}

func (s *windowsSession) Kill() error {
	return windows.TerminateProcess(s.process, 1)
}

func (s *windowsSession) CloseWrite() error {
	return s.input.Close()
}

func (s *windowsSession) Wait() (uint32, error) {
	<-s.done
	return s.exitCode, nil
}

func (s *windowsSession) Close() error {
	s.input.Close()
	s.output.Close()
	if s.stderr != nil {
		s.stderr.Close()
	}
	select {
	case <-s.done:
	default:
		s.Kill()
		<-s.done
	}
	err := windows.CloseHandle(s.process)
	if s.resource != nil {
		err = E.Errors(err, s.resource.Close())
	}
	return err
}
