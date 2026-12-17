//go:build with_tailscale

package tailscale

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/locale"
	"github.com/sagernet/sing-tailscale/taildrop"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service/filemanager"
)

const (
	taildropDeleteDelay        = time.Hour
	taildropDeleteRetryDelay   = 5 * time.Second
	taildropNotificationTypeID = 11
)

func taildropSenderSuffix(senderID string) string {
	return "." + senderID + taildrop.PartialSuffix
}

type taildropIncomingFile struct {
	manager    *taildropManager
	writer     io.Writer
	interrupt  func()
	name       string
	senderID   string
	senderName string
	started    time.Time
	size       int64
	canceled   atomic.Bool

	access     sync.Mutex
	copied     int64
	lastNotify time.Time
}

func (f *taildropIncomingFile) Write(content []byte) (int, error) {
	if f.canceled.Load() {
		return 0, taildrop.ErrCanceled
	}
	n, err := f.writer.Write(content)
	if n > 0 {
		var notify bool
		f.access.Lock()
		f.copied += int64(n)
		now := time.Now()
		if now.Sub(f.lastNotify) >= time.Second {
			f.lastNotify = now
			notify = true
		}
		f.access.Unlock()
		if notify {
			f.manager.notifyInboxUpdated()
		}
	}
	return n, err
}

type taildropManager struct {
	ctx               context.Context
	logger            logger.ContextLogger
	tag               string
	directory         string
	platformInterface adapter.PlatformInterface

	renameAccess sync.Mutex

	totalReceived atomic.Int64
	emptySince    atomic.Int64

	access        sync.Mutex
	closed        bool
	incoming      map[string]*taildropIncomingFile
	senderNames   map[string]string
	unreadFiles   map[string]bool
	deleteTimers  map[string]*time.Timer
	inboxWatchers map[chan struct{}]bool
	fileWatchers  map[chan struct{}]bool
}

func newTaildropManager(ctx context.Context, logger logger.ContextLogger, tag string, directory string, platformInterface adapter.PlatformInterface) *taildropManager {
	manager := &taildropManager{
		ctx:               ctx,
		logger:            logger,
		tag:               tag,
		directory:         directory,
		platformInterface: platformInterface,
		incoming:          make(map[string]*taildropIncomingFile),
		senderNames:       make(map[string]string),
		unreadFiles:       make(map[string]bool),
		deleteTimers:      make(map[string]*time.Timer),
		inboxWatchers:     make(map[chan struct{}]bool),
		fileWatchers:      make(map[chan struct{}]bool),
	}
	manager.emptySince.Store(-1)
	return manager
}

func (m *taildropManager) readDirectory() ([]os.DirEntry, error) {
	root, err := filemanager.OpenRoot(m.ctx, m.directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.ReadDir(".")
}

func (m *taildropManager) start() {
	root, err := filemanager.OpenRoot(m.ctx, m.directory)
	if err != nil {
		return
	}
	defer root.Close()
	entries, err := root.ReadDir(".")
	if err != nil {
		return
	}
	now := time.Now()
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		name := entry.Name()
		switch {
		case strings.HasSuffix(name, taildrop.PartialSuffix):
			information, infoErr := entry.Info()
			if infoErr != nil {
				continue
			}
			m.scheduleDelete(name, taildropDeleteDelay-now.Sub(information.ModTime()))
		case strings.HasSuffix(name, taildrop.DeletedSuffix):
			baseName := strings.TrimSuffix(name, taildrop.DeletedSuffix)
			baseErr := root.Remove(baseName)
			if baseErr == nil || os.IsNotExist(baseErr) {
				markerErr := root.Remove(name)
				if markerErr == nil || os.IsNotExist(markerErr) {
					continue
				}
			}
			m.scheduleDelete(name, taildropDeleteDelay)
		}
	}
}

func (m *taildropManager) close() error {
	m.access.Lock()
	m.closed = true
	for _, timer := range m.deleteTimers {
		timer.Stop()
	}
	clear(m.deleteTimers)
	watchers := make([]chan struct{}, 0, len(m.inboxWatchers)+len(m.fileWatchers))
	for signal := range m.inboxWatchers {
		watchers = append(watchers, signal)
	}
	for signal := range m.fileWatchers {
		watchers = append(watchers, signal)
	}
	m.access.Unlock()
	for _, signal := range watchers {
		select {
		case signal <- struct{}{}:
		default:
		}
	}
	return nil
}

func (m *taildropManager) scheduleDelete(name string, delay time.Duration) {
	if delay < 0 {
		delay = 0
	}
	m.access.Lock()
	defer m.access.Unlock()
	if m.closed {
		return
	}
	if _, exists := m.deleteTimers[name]; exists {
		return
	}
	m.deleteTimers[name] = time.AfterFunc(delay, func() {
		m.deleteExpired(name)
	})
}

func (m *taildropManager) cancelDelete(name string) {
	m.access.Lock()
	defer m.access.Unlock()
	timer, exists := m.deleteTimers[name]
	if exists {
		timer.Stop()
		delete(m.deleteTimers, name)
	}
}

func (m *taildropManager) deleteExpired(name string) {
	m.access.Lock()
	delete(m.deleteTimers, name)
	closed := m.closed
	active := m.incoming[name] != nil
	m.access.Unlock()
	if closed {
		return
	}
	if active {
		m.scheduleDelete(name, taildropDeleteDelay)
		return
	}
	root, err := filemanager.OpenRoot(m.ctx, m.directory)
	if err != nil {
		if !os.IsNotExist(err) {
			m.scheduleDelete(name, taildropDeleteDelay)
		}
		return
	}
	defer root.Close()
	if baseName, isMarker := strings.CutSuffix(name, taildrop.DeletedSuffix); isMarker {
		baseErr := root.Remove(baseName)
		if baseErr != nil && !os.IsNotExist(baseErr) {
			m.scheduleDelete(name, taildropDeleteDelay)
			return
		}
		m.access.Lock()
		delete(m.senderNames, baseName)
		delete(m.unreadFiles, baseName)
		m.access.Unlock()
	}
	err = root.Remove(name)
	if err != nil && !os.IsNotExist(err) {
		m.scheduleDelete(name, taildropDeleteDelay)
	}
}

func (m *taildropManager) watch(watchers map[chan struct{}]bool, signal chan struct{}) error {
	m.access.Lock()
	defer m.access.Unlock()
	if m.closed {
		return os.ErrClosed
	}
	watchers[signal] = true
	return nil
}

func (m *taildropManager) isClosed() bool {
	m.access.Lock()
	defer m.access.Unlock()
	return m.closed
}

func (m *taildropManager) unwatch(watchers map[chan struct{}]bool, signal chan struct{}) {
	m.access.Lock()
	delete(watchers, signal)
	m.access.Unlock()
}

func (m *taildropManager) notifyInboxUpdated() {
	m.access.Lock()
	defer m.access.Unlock()
	for signal := range m.inboxWatchers {
		select {
		case signal <- struct{}{}:
		default:
		}
	}
}

func (m *taildropManager) notifyStatusChanged() {
	m.access.Lock()
	defer m.access.Unlock()
	for signal := range m.fileWatchers {
		select {
		case signal <- struct{}{}:
		default:
		}
	}
}

func (m *taildropManager) notifyFilesChanged() {
	m.notifyStatusChanged()
	m.notifyInboxUpdated()
}

func (m *taildropManager) markInboxRead() {
	m.access.Lock()
	if len(m.unreadFiles) == 0 {
		m.access.Unlock()
		return
	}
	clear(m.unreadFiles)
	m.access.Unlock()
	m.notifyStatusChanged()
}

var (
	taildropExtensionSuffix = regexp.MustCompile(`(\.[a-zA-Z0-9]{0,3}[a-zA-Z][a-zA-Z0-9]{0,3})*$`)
	taildropNumberSuffix    = regexp.MustCompile(` \([0-9]+\)$`)
)

func nextFileName(name string) string {
	extension := taildropExtensionSuffix.FindString(strings.TrimPrefix(name, "."))
	name = strings.TrimSuffix(name, extension)
	var sequence uint64
	if taildropNumberSuffix.MatchString(name) {
		separatorIndex := strings.LastIndex(name, " (")
		sequence, _ = strconv.ParseUint(name[separatorIndex+len(" ("):len(name)-len(")")], 10, 64)
		if sequence > 0 {
			name = name[:separatorIndex]
		}
	}
	return name + " (" + strconv.FormatUint(sequence+1, 10) + ")" + extension
}

func (m *taildropManager) Receive(transfer taildrop.IncomingFile) (err error) {
	senderID := transfer.Sender.StableID
	senderName, _, _ := strings.Cut(transfer.Sender.Name, ".")
	senderName = cmp.Or(senderName, transfer.Sender.Hostinfo.Hostname)
	baseName := transfer.Name
	partialName := baseName + taildropSenderSuffix(senderID)
	m.cancelDelete(partialName)
	incoming := &taildropIncomingFile{
		manager:    m,
		interrupt:  transfer.Interrupt,
		name:       baseName,
		senderID:   senderID,
		senderName: senderName,
		started:    time.Now(),
		size:       transfer.Size,
		copied:     transfer.Offset,
	}
	m.access.Lock()
	if m.incoming[partialName] != nil {
		m.access.Unlock()
		return taildrop.ErrFileExists
	}
	m.incoming[partialName] = incoming
	m.access.Unlock()
	m.notifyFilesChanged()
	receivingName := "receiving/" + senderID + "/" + baseName
	m.sendNotification(receivingName, fmt.Sprintf(locale.FromContext(m.ctx).TaildropReceiving, baseName, senderName))
	defer m.cancelNotification(receivingName)
	defer func() {
		m.access.Lock()
		delete(m.incoming, partialName)
		m.access.Unlock()
		m.notifyFilesChanged()
	}()
	defer func() {
		if err != nil && !errors.Is(err, taildrop.ErrCanceled) {
			m.scheduleDelete(partialName, taildropDeleteDelay)
		}
	}()
	root, err := filemanager.OpenRoot(m.ctx, m.directory)
	if err != nil {
		return E.Cause(err, "taildrop: open directory")
	}
	defer root.Close()
	size, err := incoming.writePartial(root, partialName, transfer)
	if incoming.canceled.Load() {
		err = root.Remove(partialName)
		if err != nil && !os.IsNotExist(err) {
			return E.Cause(err, "taildrop: remove canceled file")
		}
		return taildrop.ErrCanceled
	}
	if err != nil {
		return err
	}
	finalName, err := m.renamePartial(root, partialName, baseName)
	if err != nil {
		return err
	}
	m.access.Lock()
	m.senderNames[finalName] = senderName
	m.unreadFiles[finalName] = true
	m.access.Unlock()
	m.totalReceived.Add(1)
	m.logger.Info("taildrop: received ", finalName, " (", size, " bytes) from ", senderName)
	m.sendNotification(finalName, fmt.Sprintf(locale.FromContext(m.ctx).TaildropReceived, finalName, senderName))
	return nil
}

func (f *taildropIncomingFile) writePartial(root *filemanager.Root, name string, transfer taildrop.IncomingFile) (size int64, err error) {
	file, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY, 0o666)
	if err != nil {
		return 0, E.Cause(err, "taildrop: open partial file")
	}
	defer func() {
		err = E.Errors(err, file.Close())
	}()
	if transfer.Offset > 0 {
		currentSize, err := file.Seek(0, io.SeekEnd)
		if err != nil {
			return 0, E.Cause(err, "taildrop: seek partial file")
		}
		if transfer.Offset > currentSize {
			return 0, E.New("taildrop: offset ", transfer.Offset, " out of range")
		}
		_, err = file.Seek(transfer.Offset, io.SeekStart)
		if err != nil {
			return 0, E.Cause(err, "taildrop: seek partial file")
		}
	}
	err = file.Truncate(transfer.Offset)
	if err != nil {
		return 0, E.Cause(err, "taildrop: truncate partial file")
	}
	f.writer = file
	copied, err := io.Copy(f, transfer.Content)
	if err != nil {
		return 0, E.Cause(err, "taildrop: receive file")
	}
	size = transfer.Offset + copied
	if transfer.Size >= 0 && size != transfer.Size {
		return 0, E.New("taildrop: received ", size, " bytes, expected ", transfer.Size)
	}
	return size, nil
}

func (m *taildropManager) renamePartial(root *filemanager.Root, partialName string, baseName string) (string, error) {
	partialInfo, err := root.Stat(partialName)
	if err != nil {
		return "", E.Cause(err, "taildrop: stat partial file")
	}
	finalName := baseName
	for range 10 {
		m.renameAccess.Lock()
		_, statErr := root.Stat(finalName)
		if os.IsNotExist(statErr) {
			renameErr := root.Rename(partialName, finalName)
			m.renameAccess.Unlock()
			if renameErr != nil {
				return "", E.Cause(renameErr, "taildrop: rename partial file")
			}
			return finalName, nil
		}
		m.renameAccess.Unlock()
		if statErr != nil {
			return "", E.Cause(statErr, "taildrop: stat received file")
		}
		identical, compareErr := filesIdentical(root, partialName, finalName, partialInfo.Size())
		if compareErr != nil {
			return "", E.Cause(compareErr, "taildrop: compare received file")
		}
		if identical {
			removeErr := root.Remove(partialName)
			if removeErr != nil {
				return "", E.Cause(removeErr, "taildrop: remove partial file")
			}
			return finalName, nil
		}
		finalName = nextFileName(finalName)
	}
	return "", E.New("taildrop: too many rename attempts for ", baseName)
}

func filesIdentical(root *filemanager.Root, leftName string, rightName string, leftSize int64) (bool, error) {
	rightInfo, err := root.Stat(rightName)
	if err != nil {
		return false, err
	}
	if rightInfo.Size() != leftSize {
		return false, nil
	}
	leftSum, err := fileChecksum(root, leftName)
	if err != nil {
		return false, err
	}
	rightSum, err := fileChecksum(root, rightName)
	if err != nil {
		return false, err
	}
	return leftSum == rightSum, nil
}

func fileChecksum(root *filemanager.Root, name string) ([sha256.Size]byte, error) {
	var sum [sha256.Size]byte
	file, err := root.Open(name)
	if err != nil {
		return sum, err
	}
	defer file.Close()
	hash := sha256.New()
	_, err = io.Copy(hash, file)
	if err != nil {
		return sum, err
	}
	copy(sum[:], hash.Sum(nil))
	return sum, nil
}

func (m *taildropManager) sendNotification(name string, body string) {
	if m.platformInterface == nil || !m.platformInterface.UsePlatformNotification() {
		return
	}
	err := m.platformInterface.SendNotification(&adapter.Notification{
		Identifier: "taildrop/" + m.tag + "/" + name,
		TypeName:   "Taildrop Notifications",
		TypeID:     taildropNotificationTypeID,
		Title:      "Taildrop",
		Body:       body,
		OpenURL:    "sing-box:taildrop?endpoint=" + percentEscape(m.tag),
	})
	if err != nil {
		m.logger.Error("taildrop: send notification: ", err)
	}
}

func (m *taildropManager) cancelNotification(name string) {
	if m.platformInterface == nil || !m.platformInterface.UsePlatformNotification() {
		return
	}
	err := m.platformInterface.CancelNotification("taildrop/"+m.tag+"/"+name, taildropNotificationTypeID)
	if err != nil {
		m.logger.Error("taildrop: cancel notification: ", err)
	}
}

func percentEscape(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

func (m *taildropManager) receivingFileCount() int32 {
	m.access.Lock()
	defer m.access.Unlock()
	return int32(len(m.incoming))
}

func (m *taildropManager) cancelReceiving(senderID string, baseName string) {
	partialName := baseName + taildropSenderSuffix(senderID)
	m.access.Lock()
	incoming := m.incoming[partialName]
	m.access.Unlock()
	if incoming == nil {
		return
	}
	incoming.canceled.Store(true)
	if incoming.interrupt != nil {
		incoming.interrupt()
	}
}

func (m *taildropManager) inbox() *adapter.TaildropInbox {
	inbox := &adapter.TaildropInbox{}
	entries, err := m.readDirectory()
	if err == nil {
		deletedNames := make(map[string]bool)
		fileNames := make(map[string]bool, len(entries))
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			name := entry.Name()
			fileNames[name] = true
			baseName, isMarker := strings.CutSuffix(name, taildrop.DeletedSuffix)
			if isMarker {
				deletedNames[baseName] = true
			}
		}
		m.access.Lock()
		for _, entry := range entries {
			if !entry.Type().IsRegular() {
				continue
			}
			name := entry.Name()
			if strings.HasSuffix(name, taildrop.PartialSuffix) ||
				strings.HasSuffix(name, taildrop.DeletedSuffix) ||
				deletedNames[name] {
				continue
			}
			information, infoErr := entry.Info()
			if infoErr != nil {
				continue
			}
			inbox.Files = append(inbox.Files, &adapter.TaildropFile{
				Name:       name,
				Size:       information.Size(),
				SenderName: m.senderNames[name],
				ModifiedAt: information.ModTime().Unix(),
			})
		}
		for name := range m.senderNames {
			if !fileNames[name] {
				delete(m.senderNames, name)
				delete(m.unreadFiles, name)
			}
		}
		m.access.Unlock()
	}
	slices.SortFunc(inbox.Files, func(left, right *adapter.TaildropFile) int {
		if left.ModifiedAt != right.ModifiedAt {
			return cmp.Compare(right.ModifiedAt, left.ModifiedAt)
		}
		return strings.Compare(left.Name, right.Name)
	})
	m.access.Lock()
	receiving := slices.Collect(maps.Values(m.incoming))
	m.access.Unlock()
	slices.SortFunc(receiving, func(left, right *taildropIncomingFile) int {
		return left.started.Compare(right.started)
	})
	for _, incoming := range receiving {
		incoming.access.Lock()
		inbox.Receiving = append(inbox.Receiving, &adapter.TaildropReceivingFile{
			Name:          incoming.name,
			Size:          incoming.size,
			ReceivedBytes: incoming.copied,
			SenderID:      incoming.senderID,
			SenderName:    incoming.senderName,
		})
		incoming.access.Unlock()
	}
	return inbox
}

func (m *taildropManager) waitingFileCount() int32 {
	totalReceived := m.totalReceived.Load()
	if totalReceived == m.emptySince.Load() {
		return 0
	}
	entries, err := m.readDirectory()
	if err != nil {
		return 0
	}
	deletedNames := make(map[string]bool)
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		name := entry.Name()
		baseName, isMarker := strings.CutSuffix(name, taildrop.DeletedSuffix)
		if isMarker {
			deletedNames[baseName] = true
			continue
		}
		if strings.HasSuffix(name, taildrop.PartialSuffix) {
			continue
		}
		names = append(names, name)
	}
	var count int32
	for _, name := range names {
		if deletedNames[name] {
			continue
		}
		count++
	}
	if count == 0 {
		m.emptySince.Store(totalReceived)
	}
	return count
}

func (m *taildropManager) unreadFileCount() int32 {
	m.access.Lock()
	defer m.access.Unlock()
	return int32(len(m.unreadFiles))
}

func (m *taildropManager) PartialFiles(senderID string) ([]string, error) {
	fileNames := make([]string, 0)
	entries, err := m.readDirectory()
	if err != nil {
		return nil, err
	}
	suffix := taildropSenderSuffix(senderID)
	for _, entry := range entries {
		if entry.Type().IsRegular() && strings.HasSuffix(entry.Name(), suffix) {
			fileNames = append(fileNames, entry.Name())
		}
	}
	return fileNames, nil
}

func (m *taildropManager) OpenPartial(senderID, name string) (io.ReadCloser, error) {
	root, err := filemanager.OpenRoot(m.ctx, m.directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Open(name + taildropSenderSuffix(senderID))
}

func (m *taildropManager) openFile(baseName string) (io.ReadCloser, int64, error) {
	err := taildrop.ValidateFileName(baseName)
	if err != nil {
		return nil, 0, err
	}
	root, err := filemanager.OpenRoot(m.ctx, m.directory)
	if err != nil {
		return nil, 0, err
	}
	defer root.Close()
	_, markerErr := root.Stat(baseName + taildrop.DeletedSuffix)
	if markerErr == nil {
		return nil, 0, E.Extend(os.ErrNotExist, baseName)
	}
	file, err := root.Open(baseName)
	if err != nil {
		return nil, 0, err
	}
	information, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, 0, err
	}
	return file, information.Size(), nil
}

func (m *taildropManager) deleteFile(baseName string) error {
	err := taildrop.ValidateFileName(baseName)
	if err != nil {
		return err
	}
	root, err := filemanager.OpenRoot(m.ctx, m.directory)
	if err != nil {
		return E.Cause(err, "taildrop: delete received file")
	}
	defer root.Close()
	startedAt := time.Now()
	retryDelay := 10 * time.Millisecond
	for {
		err = root.Remove(baseName)
		if err == nil || os.IsNotExist(err) {
			break
		}
		if runtime.GOOS != "windows" {
			return E.Cause(err, "taildrop: delete received file")
		}
		if time.Since(startedAt) < taildropDeleteRetryDelay {
			select {
			case <-m.ctx.Done():
				return E.Cause(err, "taildrop: delete received file")
			case <-time.After(retryDelay):
				retryDelay = min(retryDelay*2, time.Second)
			}
			continue
		}
		marker, markerErr := root.OpenFile(baseName+taildrop.DeletedSuffix, os.O_CREATE|os.O_WRONLY, 0o666)
		if markerErr != nil {
			return E.Cause(err, "taildrop: delete received file")
		}
		marker.Close()
		m.scheduleDelete(baseName+taildrop.DeletedSuffix, taildropDeleteDelay)
		break
	}
	m.access.Lock()
	delete(m.senderNames, baseName)
	delete(m.unreadFiles, baseName)
	m.access.Unlock()
	m.notifyFilesChanged()
	return nil
}

func (t *Endpoint) SubscribeTaildropInbox(ctx context.Context, fn func(*adapter.TaildropInbox)) error {
	manager := t.taildrop
	signal := make(chan struct{}, 1)
	err := manager.watch(manager.inboxWatchers, signal)
	if err != nil {
		return err
	}
	defer manager.unwatch(manager.inboxWatchers, signal)
	for {
		fn(manager.inbox())
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-signal:
			if manager.isClosed() {
				return os.ErrClosed
			}
		}
	}
}

func (t *Endpoint) MarkTaildropInboxRead() error {
	t.taildrop.markInboxRead()
	return nil
}

func (t *Endpoint) OpenTaildropFile(fileName string) (io.ReadCloser, int64, error) {
	return t.taildrop.openFile(fileName)
}

func (t *Endpoint) DeleteTaildropFile(fileName string) error {
	return t.taildrop.deleteFile(fileName)
}

func (t *Endpoint) CancelTaildropReceiving(senderID string, fileName string) error {
	err := taildrop.ValidateFileName(fileName)
	if err != nil {
		return err
	}
	t.taildrop.cancelReceiving(senderID, fileName)
	return nil
}
