//go:build with_tailscale

package tailscale

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/sagernet/sing-box/experimental/locale"
	"github.com/sagernet/sing-tailscale/taildrop"
	E "github.com/sagernet/sing/common/exceptions"
)

func (t *Endpoint) SendTaildropFile(ctx context.Context, peerStableID string, fileName string, size int64, content io.Reader, progress func(sentBytes int64)) error {
	target, err := taildrop.Target(t.client.Snapshot(), peerStableID)
	if err != nil {
		return err
	}
	err = taildrop.Send(ctx, t, target, taildrop.File{Name: fileName, Size: size, Content: content}, progress)
	if errors.Is(err, taildrop.ErrCanceled) {
		return E.New(fmt.Sprintf(locale.Current().TaildropSendCanceled, fileName))
	}
	return err
}
