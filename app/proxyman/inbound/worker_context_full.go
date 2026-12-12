//go:build !xconnect_slim

package inbound

import (
	"context"

	hysteria_proxy "github.com/xtls/xray-core/proxy/hysteria"
	"github.com/xtls/xray-core/transport/internet/hysteria"
)

func (w *tcpWorker) listenContext(ctx context.Context) context.Context {
	if v, ok := w.proxy.(*hysteria_proxy.Server); ok {
		return hysteria.ContextWithValidator(ctx, v.HysteriaInboundValidator())
	}
	return ctx
}
