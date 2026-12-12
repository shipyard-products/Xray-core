//go:build xconnect_slim

package inbound

import "context"

func (w *tcpWorker) listenContext(ctx context.Context) context.Context { return ctx }
