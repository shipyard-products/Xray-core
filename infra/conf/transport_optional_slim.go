//go:build xconnect_slim

package conf

import (
	"github.com/xtls/xray-core/common/errors"
	"google.golang.org/protobuf/proto"
)

const optionalProxyTransports = false

type HysteriaConfig struct{}
type MasqueConfig struct{}

func (*HysteriaConfig) Build() (proto.Message, error) {
	return nil, errors.New("Hysteria transport is unavailable in this build")
}

func (*MasqueConfig) Build() (proto.Message, error) {
	return nil, errors.New("MASQUE transport is unavailable in this build")
}
