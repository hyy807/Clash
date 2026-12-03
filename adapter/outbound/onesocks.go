package outbound

import (
	"context"
	"fmt"
	"net"
	"strconv"

	C "github.com/ProjectClash/Clash/constant"
	"github.com/ProjectClash/Clash/transport/onesocks"

	M "github.com/metacubex/sing/common/metadata"
)

type OneSocks struct {
	*Base
	key  []byte
	hmac []byte
	pad  onesocks.PaddingRange
}

type OneSocksOption struct {
	BasicOption
	Name       string `proxy:"name"`
	Server     string `proxy:"server"`
	Port       int    `proxy:"port"`
	Password   string `proxy:"password"`
	Cipher     string `proxy:"cipher,omitempty"`
	PaddingLen string `proxy:"padding_len,omitempty"`
	UDP        bool   `proxy:"udp,omitempty"`
}

func NewOneSocks(option OneSocksOption) (*OneSocks, error) {
	if option.Server == "" || option.Port < 1 || option.Port > 65535 {
		return nil, fmt.Errorf("invalid OneSocks server address")
	}
	keySize, err := onesocks.CipherKeySize(option.Cipher)
	if err != nil {
		return nil, err
	}
	pad, err := onesocks.ParsePadding(option.PaddingLen)
	if err != nil {
		return nil, err
	}
	o := &OneSocks{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
			Type:         C.OneSocks,
			ProviderName: option.ProviderName,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		key:  onesocks.PasswordKey(option.Password, keySize),
		hmac: onesocks.PasswordHMAC(option.Password),
		pad:  pad,
	}
	o.dialer = option.NewDialer(o.DialOptions())
	return o, nil
}

func (o *OneSocks) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if metadata.NetWork == C.UDP {
		return nil, fmt.Errorf("onesocks: UDP is not supported")
	}
	raw, err := o.dialer.DialContext(ctx, "tcp", o.addr)
	if err != nil {
		return nil, err
	}
	conn, err := onesocks.Dial(raw, o.key, o.hmac, o.pad, M.ParseSocksaddrHostPort(metadata.String(), metadata.DstPort))
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return NewConn(conn, o), nil
}

func (o *OneSocks) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, fmt.Errorf("onesocks: UDP is not supported")
}
