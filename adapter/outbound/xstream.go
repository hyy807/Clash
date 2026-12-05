package outbound

import (
	"context"
	"fmt"
	"io"
	"net"
	"strconv"

	C "github.com/ProjectClash/Clash/constant"
	"github.com/ProjectClash/Clash/transport/xstream"

	M "github.com/metacubex/sing/common/metadata"
)

type XStream struct {
	*Base
	config xstream.Config
}

type XStreamFakeNet struct {
	TCP string `proxy:"tcp,omitempty"`
	UDP string `proxy:"udp,omitempty"`
}

type XStreamOption struct {
	BasicOption
	Name     string          `proxy:"name"`
	Server   string          `proxy:"server"`
	Port     int             `proxy:"port"`
	Password string          `proxy:"password"`
	Cipher   string          `proxy:"cipher,omitempty"`
	FakeNet  *XStreamFakeNet `proxy:"fake-net,omitempty"`
	FakeTCP  string          `proxy:"fake-tcp,omitempty"`
	Host     string          `proxy:"host,omitempty"`
	Path     string          `proxy:"path,omitempty"`
	UDP      bool            `proxy:"udp,omitempty"`
}

func NewXStream(option XStreamOption) (*XStream, error) {
	if option.Server == "" || option.Port < 1 || option.Port > 65535 {
		return nil, fmt.Errorf("invalid xstream server address")
	}
	seed, extra, err := xstream.ParsePassword(option.Password)
	if err != nil {
		return nil, err
	}
	fakeTCP := option.FakeTCP
	if option.FakeNet != nil && option.FakeNet.TCP != "" {
		fakeTCP = option.FakeNet.TCP
	}
	config := xstream.Config{Seed: seed, ExtraHex: extra, FakeTCPHex: fakeTCP}
	if _, _, _, _, err = xstream.BuildFirstBlock(config, M.ParseSocksaddr("127.0.0.1:1")); err != nil {
		return nil, err
	}
	o := &XStream{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
			Type:         C.XStream,
			ProviderName: option.ProviderName,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		config: config,
	}
	o.dialer = option.NewDialer(o.DialOptions())
	return o, nil
}

func (x *XStream) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if metadata.NetWork == C.UDP {
		return nil, fmt.Errorf("xstream: UDP is not supported")
	}
	raw, err := x.dialer.DialContext(ctx, "tcp", x.addr)
	if err != nil {
		return nil, err
	}
	first, stream, block, offset, err := xstream.BuildFirstBlock(x.config, M.ParseSocksaddrHostPort(metadata.String(), metadata.DstPort))
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if _, err = io.Copy(raw, bytesReader(first)); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return NewConn(xstream.NewConn(raw, stream, block, offset), x), nil
}

func (x *XStream) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, fmt.Errorf("xstream: UDP is not supported")
}

type sliceReader struct {
	data []byte
}

func bytesReader(data []byte) *sliceReader { return &sliceReader{data: data} }

func (r *sliceReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}
