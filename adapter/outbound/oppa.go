package outbound

import (
	"context"
	"fmt"
	"net"
	"strconv"

	C "github.com/ProjectClash/Clash/constant"
	"github.com/ProjectClash/Clash/transport/oppa"
	"github.com/ProjectClash/Clash/transport/vmess"

	M "github.com/metacubex/sing/common/metadata"
)

type Oppa struct {
	*Base
	option *OppaOption
}

type OppaOption struct {
	BasicOption
	Name           string `proxy:"name"`
	Server         string `proxy:"server"`
	Port           int    `proxy:"port"`
	Password       string `proxy:"password"`
	SNI            string `proxy:"sni,omitempty"`
	SkipCertVerify bool   `proxy:"skip-cert-verify,omitempty"`
	NameCertVerify string `proxy:"name-cert-verify,omitempty"`
	Fingerprint    string `proxy:"fingerprint,omitempty"`
	UDP            bool   `proxy:"udp,omitempty"`
	PreConnect     int    `proxy:"pre-connect,omitempty"`
}

func NewOppa(option OppaOption) (*Oppa, error) {
	if err := oppa.ValidatePassword(option.Password); err != nil {
		return nil, err
	}
	if option.Server == "" || option.Port < 1 || option.Port > 65535 {
		return nil, fmt.Errorf("invalid Oppa server address")
	}
	if option.SNI == "" {
		option.SNI = option.Server
	}
	o := &Oppa{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         net.JoinHostPort(option.Server, strconv.Itoa(option.Port)),
			Type:         C.Oppa,
			ProviderName: option.ProviderName,
			UDP:          option.UDP,
			TFO:          option.TFO,
			MPTCP:        option.MPTCP,
			Interface:    option.Interface,
			RoutingMark:  option.RoutingMark,
			Prefer:       option.IPVersion,
		}),
		option: &option,
	}
	o.dialer = option.NewDialer(o.DialOptions())
	return o, nil
}

func (o *Oppa) dialTLS(ctx context.Context) (net.Conn, error) {
	conn, err := o.dialer.DialContext(ctx, "tcp", o.addr)
	if err != nil {
		return nil, err
	}
	conn, err = vmess.StreamTLSConn(ctx, conn, &vmess.TLSConfig{
		Host:           o.option.SNI,
		SkipCertVerify: o.option.SkipCertVerify,
		NameCertVerify: o.option.NameCertVerify,
		FingerPrint:    o.option.Fingerprint,
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (o *Oppa) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if metadata.NetWork == C.UDP {
		return nil, fmt.Errorf("oppa: UDP is not supported yet")
	}
	conn, err := o.dialTLS(ctx)
	if err != nil {
		return nil, err
	}
	if err = oppa.WriteRequest(conn, o.option.Password, oppa.CommandTCP, M.ParseSocksaddrHostPort(metadata.String(), metadata.DstPort)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return NewConn(conn, o), nil
}

func (o *Oppa) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, fmt.Errorf("oppa: UDP is not supported yet")
}
