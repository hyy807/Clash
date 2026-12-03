package outbound

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/http"
	"github.com/metacubex/quic-go"

	N "github.com/ProjectClash/Clash/common/net"
	"github.com/ProjectClash/Clash/component/proxydialer"
	C "github.com/ProjectClash/Clash/constant"
	"github.com/ProjectClash/Clash/transport/anytls"
	"github.com/ProjectClash/Clash/transport/vmess"
	"github.com/ProjectClash/Clash/transport/xhttp"

	M "github.com/metacubex/sing/common/metadata"
	"github.com/metacubex/sing/common/uot"
)

type AnyTLS struct {
	*Base
	clientMu    sync.Mutex
	client      *anytls.Client
	closed      bool
	buildClient func() *anytls.Client
	option      *AnyTLSOption
	xhttpClient *xhttp.Client
}

var errOutboundClosed = errors.New("outbound is closed")

type AnyTLSOption struct {
	BasicOption
	Name                     string              `proxy:"name"`
	Server                   string              `proxy:"server"`
	Port                     int                 `proxy:"port"`
	Password                 string              `proxy:"password"`
	ALPN                     []string            `proxy:"alpn,omitempty"`
	SNI                      string              `proxy:"sni,omitempty"`
	ECHOpts                  ECHOptions          `proxy:"ech-opts,omitempty"`
	ShadowTLSOpts            ShadowTLSOptions    `proxy:"shadow-tls-opts,omitempty"`
	RestlsOpts               RestlsOptions       `proxy:"restls-opts,omitempty"`
	JLSOpts                  JLSOptions          `proxy:"jls-opts,omitempty"`
	ClientFingerprint        string              `proxy:"client-fingerprint,omitempty"`
	SkipCertVerify           bool                `proxy:"skip-cert-verify,omitempty"`
	NameCertVerify           string              `proxy:"name-cert-verify,omitempty"`
	Fingerprint              string              `proxy:"fingerprint,omitempty"`
	Certificate              string              `proxy:"certificate,omitempty"`
	PrivateKey               string              `proxy:"private-key,omitempty"`
	UDP                      bool                `proxy:"udp,omitempty"`
	ClientMetadata           string              `proxy:"client-metadata,omitempty"`
	IdleSessionCheckInterval int                 `proxy:"idle-session-check-interval,omitempty"`
	IdleSessionTimeout       int                 `proxy:"idle-session-timeout,omitempty"`
	MinIdleSession           int                 `proxy:"min-idle-session,omitempty"`
	DisableReuse             bool                `proxy:"disable-reuse,omitempty"`
	PrivateAuth              bool                `proxy:"private_auth,omitempty"`
	PlatformMarker           int                 `proxy:"platform_marker,omitempty"`
	Transport                *AnyTLSXHTTPOptions `proxy:"transport,omitempty"`
}

func (t *AnyTLS) DialContext(ctx context.Context, metadata *C.Metadata) (_ C.Conn, err error) {
	client, err := t.lazyClient()
	if err != nil {
		return nil, err
	}
	c, err := client.CreateProxy(ctx, M.ParseSocksaddrHostPort(metadata.String(), metadata.DstPort))
	if err != nil {
		return nil, err
	}
	return NewConn(c, t), nil
}

func (t *AnyTLS) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (_ C.PacketConn, err error) {
	if err = t.ResolveUDP(ctx, metadata); err != nil {
		return nil, err
	}

	// create tcp
	client, err := t.lazyClient()
	if err != nil {
		return nil, err
	}
	c, err := client.CreateProxy(ctx, uot.RequestDestination(2))
	if err != nil {
		return nil, err
	}

	// create uot on tcp
	destination := M.SocksaddrFromNet(metadata.UDPAddr())
	return NewPacketConn(N.NewThreadSafePacketConn(uot.NewLazyConn(c, uot.Request{Destination: destination})), t), nil
}

// SupportUOT implements C.ProxyAdapter
func (t *AnyTLS) SupportUOT() bool {
	return true
}

// ProxyInfo implements C.ProxyAdapter
func (t *AnyTLS) ProxyInfo() C.ProxyInfo {
	info := t.Base.ProxyInfo()
	info.DialerProxy = t.option.DialerProxy
	return info
}

// Close implements C.ProxyAdapter
func (t *AnyTLS) Close() error {
	t.clientMu.Lock()
	defer t.clientMu.Unlock()
	t.closed = true
	if t.xhttpClient != nil {
		_ = t.xhttpClient.Close()
		t.xhttpClient = nil
	}
	if t.client == nil {
		return nil
	}
	client := t.client
	t.client = nil
	return client.Close()
}

type AnyTLSXHTTPOptions struct {
	Type     string               `proxy:"type,omitempty"`
	Path     string               `proxy:"path,omitempty"`
	Host     string               `proxy:"host,omitempty"`
	Mode     string               `proxy:"mode,omitempty"`
	ObfsKey  string               `proxy:"obfs_key,omitempty"`
	Xmux     *XHTTPReuseSettings  `proxy:"xmux,omitempty"`
	Download *AnyTLSXHTTPDownload `proxy:"download,omitempty"`
}

type AnyTLSXHTTPDownload struct {
	Server string              `proxy:"server,omitempty"`
	Port   int                 `proxy:"port,omitempty"`
	TLS    bool                `proxy:"tls,omitempty"`
	SNI    string              `proxy:"sni,omitempty"`
	Path   string              `proxy:"path,omitempty"`
	Host   string              `proxy:"host,omitempty"`
	Xmux   *XHTTPReuseSettings `proxy:"xmux,omitempty"`
}

func (t *AnyTLS) buildXHTTP() (*xhttp.Client, error) {
	if t.option.Transport == nil {
		return nil, nil
	}
	tr := t.option.Transport
	host := tr.Host
	if host == "" {
		host = t.option.SNI
	}
	if host == "" {
		host = t.option.Server
	}
	mode := tr.Mode
	if mode == "" {
		mode = "stream-up"
	}
	cfg := &xhttp.Config{Host: host, Path: tr.Path, Mode: mode}
	if tr.Xmux != nil {
		cfg.ReuseConfig = &xhttp.ReuseConfig{
			MaxConcurrency: tr.Xmux.MaxConcurrency, MaxConnections: tr.Xmux.MaxConnections,
			CMaxReuseTimes: tr.Xmux.CMaxReuseTimes, HMaxRequestTimes: tr.Xmux.HMaxRequestTimes,
			HMaxReusableSecs: tr.Xmux.HMaxReusableSecs,
		}
	}
	makeTransport := func() http.RoundTripper {
		return xhttp.NewTransport(
			func(ctx context.Context) (net.Conn, error) { return t.dialer.DialContext(ctx, "tcp", t.addr) },
			func(ctx context.Context, raw net.Conn, isH2 bool) (net.Conn, error) {
				return vmess.StreamTLSConn(ctx, raw, &vmess.TLSConfig{
					Host: t.option.SNI, SkipCertVerify: t.option.SkipCertVerify,
					NameCertVerify: t.option.NameCertVerify, FingerPrint: t.option.Fingerprint,
					ClientFingerprint: t.option.ClientFingerprint, NextProtos: []string{"h2"},
				})
			},
			func(ctx context.Context, qcfg *quic.Config) (*quic.Conn, error) { return nil, nil },
			[]string{"h2"}, 0,
		)
	}
	var makeDownload func() http.RoundTripper
	if d := tr.Download; d != nil {
		if d.Server == "" {
			return nil, errors.New("anytls xhttp download server is empty")
		}
		dport := d.Port
		if dport == 0 {
			dport = t.option.Port
		}
		daddr := net.JoinHostPort(d.Server, strconv.Itoa(dport))
		dsni := d.SNI
		if dsni == "" {
			dsni = d.Server
		}
		dcfg := &xhttp.Config{Host: d.Host, Path: d.Path, Mode: mode}
		if dcfg.Host == "" {
			dcfg.Host = dsni
		}
		if dcfg.Path == "" {
			dcfg.Path = tr.Path
		}
		cfg.DownloadConfig = dcfg
		makeDownload = func() http.RoundTripper {
			return xhttp.NewTransport(
				func(ctx context.Context) (net.Conn, error) { return t.dialer.DialContext(ctx, "tcp", daddr) },
				func(ctx context.Context, raw net.Conn, isH2 bool) (net.Conn, error) {
					return vmess.StreamTLSConn(ctx, raw, &vmess.TLSConfig{
						Host: dsni, SkipCertVerify: t.option.SkipCertVerify,
						NextProtos: []string{"h2"},
					})
				},
				func(ctx context.Context, qcfg *quic.Config) (*quic.Conn, error) { return nil, nil },
				[]string{"h2"}, 0,
			)
		}
	}
	return xhttp.NewClient(cfg, makeTransport, makeDownload, false)
}

func NewAnyTLS(option AnyTLSOption) (*AnyTLS, error) {
	addr := net.JoinHostPort(option.Server, strconv.Itoa(option.Port))
	outbound := &AnyTLS{
		Base: NewBase(BaseOption{
			Name:         option.Name,
			Addr:         addr,
			Type:         C.AnyTLS,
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
	outbound.dialer = option.NewDialer(outbound.DialOptions())
	singDialer := proxydialer.NewSingDialer(outbound.dialer)

	tOption := anytls.ClientConfig{
		Password:                 option.Password,
		Server:                   M.ParseSocksaddrHostPort(option.Server, uint16(option.Port)),
		Dialer:                   singDialer,
		ClientMetadata:           option.ClientMetadata,
		IdleSessionCheckInterval: time.Duration(option.IdleSessionCheckInterval) * time.Second,
		IdleSessionTimeout:       time.Duration(option.IdleSessionTimeout) * time.Second,
		MinIdleSession:           option.MinIdleSession,
		DisableReuse:             option.DisableReuse,
		PrivateAuth:              option.PrivateAuth,
		PlatformMarker:           option.PlatformMarker,
	}
	echConfig, err := option.ECHOpts.Parse()
	if err != nil {
		return nil, err
	}
	shadowTLSConfig, err := option.ShadowTLSOpts.Parse()
	if err != nil {
		return nil, err
	}
	restlsConfig, err := option.RestlsOpts.Parse(option.SNI, option.ClientFingerprint)
	if err != nil {
		return nil, err
	}
	jlsConfig, err := option.JLSOpts.Parse()
	if err != nil {
		return nil, err
	}
	securityModes := make([]string, 0, 3)
	if shadowTLSConfig != nil {
		securityModes = append(securityModes, "ShadowTLS")
	}
	if restlsConfig != nil {
		securityModes = append(securityModes, "Restls")
	}
	if jlsConfig != nil {
		securityModes = append(securityModes, "JLS")
	}
	if len(securityModes) > 1 {
		return nil, errors.New("security modes are mutually exclusive: " + strings.Join(securityModes, ", "))
	}
	tlsConfig := &vmess.TLSConfig{
		Host:              option.SNI,
		SkipCertVerify:    option.SkipCertVerify,
		NameCertVerify:    option.NameCertVerify,
		NextProtos:        option.ALPN,
		FingerPrint:       option.Fingerprint,
		Certificate:       option.Certificate,
		PrivateKey:        option.PrivateKey,
		ClientFingerprint: option.ClientFingerprint,
		ECH:               echConfig,
		ShadowTLS:         shadowTLSConfig,
		Restls:            restlsConfig,
		JLS:               jlsConfig,
	}
	if tlsConfig.Host == "" {
		tlsConfig.Host = option.Server
	}
	tOption.TLSConfig = tlsConfig
	if option.Transport != nil {
		xc, xerr := outbound.buildXHTTP()
		if xerr != nil {
			return nil, xerr
		}
		outbound.xhttpClient = xc
		tOption.DialOut = func(ctx context.Context) (net.Conn, error) {
			c, derr := xc.Dial(ctx)
			if derr != nil {
				return nil, fmt.Errorf("anytls xhttp dial: %w", derr)
			}
			return c, nil
		}
	}

	outbound.buildClient = func() *anytls.Client {
		return anytls.NewClient(context.TODO(), tOption)
	}

	return outbound, nil
}

func (t *AnyTLS) lazyClient() (*anytls.Client, error) {
	t.clientMu.Lock()
	defer t.clientMu.Unlock()
	if t.closed {
		return nil, errOutboundClosed
	}
	if t.client == nil {
		t.client = t.buildClient()
	}
	return t.client, nil
}

func (t *AnyTLS) clientBuilt() bool {
	t.clientMu.Lock()
	defer t.clientMu.Unlock()
	return t.client != nil
}
