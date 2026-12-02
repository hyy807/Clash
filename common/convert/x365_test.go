package convert_test

import (
	"testing"

	"github.com/ProjectClash/Clash/adapter"
	. "github.com/ProjectClash/Clash/common/convert"

	"github.com/stretchr/testify/assert"
)

func TestConvertsV2Ray_x365(t *testing.T) {
	uri := "x365://fe586856-88b5-43e3-951b-e8ff0aa51c29@bgp01.dnsefan04851.com:443?path=/hk1&host=dldir1.qq.com&sni=dldir1.qq.com&pbk=j-nB37c22JoYowzSbRtceenR6nq9JoseOPgWOHf11zo&sid=c7cb949d076c9e93#x365-hk"

	proxies, err := ConvertsV2Ray([]byte(uri))
	assert.NoError(t, err)
	assert.Len(t, proxies, 1)
	proxy := proxies[0]
	assert.Equal(t, "vless", proxy["type"])
	assert.Equal(t, true, proxy["x365"])
	assert.Equal(t, "xhttp", proxy["network"])
	assert.Equal(t, true, proxy["tls"])
	assert.Equal(t, "dldir1.qq.com", proxy["servername"])
	xhttpOpts, ok := proxy["xhttp-opts"].(map[string]any)
	assert.True(t, ok)
	assert.Equal(t, "/hk1", xhttpOpts["path"])
	assert.Equal(t, "dldir1.qq.com", xhttpOpts["host"])

	_, err = adapter.ParseProxy(proxy)
	assert.NoError(t, err)
}
