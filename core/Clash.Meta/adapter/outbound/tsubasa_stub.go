//go:build no_tsubasa

package outbound

import "errors"

type Tsubasa struct {
	*Base
}

type TsubasaOption struct {
	BasicOption
	Name     string `proxy:"name"`
	Server   string `proxy:"server"`
	Port     int    `proxy:"port"`
	Password string `proxy:"password"`
	UDP      bool   `proxy:"udp,omitempty"`

	Transport   string `proxy:"transport,omitempty"`
	TCPSNI      string `proxy:"tcp-sni,omitempty"`
	TCPInsecure bool   `proxy:"tcp-insecure,omitempty"`

	FEC        bool   `proxy:"fec,omitempty"`
	Paths      int    `proxy:"paths,omitempty"`
	Obfs       bool   `proxy:"obfs,omitempty"`
	ObfsPrefix string `proxy:"obfs-prefix,omitempty"`
	Look       string `proxy:"look,omitempty"`
	LookName   string `proxy:"look-name,omitempty"`

	MTU          int    `proxy:"mtu,omitempty"`
	Window       string `proxy:"window,omitempty"`
	Policy       string `proxy:"policy,omitempty"`
	Calibrate    *bool  `proxy:"calibrate,omitempty"`
	CC           bool   `proxy:"cc,omitempty"`
	Keepalive    int    `proxy:"keepalive,omitempty"`
	ConnWindow   string `proxy:"conn-window,omitempty"`
	MaxRate      string `proxy:"max-rate,omitempty"`
	Reorder      *bool  `proxy:"reorder,omitempty"`
	ReorderHold  string `proxy:"reorder-hold,omitempty"`
	ReorderDepth int    `proxy:"reorder-depth,omitempty"`
	Hop          string `proxy:"hop,omitempty"`

	TunAddr string `proxy:"tun-addr,omitempty"`
	DNS     string `proxy:"dns,omitempty"`
}

func NewTsubasa(TsubasaOption) (*Tsubasa, error) {
	return nil, errors.New("tsubasa support is disabled by the no_tsubasa build tag")
}
