package outbound

type TsubasaOption struct {
	BasicOption
	Name       string `proxy:"name"`
	Server     string `proxy:"server"`
	Port       int    `proxy:"port"`
	Password   string `proxy:"password"`
	UDP        bool   `proxy:"udp,omitempty"`
	Paths      int    `proxy:"paths,omitempty"`
	MTU        int    `proxy:"mtu,omitempty"`
	FEC        bool   `proxy:"fec,omitempty"`
	Obfs       bool   `proxy:"obfs,omitempty"`
	ObfsPrefix string `proxy:"obfs-prefix,omitempty"`
	Transport  string `proxy:"transport,omitempty"`
}
