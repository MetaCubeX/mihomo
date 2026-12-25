//go:build no_tsubasa

package outbound

import "errors"

type Tsubasa struct {
	*Base
}

func NewTsubasa(TsubasaOption) (*Tsubasa, error) {
	return nil, errors.New("Tsubasa support is disabled by the no_tsubasa build tag")
}
