//go:build !no_tsubasa

package tsubasa

import "encoding/binary"

// 以 0x11d 为模预计算 GF(256) 乘法和逆元，逐字节编解码只需查表。
var (
	fecMul [256][256]byte
	fecInv [256]byte
)

func init() {
	for a := 1; a < 256; a++ {
		row := &fecMul[a]
		for bit, v := 1, a; bit < 256; bit <<= 1 {
			for b := 0; b < bit; b++ {
				row[bit+b] = row[b] ^ byte(v)
				if row[bit+b] == 1 {
					fecInv[a] = byte(bit + b)
				}
			}
			v <<= 1
			if v >= 256 {
				v ^= 0x11d
			}
		}
	}
}

// 返回最小符号长度和缺失数。nil 表示丢包，非 nil 的空切片仍是有效源。
func fecDimensions(sources [][]byte) (width, missing int) {
	if len(sources) == 0 || len(sources) > 512 {
		return 0, 0
	}
	width = 2
	for _, src := range sources {
		if len(src) > 0xffff {
			return 0, 0
		}
		if src == nil {
			missing++
		}
		if len(src)+2 > width {
			width = len(src) + 2
		}
	}
	return width, missing
}

func fecAdd(dst, src []byte, c byte) {
	mul := &fecMul[c]
	for i, b := range src {
		dst[i] ^= mul[b]
	}
}

type fecScheme byte

const (
	handshakeFEC fecScheme = iota
	streamFEC
)

// 握手按协议 §5.5 逐字节使用 xorshift。流层按小端顺序取 SplitMix64
// 的每个字节，种子表示生成器的起始位置。两者的符号格式相同。
func streamCoefficients(block uint64) uint64 {
	x := block * 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}

// 编码时叠加所有源，解码时消去已知源，按原顺序留下未知源的系数。
func (scheme fecScheme) mix(dst, unknown []byte, sources [][]byte, seed uint32) {
	state := uint64(seed)<<1 | 1
	for i, src := range sources {
		if scheme == streamFEC {
			if i%8 == 0 {
				state = streamCoefficients(uint64(seed) + uint64(i/8) + 1)
			} else {
				state >>= 8
			}
		} else {
			state ^= state << 13
			state ^= state >> 7
			state ^= state << 17
		}
		c := byte(state)
		if c == 0 {
			c = 1
		}
		if src == nil {
			unknown[0] = c
			unknown = unknown[1:]
			continue
		}
		dst[0] ^= fecMul[c][byte(len(src)>>8)]
		dst[1] ^= fecMul[c][byte(len(src))]
		fecAdd(dst[2:], src, c)
	}
}

func (scheme fecScheme) encodeRepair(sources [][]byte, seed uint32) []byte {
	width, missing := fecDimensions(sources)
	if width == 0 || missing != 0 {
		return nil
	}
	coded := make([]byte, width)
	scheme.mix(coded, nil, sources, seed)
	return coded
}

func (scheme fecScheme) recoverSources(sources [][]byte, repairs map[uint32][]byte) bool {
	minWidth, missing := fecDimensions(sources)
	if minWidth == 0 || len(repairs) < missing {
		return false
	}
	if missing == 0 {
		return true
	}
	width := 0
	for _, coded := range repairs {
		if len(coded) < minWidth || len(coded) > 0xffff+2 || (width != 0 && len(coded) != width) {
			return false
		}
		width = len(coded)
	}

	// 每行由缺失源的系数和符号组成。按主元列存储，相关行复用同一缓冲区。
	rows := make([][]byte, missing)
	var row []byte
	rank := 0
	for seed, coded := range repairs {
		if row == nil {
			row = make([]byte, missing+width)
		}
		copy(row[missing:], coded)
		scheme.mix(row[missing:], row[:missing], sources, seed)
		for col, c := range row[:missing] {
			if c == 0 {
				continue
			}
			if rows[col] != nil {
				fecAdd(row[col:], rows[col][col:], c)
				continue
			}
			scale := &fecMul[fecInv[c]]
			for j := col; j < len(row); j++ {
				row[j] = scale[row[j]]
			}
			rows[col] = row
			row = nil
			rank++
			break
		}
		if rank == missing {
			break
		}
	}
	if rank != missing {
		return false
	}

	// 回代后先校验整组长度和零填充，失败时不改变调用方持有的源。
	for i := missing - 1; i >= 0; i-- {
		symbol := rows[i][missing:]
		for j := i + 1; j < missing; j++ {
			if c := rows[i][j]; c != 0 {
				fecAdd(symbol, rows[j][missing:], c)
			}
		}
		end := 2 + int(binary.BigEndian.Uint16(symbol))
		if end > width {
			return false
		}
		for _, b := range symbol[end:] {
			if b != 0 {
				return false
			}
		}
		if end > minWidth {
			minWidth = end
		}
	}
	if minWidth != width {
		return false
	}
	for i, src := range sources {
		if src == nil {
			symbol := rows[0][missing:]
			end := 2 + int(binary.BigEndian.Uint16(symbol))
			sources[i] = symbol[2:end:end]
			rows = rows[1:]
		}
	}
	return true
}
