package sealqr

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
)

// ECLevel is a QR error-correction level.
type ECLevel int

// QR error-correction levels.
const (
	ECM ECLevel = 0
	ECL ECLevel = 1
	ECQ ECLevel = 3
	ECH ECLevel = 2
)

// ParseECLevel parses a QR error-correction level string.
func ParseECLevel(s string) ECLevel {
	switch s {
	case "L", "l":
		return ECL
	case "Q", "q":
		return ECQ
	case "H", "h":
		return ECH
	default:
		return ECM
	}
}

var expTable [256]int
var logTable [256]int

func init() {
	for i := 0; i < 8; i++ {
		expTable[i] = 1 << i
	}
	for i := 8; i < 256; i++ {
		expTable[i] = expTable[i-4] ^ expTable[i-5] ^ expTable[i-6] ^ expTable[i-8]
	}
	for i := 0; i < 255; i++ {
		logTable[expTable[i]] = i
	}
}
func glog(n int) int {
	if n < 1 {
		panic("glog")
	}
	return logTable[n]
}
func gexp(n int) int {
	for n < 0 {
		n += 255
	}
	for n >= 256 {
		n -= 255
	}
	return expTable[n]
}

type poly struct{ num []int }

func newPoly(num []int, shift int) poly {
	offset := 0
	for offset < len(num) && num[offset] == 0 {
		offset++
	}
	out := make([]int, len(num)-offset+shift)
	copy(out, num[offset:])
	return poly{num: out}
}
func (p poly) get(i int) int { return p.num[i] }
func (p poly) len() int      { return len(p.num) }
func (p poly) mul(e poly) poly {
	num := make([]int, p.len()+e.len()-1)
	for i := 0; i < p.len(); i++ {
		if p.get(i) == 0 {
			continue
		}
		for j := 0; j < e.len(); j++ {
			if e.get(j) == 0 {
				continue
			}
			num[i+j] ^= gexp(glog(p.get(i)) + glog(e.get(j)))
		}
	}
	return newPoly(num, 0)
}
func (p poly) mod(e poly) poly {
	if p.len()-e.len() < 0 {
		return p
	}
	if p.get(0) == 0 || e.get(0) == 0 {
		// Leading zeros should be trimmed by newPoly; guard to avoid glog(0) panic.
		num := make([]int, p.len())
		copy(num, p.num)
		if p.get(0) == 0 {
			return newPoly(num[1:], 0).mod(e)
		}
		return p
	}
	ratio := glog(p.get(0)) - glog(e.get(0))
	num := make([]int, p.len())
	copy(num, p.num)
	for i := 0; i < e.len(); i++ {
		if e.get(i) == 0 {
			continue
		}
		num[i] ^= gexp(glog(e.get(i)) + ratio)
	}
	return newPoly(num, 0).mod(e)
}

// rsBlockTable is ordered per version as: L, M, Q, H.
var rsBlockTable = [][]int{
	{1, 26, 19}, {1, 26, 16}, {1, 26, 13}, {1, 26, 9},
	{1, 44, 34}, {1, 44, 28}, {1, 44, 22}, {1, 44, 16},
	{1, 70, 55}, {1, 70, 44}, {2, 35, 17}, {2, 35, 13},
	{1, 100, 80}, {2, 50, 32}, {2, 50, 24}, {4, 25, 9},
	{1, 134, 108}, {2, 67, 43}, {2, 33, 15, 2, 34, 16}, {2, 33, 11, 2, 34, 12},
	{2, 86, 68}, {4, 43, 27}, {4, 43, 19}, {4, 43, 15},
	{2, 98, 78}, {4, 49, 31}, {2, 32, 14, 4, 33, 15}, {4, 39, 13, 1, 40, 14},
	{2, 121, 97}, {2, 60, 38, 2, 61, 39}, {4, 40, 18, 2, 41, 19}, {4, 40, 14, 2, 41, 15},
	{2, 146, 116}, {3, 58, 36, 2, 59, 37}, {4, 36, 16, 4, 37, 17}, {4, 36, 12, 4, 37, 13},
	{2, 86, 68, 2, 87, 69}, {4, 69, 43, 1, 70, 44}, {6, 43, 19, 2, 44, 20}, {6, 43, 15, 2, 44, 16},
}

type rsBlock struct{ totalCount, dataCount int }

func rsBlockIndex(ec ECLevel) (int, error) {
	// QR format bits: M=0, L=1, H=2, Q=3. rsBlockTable order: L,M,Q,H.
	switch ec {
	case ECL:
		return 0, nil
	case ECM:
		return 1, nil
	case ECQ:
		return 2, nil
	case ECH:
		return 3, nil
	default:
		return 0, fmt.Errorf("unknown ec level: %d", ec)
	}
}

func getRSBlocks(typeNumber int, ec ECLevel) ([]rsBlock, error) {
	ecIdx, err := rsBlockIndex(ec)
	if err != nil {
		return nil, err
	}
	idx := (typeNumber-1)*4 + ecIdx
	if idx < 0 || idx >= len(rsBlockTable) {
		return nil, errors.New("bad rs block")
	}
	t := rsBlockTable[idx]
	var list []rsBlock
	for i := 0; i < len(t)/3; i++ {
		count, total, data := t[i*3+0], t[i*3+1], t[i*3+2]
		for j := 0; j < count; j++ {
			list = append(list, rsBlock{totalCount: total, dataCount: data})
		}
	}
	return list, nil
}

type bitBuffer struct {
	buf    []byte
	length int
}

func (b *bitBuffer) put(num, length int) {
	for i := 0; i < length; i++ {
		b.putBit(((num >> uint(length-i-1)) & 1) == 1)
	}
}
func (b *bitBuffer) putBit(bit bool) {
	bufIndex := b.length / 8
	if len(b.buf) <= bufIndex {
		b.buf = append(b.buf, 0)
	}
	if bit {
		b.buf[bufIndex] |= 0x80 >> uint(b.length%8)
	}
	b.length++
}

var patPos = [][]int{{}, {6, 18}, {6, 22}, {6, 26}, {6, 30}, {6, 34}, {6, 22, 38}, {6, 24, 42}, {6, 26, 46}, {6, 28, 50}}

const (
	g15     = (1 << 10) | (1 << 8) | (1 << 5) | (1 << 4) | (1 << 2) | (1 << 1) | (1 << 0)
	g18     = (1 << 12) | (1 << 11) | (1 << 10) | (1 << 9) | (1 << 8) | (1 << 5) | (1 << 2) | (1 << 0)
	g15Mask = (1 << 14) | (1 << 12) | (1 << 10) | (1 << 4) | (1 << 1)
)

func bchDigit(data int) int {
	digit := 0
	for data != 0 {
		digit++
		data >>= 1
	}
	return digit
}
func bchTypeInfo(data int) int {
	d := data << 10
	for bchDigit(d)-bchDigit(g15) >= 0 {
		d ^= g15 << uint(bchDigit(d)-bchDigit(g15))
	}
	return ((data << 10) | d) ^ g15Mask
}
func bchTypeNumber(data int) int {
	d := data << 12
	for bchDigit(d)-bchDigit(g18) >= 0 {
		d ^= g18 << uint(bchDigit(d)-bchDigit(g18))
	}
	return (data << 12) | d
}
func maskFn(maskPattern, i, j int) bool {
	switch maskPattern {
	case 0:
		return (i+j)%2 == 0
	case 1:
		return i%2 == 0
	case 2:
		return j%3 == 0
	case 3:
		return (i+j)%3 == 0
	case 4:
		return (i/2+j/3)%2 == 0
	case 5:
		return (i*j)%2+(i*j)%3 == 0
	case 6:
		return ((i*j)%2+(i*j)%3)%2 == 0
	case 7:
		return ((i*j)%3+(i+j)%2)%2 == 0
	default:
		panic("mask")
	}
}
func errorCorrectPoly(ecLength int) poly {
	a := newPoly([]int{1}, 0)
	for i := 0; i < ecLength; i++ {
		a = a.mul(newPoly([]int{1, gexp(i)}, 0))
	}
	return a
}
func lengthInBits(typeNumber int) int {
	if typeNumber < 10 {
		return 8
	}
	return 16
}

type qrModel struct {
	typeNumber  int
	ecLevel     ECLevel
	modules     [][]*bool
	moduleCount int
	dataCache   []byte
	dataBytes   []byte
}

func bval(v bool) *bool { return &v }
func (q *qrModel) isDark(r, c int) bool {
	if q.modules[r][c] == nil {
		return false
	}
	return *q.modules[r][c]
}

func (q *qrModel) setupPosProbe(row, col int) {
	for r := -1; r <= 7; r++ {
		if row+r <= -1 || q.moduleCount <= row+r {
			continue
		}
		for c := -1; c <= 7; c++ {
			if col+c <= -1 || q.moduleCount <= col+c {
				continue
			}
			on := (0 <= r && r <= 6 && (c == 0 || c == 6)) || (0 <= c && c <= 6 && (r == 0 || r == 6)) || (2 <= r && r <= 4 && 2 <= c && c <= 4)
			q.modules[row+r][col+c] = bval(on)
		}
	}
}
func (q *qrModel) setupTiming() {
	for i := 8; i < q.moduleCount-8; i++ {
		if q.modules[i][6] == nil {
			q.modules[i][6] = bval(i%2 == 0)
		}
		if q.modules[6][i] == nil {
			q.modules[6][i] = bval(i%2 == 0)
		}
	}
}
func (q *qrModel) setupPosAdjust() {
	pos := patPos[q.typeNumber-1]
	for i := 0; i < len(pos); i++ {
		for j := 0; j < len(pos); j++ {
			row, col := pos[i], pos[j]
			if q.modules[row][col] != nil {
				continue
			}
			for r := -2; r <= 2; r++ {
				for c := -2; c <= 2; c++ {
					q.modules[row+r][col+c] = bval(r == -2 || r == 2 || c == -2 || c == 2 || (r == 0 && c == 0))
				}
			}
		}
	}
}
func (q *qrModel) setupTypeNumber(test bool) {
	bits := bchTypeNumber(q.typeNumber)
	for i := 0; i < 18; i++ {
		mod := !test && ((bits>>uint(i))&1) == 1
		q.modules[i/3][i%3+q.moduleCount-8-3] = bval(mod)
		q.modules[i%3+q.moduleCount-8-3][i/3] = bval(mod)
	}
}
func (q *qrModel) setupTypeInfo(test bool, maskPattern int) {
	data := (int(q.ecLevel) << 3) | maskPattern
	bits := bchTypeInfo(data)
	for i := 0; i < 15; i++ {
		mod := !test && ((bits>>uint(i))&1) == 1
		switch {
		case i < 6:
			q.modules[i][8] = bval(mod)
		case i < 8:
			q.modules[i+1][8] = bval(mod)
		default:
			q.modules[q.moduleCount-15+i][8] = bval(mod)
		}
		switch {
		case i < 8:
			q.modules[8][q.moduleCount-i-1] = bval(mod)
		case i < 9:
			q.modules[8][15-i-1+1] = bval(mod)
		default:
			q.modules[8][15-i-1] = bval(mod)
		}
	}
	q.modules[q.moduleCount-8][8] = bval(!test)
}
func (q *qrModel) mapData(data []byte, maskPattern int) {
	inc := -1
	row := q.moduleCount - 1
	bitIndex := 7
	byteIndex := 0
	for col := q.moduleCount - 1; col > 0; col -= 2 {
		if col == 6 {
			col--
		}
		for {
			for c := 0; c < 2; c++ {
				if q.modules[row][col-c] == nil {
					dark := false
					if byteIndex < len(data) {
						dark = ((data[byteIndex] >> uint(bitIndex)) & 1) == 1
					}
					if maskFn(maskPattern, row, col-c) {
						dark = !dark
					}
					q.modules[row][col-c] = bval(dark)
					bitIndex--
					if bitIndex == -1 {
						byteIndex++
						bitIndex = 7
					}
				}
			}
			row += inc
			if row < 0 || q.moduleCount <= row {
				row -= inc
				inc = -inc
				break
			}
		}
	}
}
func createData(typeNumber int, ecLevel ECLevel, dataBytes []byte) ([]byte, error) {
	rsBlocks, err := getRSBlocks(typeNumber, ecLevel)
	if err != nil {
		return nil, err
	}
	buffer := &bitBuffer{}
	buffer.put(4, 4)
	buffer.put(len(dataBytes), lengthInBits(typeNumber))
	for _, b := range dataBytes {
		buffer.put(int(b), 8)
	}
	totalDataCount := 0
	for _, b := range rsBlocks {
		totalDataCount += b.dataCount
	}
	if buffer.length > totalDataCount*8 {
		return nil, errors.New("code length overflow")
	}
	for buffer.length+4 <= totalDataCount*8 {
		buffer.put(0, 4)
	}
	for buffer.length%8 != 0 {
		buffer.putBit(false)
	}
	for buffer.length < totalDataCount*8 {
		buffer.put(0xEC, 8)
		if buffer.length >= totalDataCount*8 {
			break
		}
		buffer.put(0x11, 8)
	}
	data := make([]byte, totalDataCount)
	copy(data, buffer.buf[:totalDataCount])
	offset, maxDc, maxEc := 0, 0, 0
	dcdata := make([][]int, len(rsBlocks))
	ecdata := make([][]int, len(rsBlocks))
	for r, b := range rsBlocks {
		dcCount, ecCount := b.dataCount, b.totalCount-b.dataCount
		if dcCount > maxDc {
			maxDc = dcCount
		}
		if ecCount > maxEc {
			maxEc = ecCount
		}
		dcdata[r] = make([]int, dcCount)
		for i := 0; i < dcCount; i++ {
			dcdata[r][i] = int(data[i+offset])
		}
		offset += dcCount
		rsPoly := errorCorrectPoly(ecCount)
		rawPoly := newPoly(dcdata[r], rsPoly.len()-1)
		modPoly := rawPoly.mod(rsPoly)
		ecdata[r] = make([]int, rsPoly.len()-1)
		for i := 0; i < len(ecdata[r]); i++ {
			modIndex := i + modPoly.len() - len(ecdata[r])
			if modIndex >= 0 {
				ecdata[r][i] = modPoly.get(modIndex)
			} else {
				ecdata[r][i] = 0
			}
		}
	}
	var out []byte
	for i := 0; i < maxDc; i++ {
		for r := range rsBlocks {
			if i < len(dcdata[r]) {
				out = append(out, byte(dcdata[r][i]&0xff)) // #nosec G115 -- QR data byte
			}
		}
	}
	for i := 0; i < maxEc; i++ {
		for r := range rsBlocks {
			if i < len(ecdata[r]) {
				out = append(out, byte(ecdata[r][i]&0xff)) // #nosec G115 -- QR error correction byte
			}
		}
	}
	return out, nil
}
func lostPoint(q *qrModel) int {
	mc := q.moduleCount
	lost := 0
	for row := 0; row < mc; row++ {
		for col := 0; col < mc; col++ {
			same := 0
			dark := q.isDark(row, col)
			for r := -1; r <= 1; r++ {
				if row+r < 0 || mc <= row+r {
					continue
				}
				for c := -1; c <= 1; c++ {
					if col+c < 0 || mc <= col+c {
						continue
					}
					if r == 0 && c == 0 {
						continue
					}
					if dark == q.isDark(row+r, col+c) {
						same++
					}
				}
			}
			if same > 5 {
				lost += (3 + same - 5)
			}
		}
	}
	for row := 0; row < mc-1; row++ {
		for col := 0; col < mc-1; col++ {
			cnt := 0
			if q.isDark(row, col) {
				cnt++
			}
			if q.isDark(row+1, col) {
				cnt++
			}
			if q.isDark(row, col+1) {
				cnt++
			}
			if q.isDark(row+1, col+1) {
				cnt++
			}
			if cnt == 0 || cnt == 4 {
				lost += 3
			}
		}
	}
	for row := 0; row < mc; row++ {
		for col := 0; col < mc-6; col++ {
			if q.isDark(row, col) && !q.isDark(row, col+1) && q.isDark(row, col+2) && q.isDark(row, col+3) && q.isDark(row, col+4) && !q.isDark(row, col+5) && q.isDark(row, col+6) {
				lost += 40
			}
		}
	}
	for col := 0; col < mc; col++ {
		for row := 0; row < mc-6; row++ {
			if q.isDark(row, col) && !q.isDark(row+1, col) && q.isDark(row+2, col) && q.isDark(row+3, col) && q.isDark(row+4, col) && !q.isDark(row+5, col) && q.isDark(row+6, col) {
				lost += 40
			}
		}
	}
	darkCount := 0
	for i := 0; i < mc; i++ {
		for j := 0; j < mc; j++ {
			if q.isDark(i, j) {
				darkCount++
			}
		}
	}
	ratio := absInt(darkCount*100/mc/mc-50) / 5
	lost += ratio * 10
	return lost
}
func absInt(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
func (q *qrModel) makeImpl(test bool, maskPattern int) error {
	q.moduleCount = q.typeNumber*4 + 17
	q.modules = make([][]*bool, q.moduleCount)
	for r := range q.modules {
		q.modules[r] = make([]*bool, q.moduleCount)
	}
	q.setupPosProbe(0, 0)
	q.setupPosProbe(q.moduleCount-7, 0)
	q.setupPosProbe(0, q.moduleCount-7)
	q.setupPosAdjust()
	q.setupTiming()
	q.setupTypeInfo(test, maskPattern)
	if q.typeNumber >= 7 {
		q.setupTypeNumber(test)
	}
	if q.dataCache == nil {
		d, err := createData(q.typeNumber, q.ecLevel, q.dataBytes)
		if err != nil {
			return err
		}
		q.dataCache = d
	}
	q.mapData(q.dataCache, maskPattern)
	return nil
}
func (q *qrModel) bestMask() int {
	minLost, pattern := 0, 0
	for i := 0; i < 8; i++ {
		_ = q.makeImpl(true, i)
		lost := lostPoint(q)
		if i == 0 || minLost > lost {
			minLost = lost
			pattern = i
		}
	}
	return pattern
}

// Encode returns a QR matrix (true=dark module).
func Encode(text string, ec ECLevel) ([][]bool, error) {
	data := []byte(text)
	if len(data) == 0 {
		data = []byte(" ")
	}
	var chosen *qrModel
	for tn := 1; tn <= 10; tn++ {
		q := &qrModel{typeNumber: tn, ecLevel: ec, dataBytes: data}
		if err := q.makeImpl(false, 0); err != nil {
			continue
		}
		mask := q.bestMask()
		if err := q.makeImpl(false, mask); err != nil {
			continue
		}
		chosen = q
		break
	}
	if chosen == nil {
		return nil, errors.New("QR too large")
	}
	n := chosen.moduleCount
	out := make([][]bool, n)
	for r := 0; r < n; r++ {
		out[r] = make([]bool, n)
		for c := 0; c < n; c++ {
			out[r][c] = chosen.isDark(r, c)
		}
	}
	return out, nil
}

// SVG returns a simple SVG QR image.
func SVG(text string, ec ECLevel, modulePx int) (string, error) {
	m, err := Encode(text, ec)
	if err != nil {
		return "", err
	}
	if modulePx <= 0 {
		modulePx = 4
	}
	n := len(m)
	size := n * modulePx
	var buf bytes.Buffer
	fmt.Fprintf(&buf, `<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, size, size, size, size)
	fmt.Fprintf(&buf, `<rect width="%d" height="%d" fill="#ffffff"/>`, size, size)
	buf.WriteString(`<path fill="#111827" d="`)
	for r := 0; r < n; r++ {
		y := r * modulePx
		x0 := -1
		for c := 0; c < n; c++ {
			if m[r][c] {
				if x0 < 0 {
					x0 = c
				}
			} else if x0 >= 0 {
				fmt.Fprintf(&buf, "M%d %dh%dv%dh-%dz", x0*modulePx, y, (c-x0)*modulePx, modulePx, (c-x0)*modulePx)
				x0 = -1
			}
		}
		if x0 >= 0 {
			fmt.Fprintf(&buf, "M%d %dh%dv%dh-%dz", x0*modulePx, y, (n-x0)*modulePx, modulePx, (n-x0)*modulePx)
		}
	}
	buf.WriteString(`"/></svg>`)
	return buf.String(), nil
}

// DataURI returns a base64 SVG data URI.
func DataURI(text string, ec ECLevel, modulePx int) (string, error) {
	svg, err := SVG(text, ec, modulePx)
	if err != nil {
		return "", err
	}
	return "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString([]byte(svg)), nil
}
