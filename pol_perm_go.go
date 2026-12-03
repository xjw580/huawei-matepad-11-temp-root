package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

const (
	policyMagic      uint32 = 0xF97CFF8C
	policyDBString          = "SE Linux"
	policyMaxName           = 32768
	typeDatumPrimary uint32 = 1
	cexprNot         uint32 = 1
	cexprAnd         uint32 = 2
	cexprOr          uint32 = 3
	cexprAttr        uint32 = 4
	cexprNames       uint32 = 5
	cexprXTarget     uint32 = 0x40
	cexprMaxDepth    int    = 10
)

type policyTypeEntry struct {
	Name   string
	Value  uint32
	Prop   uint32
	Bounds uint32
}

type parsedPolicy struct {
	Version        uint32
	Config         uint32
	PermStart      int
	PermEnd        int
	TypeTableStart int
	TypeTableEnd   int
	Types          []policyTypeEntry
}

type policyReader struct {
	b   []byte
	p   int
	tag string
}

func (r *policyReader) need(n int) error {
	if n < 0 || r.p+n > len(r.b) {
		return fmt.Errorf("%s: truncated at 0x%x need %d, size %d", r.tag, r.p, n, len(r.b))
	}
	return nil
}

func (r *policyReader) u32() (uint32, error) {
	if err := r.need(4); err != nil {
		return 0, err
	}
	v := binary.LittleEndian.Uint32(r.b[r.p : r.p+4])
	r.p += 4
	return v, nil
}

func (r *policyReader) u64() (uint64, error) {
	if err := r.need(8); err != nil {
		return 0, err
	}
	v := binary.LittleEndian.Uint64(r.b[r.p : r.p+8])
	r.p += 8
	return v, nil
}

func (r *policyReader) skip(n int) error {
	if err := r.need(n); err != nil {
		return err
	}
	r.p += n
	return nil
}

func (r *policyReader) name(ln uint32) (string, error) {
	if ln == 0 || ln > policyMaxName {
		return "", fmt.Errorf("%s: bad name len %d at 0x%x", r.tag, ln, r.p)
	}
	if err := r.need(int(ln)); err != nil {
		return "", err
	}
	raw := r.b[r.p : r.p+int(ln)]
	r.p += int(ln)
	for i, ch := range raw {
		if ch < 0x21 || ch > 0x7E {
			return "", fmt.Errorf("%s: invalid char 0x%x in name at 0x%x", r.tag, ch, r.p-int(ln)+i)
		}
	}
	return string(raw), nil
}

func readPolicyEbitmap(r *policyReader) (start int, end int, bits []int, err error) {
	start = r.p
	mapunit, err := r.u32()
	if err != nil {
		return 0, 0, nil, err
	}
	highbit, err := r.u32()
	if err != nil {
		return 0, 0, nil, err
	}
	_ = highbit
	count, err := r.u32()
	if err != nil {
		return 0, 0, nil, err
	}
	if mapunit != 64 {
		return 0, 0, nil, fmt.Errorf("%s: ebitmap mapunit %d at 0x%x", r.tag, mapunit, start)
	}
	if count > (1 << 21) {
		return 0, 0, nil, fmt.Errorf("%s: ebitmap count %d at 0x%x", r.tag, count, start)
	}
	for i := uint32(0); i < count; i++ {
		sb, err := r.u32()
		if err != nil {
			return 0, 0, nil, err
		}
		mp, err := r.u64()
		if err != nil {
			return 0, 0, nil, err
		}
		if sb&63 != 0 {
			return 0, 0, nil, fmt.Errorf("%s: ebitmap unaligned startbit %d", r.tag, sb)
		}
		for bit := 0; bit < 64; bit++ {
			if (mp & (uint64(1) << bit)) != 0 {
				bits = append(bits, int(sb)+bit)
			}
		}
	}
	sort.Ints(bits)
	return start, r.p, bits, nil
}

func writePolicyEbitmap(bits []int) ([]byte, error) {
	uniqMap := make(map[int]struct{}, len(bits))
	for _, b := range bits {
		if b < 0 {
			return nil, fmt.Errorf("negative permissive bit %d", b)
		}
		uniqMap[b] = struct{}{}
	}
	if len(uniqMap) == 0 {
		var buf [12]byte
		binary.LittleEndian.PutUint32(buf[0:4], 64)
		binary.LittleEndian.PutUint32(buf[4:8], 0)
		binary.LittleEndian.PutUint32(buf[8:12], 0)
		return buf[:], nil
	}

	sortedBits := make([]int, 0, len(uniqMap))
	for b := range uniqMap {
		sortedBits = append(sortedBits, b)
	}
	sort.Ints(sortedBits)

	maxBit := sortedBits[len(sortedBits)-1]
	highbit := uint32(((maxBit + 1 + 63) / 64) * 64)

	blocksMap := make(map[uint32]uint64)
	var blockKeys []uint32
	for _, b := range sortedBits {
		sb := uint32((b / 64) * 64)
		if _, exists := blocksMap[sb]; !exists {
			blockKeys = append(blockKeys, sb)
		}
		blocksMap[sb] |= uint64(1) << uint(b%64)
	}
	sort.Slice(blockKeys, func(i, j int) bool { return blockKeys[i] < blockKeys[j] })

	var out bytes.Buffer
	var hdr [12]byte
	binary.LittleEndian.PutUint32(hdr[0:4], 64)
	binary.LittleEndian.PutUint32(hdr[4:8], highbit)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(blockKeys)))
	out.Write(hdr[:])

	var entry [12]byte
	for _, sb := range blockKeys {
		if sb > highbit-64 {
			return nil, fmt.Errorf("startbit %d exceeds highbit %d", sb, highbit)
		}
		binary.LittleEndian.PutUint32(entry[0:4], sb)
		binary.LittleEndian.PutUint64(entry[4:12], blocksMap[sb])
		out.Write(entry[:])
	}
	return out.Bytes(), nil
}

func readPolicyCons(r *policyReader, ncons uint32, allowXTarget bool, ver uint32) error {
	for c := uint32(0); c < ncons; c++ {
		if _, err := r.u32(); err != nil {
			return err
		}
		nexpr, err := r.u32()
		if err != nil {
			return err
		}
		if nexpr == 0 || nexpr > 4096 {
			return fmt.Errorf("%s: nexpr %d at 0x%x", r.tag, nexpr, r.p)
		}
		depth := -1
		for e := uint32(0); e < nexpr; e++ {
			et, err := r.u32()
			if err != nil {
				return err
			}
			attr, err := r.u32()
			if err != nil {
				return err
			}
			if _, err := r.u32(); err != nil {
				return err
			}
			switch et {
			case cexprNot:
				if depth < 0 {
					return fmt.Errorf("%s: NOT at depth %d", r.tag, depth)
				}
			case cexprAnd, cexprOr:
				if depth < 1 {
					return fmt.Errorf("%s: AND/OR at depth %d", r.tag, depth)
				}
				depth--
			case cexprAttr:
				depth++
			case cexprNames:
				if !allowXTarget && (attr&cexprXTarget) != 0 {
					return fmt.Errorf("%s: XTARGET in av constraint", r.tag)
				}
				depth++
				if _, _, _, err := readPolicyEbitmap(r); err != nil {
					return err
				}
				if ver >= 29 {
					if _, _, _, err := readPolicyEbitmap(r); err != nil {
						return err
					}
					if _, _, _, err := readPolicyEbitmap(r); err != nil {
						return err
					}
					if _, err := r.u32(); err != nil {
						return err
					}
				}
			default:
				return fmt.Errorf("%s: expr_type %d at 0x%x", r.tag, et, r.p)
			}
			if depth >= cexprMaxDepth {
				return fmt.Errorf("%s: depth overflow", r.tag)
			}
		}
		if depth != 0 {
			return fmt.Errorf("%s: depth %d != 0 at 0x%x", r.tag, depth, r.p)
		}
	}
	return nil
}

func readPolicyPerm(r *policyReader) error {
	ln, err := r.u32()
	if err != nil {
		return err
	}
	if _, err := r.u32(); err != nil {
		return err
	}
	_, err = r.name(ln)
	return err
}

func readPolicyCommon(r *policyReader) error {
	ln, err := r.u32()
	if err != nil {
		return err
	}
	if _, err := r.u32(); err != nil {
		return err
	}
	if _, err := r.u32(); err != nil {
		return err
	}
	nel, err := r.u32()
	if err != nil {
		return err
	}
	if nel > 4096 {
		return fmt.Errorf("%s: common nel %d", r.tag, nel)
	}
	if _, err := r.name(ln); err != nil {
		return err
	}
	for i := uint32(0); i < nel; i++ {
		if err := readPolicyPerm(r); err != nil {
			return err
		}
	}
	return nil
}

func readPolicyClass(r *policyReader, ver uint32) error {
	ln, err := r.u32()
	if err != nil {
		return err
	}
	ln2, err := r.u32()
	if err != nil {
		return err
	}
	if _, err := r.u32(); err != nil {
		return err
	}
	if _, err := r.u32(); err != nil {
		return err
	}
	nel, err := r.u32()
	if err != nil {
		return err
	}
	ncons, err := r.u32()
	if err != nil {
		return err
	}
	if nel > 8192 || ncons > 8192 {
		return fmt.Errorf("%s: class nel/ncons %d/%d", r.tag, nel, ncons)
	}
	if _, err := r.name(ln); err != nil {
		return err
	}
	if ln2 != 0 {
		if _, err := r.name(ln2); err != nil {
			return err
		}
	}
	for i := uint32(0); i < nel; i++ {
		if err := readPolicyPerm(r); err != nil {
			return err
		}
	}
	if err := readPolicyCons(r, ncons, false, ver); err != nil {
		return err
	}
	if ver >= 19 {
		nxt, err := r.u32()
		if err != nil {
			return err
		}
		if nxt > 8192 {
			return fmt.Errorf("%s: validatetrans ncons %d", r.tag, nxt)
		}
		if err := readPolicyCons(r, nxt, true, ver); err != nil {
			return err
		}
	}
	if ver >= 27 {
		if err := r.skip(12); err != nil {
			return err
		}
	}
	if ver >= 28 {
		if err := r.skip(4); err != nil {
			return err
		}
	}
	return nil
}

func readPolicyRole(r *policyReader, ver uint32) error {
	ln, err := r.u32()
	if err != nil {
		return err
	}
	if _, err := r.u32(); err != nil {
		return err
	}
	if ver >= 24 {
		if _, err := r.u32(); err != nil {
			return err
		}
	}
	if _, err := r.name(ln); err != nil {
		return err
	}
	if _, _, _, err := readPolicyEbitmap(r); err != nil {
		return err
	}
	if _, _, _, err := readPolicyEbitmap(r); err != nil {
		return err
	}
	return nil
}

func readPolicyType(r *policyReader) (policyTypeEntry, error) {
	ln, err := r.u32()
	if err != nil {
		return policyTypeEntry{}, err
	}
	val, err := r.u32()
	if err != nil {
		return policyTypeEntry{}, err
	}
	prop, err := r.u32()
	if err != nil {
		return policyTypeEntry{}, err
	}
	bounds, err := r.u32()
	if err != nil {
		return policyTypeEntry{}, err
	}
	name, err := r.name(ln)
	if err != nil {
		return policyTypeEntry{}, err
	}
	return policyTypeEntry{
		Name:   name,
		Value:  val,
		Prop:   prop,
		Bounds: bounds,
	}, nil
}

func parsePolicyBinary(buf []byte) (parsedPolicy, error) {
	r := &policyReader{b: buf, p: 0, tag: "hdr"}
	magic, err := r.u32()
	if err != nil {
		return parsedPolicy{}, err
	}
	slen, err := r.u32()
	if err != nil {
		return parsedPolicy{}, err
	}
	if magic != policyMagic {
		return parsedPolicy{}, fmt.Errorf("magic 0x%x != 0x%x", magic, policyMagic)
	}
	if slen != uint32(len(policyDBString)) {
		return parsedPolicy{}, fmt.Errorf("policy string len %d", slen)
	}
	if err := r.need(int(slen)); err != nil {
		return parsedPolicy{}, err
	}
	if string(r.b[r.p:r.p+int(slen)]) != policyDBString {
		return parsedPolicy{}, fmt.Errorf("invalid policy string %q", string(r.b[r.p:r.p+int(slen)]))
	}
	r.p += int(slen)

	ver, err := r.u32()
	if err != nil {
		return parsedPolicy{}, err
	}
	config, err := r.u32()
	if err != nil {
		return parsedPolicy{}, err
	}
	symNum, err := r.u32()
	if err != nil {
		return parsedPolicy{}, err
	}
	oconNum, err := r.u32()
	if err != nil {
		return parsedPolicy{}, err
	}
	if symNum != 8 || oconNum != 7 {
		return parsedPolicy{}, fmt.Errorf("sym_num/ocon_num %d/%d", symNum, oconNum)
	}
	if ver < 15 || ver > 33 {
		return parsedPolicy{}, fmt.Errorf("unsupported policyvers %d", ver)
	}

	if _, _, _, err := readPolicyEbitmap(r); err != nil {
		return parsedPolicy{}, err
	}
	pStart, pEnd, _, err := readPolicyEbitmap(r)
	if err != nil {
		return parsedPolicy{}, err
	}

	out := parsedPolicy{
		Version:   ver,
		Config:    config,
		PermStart: pStart,
		PermEnd:   pEnd,
	}

	for i := uint32(0); i < symNum; i++ {
		nprim, err := r.u32()
		if err != nil {
			return parsedPolicy{}, err
		}
		nel, err := r.u32()
		if err != nil {
			return parsedPolicy{}, err
		}
		if nel > 200000 {
			return parsedPolicy{}, fmt.Errorf("symtab %d nel %d at 0x%x", i, nel, r.p)
		}
		start := r.p
		switch i {
		case 0:
			for j := uint32(0); j < nel; j++ {
				if err := readPolicyCommon(r); err != nil {
					return parsedPolicy{}, err
				}
			}
		case 1:
			for j := uint32(0); j < nel; j++ {
				if err := readPolicyClass(r, ver); err != nil {
					return parsedPolicy{}, err
				}
			}
		case 2:
			for j := uint32(0); j < nel; j++ {
				if err := readPolicyRole(r, ver); err != nil {
					return parsedPolicy{}, err
				}
			}
		case 3:
			out.Types = make([]policyTypeEntry, 0, nel)
			for j := uint32(0); j < nel; j++ {
				t, err := readPolicyType(r)
				if err != nil {
					return parsedPolicy{}, err
				}
				if t.Prop > 3 {
					return parsedPolicy{}, fmt.Errorf("type %s bad prop %d", t.Name, t.Prop)
				}
				if (t.Prop&typeDatumPrimary) != 0 && (t.Value < 1 || t.Value > nprim) {
					return parsedPolicy{}, fmt.Errorf("type %s value %d out of 1..%d", t.Name, t.Value, nprim)
				}
				if t.Bounds > nprim {
					return parsedPolicy{}, fmt.Errorf("type %s bounds %d > nprim %d", t.Name, t.Bounds, nprim)
				}
				out.Types = append(out.Types, t)
			}
			out.TypeTableStart = start
			out.TypeTableEnd = r.p
			return out, nil
		}
	}

	return parsedPolicy{}, errors.New("type symbol table not found")
}

func patchPolicyBits(buf []byte, bits []int) ([]byte, error) {
	info, err := parsePolicyBinary(buf)
	if err != nil {
		return nil, err
	}
	encoded, err := writePolicyEbitmap(bits)
	if err != nil {
		return nil, err
	}

	patched := make([]byte, 0, len(buf)-info.PermEnd+info.PermStart+len(encoded))
	patched = append(patched, buf[:info.PermStart]...)
	patched = append(patched, encoded...)
	patched = append(patched, buf[info.PermEnd:]...)

	delta := len(encoded) - (info.PermEnd - info.PermStart)
	info2, err := parsePolicyBinary(patched)
	if err != nil {
		return nil, fmt.Errorf("post-patch parse failed: %w", err)
	}
	if len(info2.Types) != len(info.Types) {
		return nil, errors.New("post-patch type count mismatch")
	}
	for i := range info.Types {
		if info2.Types[i].Name != info.Types[i].Name || info2.Types[i].Value != info.Types[i].Value {
			return nil, fmt.Errorf("post-patch type[%d] mismatch", i)
		}
	}
	expTypeEnd := info.TypeTableEnd + delta
	if info2.TypeTableEnd != expTypeEnd {
		return nil, fmt.Errorf("post-patch type table end %d != %d", info2.TypeTableEnd, expTypeEnd)
	}
	if !bytes.Equal(patched[info2.TypeTableEnd:], buf[info.TypeTableEnd:]) {
		return nil, errors.New("post-patch tail not byte-identical")
	}
	return patched, nil
}

// PatchPolicyAllPrimary 将所有 prop == 1 的主类型值写入 permissive ebitmap，生成 blob.bin。
func PatchPolicyAllPrimary(buf []byte) ([]byte, error) {
	info, err := parsePolicyBinary(buf)
	if err != nil {
		return nil, err
	}
	var bits []int
	for _, t := range info.Types {
		if t.Prop == typeDatumPrimary {
			bits = append(bits, int(t.Value))
		}
	}
	return patchPolicyBits(buf, bits)
}
