// Package apk reads what the panel needs from an Android APK (sha256,
// signing certificate from the v2/v3 signature, version and minimum SDK
// from the binary manifest) and stamps the panel's bootstrap data into the
// APK Signing Block.
//
// The stamp is an ID-value pair in the APK Signing Block, outside the data
// covered by the v2/v3 signatures (the signed digests cover the ZIP entries,
// the central directory and the end of central directory with its
// central-directory offset replaced by the offset of the signing block,
// which does not move). The APK stays valid and installable; Android ignores
// unknown pairs. The app reads the pair from its own APK
// (ApplicationInfo.sourceDir). Reference: source.android.com/docs/security/
// features/apksigning/v2 ("APK Signing Block").
package apk

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf16"
)

// Block IDs of the APK Signing Block.
const (
	idV2    = 0x7109871a
	idV3    = 0xf05368c0
	idV31   = 0x1b93ad61
	idPad   = 0x42726577 // verity padding
	IDStamp = 0x56534c44 // "VSLD": Vaslid panel bootstrap (this package)
)

var sigMagic = []byte("APK Sig Block 42")

// Info describes an APK.
type Info struct {
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	SignerSHA256 string `json:"signer_sha256"` // sha256 of the first signer's certificate (DER)
	Scheme       string `json:"scheme"`        // v3|v2
	Package      string `json:"package"`
	VersionCode  int64  `json:"version_code"`
	VersionName  string `json:"version_name"`
	MinSDK       int    `json:"min_sdk"`
}

// layout is where the parts of the ZIP are.
type layout struct {
	data      []byte
	eocd      int   // offset of the end of central directory
	cdOff     int64 // central directory offset
	blockOff  int64 // signing block start (-1: none)
	pairs     map[uint32][]byte
	pairOrder []uint32
}

func parseLayout(b []byte) (*layout, error) {
	// EOCD: last 22..65557 bytes
	eocd := -1
	for i := len(b) - 22; i >= 0 && i >= len(b)-22-65535; i-- {
		if binary.LittleEndian.Uint32(b[i:]) == 0x06054b50 {
			if int(binary.LittleEndian.Uint16(b[i+20:]))+i+22 == len(b) {
				eocd = i
				break
			}
		}
	}
	if eocd < 0 {
		return nil, errors.New("apk: not a ZIP file (no end of central directory)")
	}
	l := &layout{data: b, eocd: eocd, cdOff: int64(binary.LittleEndian.Uint32(b[eocd+16:])), blockOff: -1}
	if l.cdOff < 32 || l.cdOff > int64(eocd) {
		return nil, errors.New("apk: bad central directory offset")
	}
	if !bytes.Equal(b[l.cdOff-16:l.cdOff], sigMagic) {
		return l, nil // no signing block (v1 only or unsigned)
	}
	usize := binary.LittleEndian.Uint64(b[l.cdOff-24:])
	// the block is at least its own trailer (size + magic) and fits before
	// the central directory (unsigned compare: a huge value must not wrap)
	if usize < 24 || usize > uint64(l.cdOff-8) {
		return nil, errors.New("apk: corrupt APK Signing Block size")
	}
	size := int64(usize)
	start := l.cdOff - size - 8
	if binary.LittleEndian.Uint64(b[start:]) != usize {
		return nil, errors.New("apk: corrupt APK Signing Block")
	}
	l.blockOff = start
	l.pairs = map[uint32][]byte{}
	p := start + 8
	end := l.cdOff - 24
	for p < end {
		if p+12 > end {
			return nil, errors.New("apk: corrupt pair")
		}
		un := binary.LittleEndian.Uint64(b[p:])
		if un < 4 || un > uint64(end-p-8) {
			return nil, errors.New("apk: corrupt pair length")
		}
		n := int64(un)
		id := binary.LittleEndian.Uint32(b[p+8:])
		l.pairs[id] = b[p+12 : p+8+n]
		l.pairOrder = append(l.pairOrder, id)
		p += 8 + n
	}
	return l, nil
}

// lp reads a uint32 length-prefixed slice.
func lp(b []byte) (v, rest []byte, err error) {
	if len(b) < 4 {
		return nil, nil, errors.New("apk: short")
	}
	n := binary.LittleEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, errors.New("apk: length out of range")
	}
	return b[4 : 4+n], b[4+n:], nil
}

// firstSignerCert returns the first certificate of the first signer of a
// v2/v3 signature block value.
func firstSignerCert(block []byte) ([]byte, error) {
	signers, _, err := lp(block)
	if err != nil {
		return nil, err
	}
	signer, _, err := lp(signers)
	if err != nil {
		return nil, err
	}
	signed, _, err := lp(signer)
	if err != nil {
		return nil, err
	}
	_, rest, err := lp(signed) // digests
	if err != nil {
		return nil, err
	}
	certs, _, err := lp(rest)
	if err != nil {
		return nil, err
	}
	cert, _, err := lp(certs)
	if err != nil {
		return nil, err
	}
	return cert, nil
}

// Inspect reads an APK file.
func Inspect(path string) (*Info, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return InspectBytes(b)
}

// InspectBytes reads an APK from memory.
func InspectBytes(b []byte) (*Info, error) {
	l, err := parseLayout(b)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	info := &Info{SHA256: hex.EncodeToString(sum[:]), Size: int64(len(b))}
	if l.blockOff < 0 {
		return nil, errors.New("apk: no v2/v3 signature (APK Signature Scheme v2 or newer is required)")
	}
	for _, s := range []struct {
		id     uint32
		scheme string
	}{{idV3, "v3"}, {idV31, "v3"}, {idV2, "v2"}} {
		if v, ok := l.pairs[s.id]; ok {
			c, err := firstSignerCert(v)
			if err != nil {
				return nil, fmt.Errorf("apk: signature block: %w", err)
			}
			h := sha256.Sum256(c)
			info.SignerSHA256, info.Scheme = hex.EncodeToString(h[:]), s.scheme
			break
		}
	}
	if info.SignerSHA256 == "" {
		return nil, errors.New("apk: no v2/v3 signer found")
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, err
	}
	for _, f := range zr.File {
		if f.Name != "AndroidManifest.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		mb, err := io.ReadAll(io.LimitReader(rc, 8<<20))
		rc.Close()
		if err != nil {
			return nil, err
		}
		if err := parseManifest(mb, info); err != nil {
			return nil, err
		}
		return info, nil
	}
	return nil, errors.New("apk: AndroidManifest.xml missing")
}

// Stamp returns a copy of the APK with payload as the IDStamp pair of the
// signing block (replacing an earlier stamp). The verity padding pair is
// dropped (it only aligns the block for fs-verity; Android does not require
// it and the signatures do not cover it).
func Stamp(apkBytes, payload []byte) ([]byte, error) {
	l, err := parseLayout(apkBytes)
	if err != nil {
		return nil, err
	}
	if l.blockOff < 0 {
		return nil, errors.New("apk: no APK Signing Block to stamp")
	}
	if len(payload) > 64<<10 {
		return nil, errors.New("apk: stamp too large")
	}
	var pairs bytes.Buffer
	put := func(id uint32, v []byte) {
		binary.Write(&pairs, binary.LittleEndian, uint64(len(v)+4))
		binary.Write(&pairs, binary.LittleEndian, id)
		pairs.Write(v)
	}
	for _, id := range l.pairOrder {
		if id == IDStamp || id == idPad {
			continue
		}
		put(id, l.pairs[id])
	}
	put(IDStamp, payload)
	size := uint64(pairs.Len() + 8 + 16) // pairs + trailing size + magic
	var out bytes.Buffer
	out.Grow(len(apkBytes) + len(payload) + 64)
	out.Write(apkBytes[:l.blockOff])
	binary.Write(&out, binary.LittleEndian, size)
	out.Write(pairs.Bytes())
	binary.Write(&out, binary.LittleEndian, size)
	out.Write(sigMagic)
	newCD := int64(out.Len())
	out.Write(apkBytes[l.cdOff:l.eocd])
	eocd := append([]byte(nil), apkBytes[l.eocd:]...)
	if newCD > 0xffffffff {
		return nil, errors.New("apk: too large")
	}
	binary.LittleEndian.PutUint32(eocd[16:], uint32(newCD))
	out.Write(eocd)
	return out.Bytes(), nil
}

// ReadStamp returns the stamp payload of an APK (nil when none).
func ReadStamp(apkBytes []byte) ([]byte, error) {
	l, err := parseLayout(apkBytes)
	if err != nil {
		return nil, err
	}
	if l.blockOff < 0 {
		return nil, nil
	}
	return l.pairs[IDStamp], nil
}

// ---- binary XML (AndroidManifest.xml) ----

const (
	resStringPool  = 0x0001
	resXML         = 0x0003
	resXMLStartEl  = 0x0102
	resXMLResMap   = 0x0180
	attrVersionCod = 0x0101021b
	attrVersionNam = 0x0101021c
	attrMinSDK     = 0x0101020c
	typeString     = 0x03
	typeIntDec     = 0x10
	typeIntHex     = 0x11
)

func parseManifest(b []byte, info *Info) error {
	if len(b) < 8 || binary.LittleEndian.Uint16(b) != resXML {
		return errors.New("apk: manifest is not binary XML")
	}
	var strs []string
	var resMap []uint32
	off := int(binary.LittleEndian.Uint16(b[2:]))
	for off+8 <= len(b) {
		typ := binary.LittleEndian.Uint16(b[off:])
		hsz := int(binary.LittleEndian.Uint16(b[off+2:]))
		csz := int(binary.LittleEndian.Uint32(b[off+4:]))
		if csz < 8 || off+csz > len(b) {
			return errors.New("apk: corrupt manifest chunk")
		}
		c := b[off : off+csz]
		switch typ {
		case resStringPool:
			var err error
			if strs, err = stringPool(c); err != nil {
				return err
			}
		case resXMLResMap:
			for i := 8; i+4 <= len(c); i += 4 {
				resMap = append(resMap, binary.LittleEndian.Uint32(c[i:]))
			}
		case resXMLStartEl:
			if hsz < 16 || len(c) < hsz+20 {
				break
			}
			ext := c[hsz:]
			name := strAt(strs, int32(binary.LittleEndian.Uint32(ext[4:])))
			attrStart := int(binary.LittleEndian.Uint16(ext[8:]))
			attrSize := int(binary.LittleEndian.Uint16(ext[10:]))
			n := int(binary.LittleEndian.Uint16(ext[12:]))
			for i := 0; i < n; i++ {
				a := attrStart + i*attrSize
				if a+20 > len(ext) {
					break
				}
				nameIdx := int32(binary.LittleEndian.Uint32(ext[a+4:]))
				raw := int32(binary.LittleEndian.Uint32(ext[a+8:]))
				dtype := ext[a+15]
				data := binary.LittleEndian.Uint32(ext[a+16:])
				aname := strAt(strs, nameIdx)
				var rid uint32
				if nameIdx >= 0 && int(nameIdx) < len(resMap) {
					rid = resMap[nameIdx]
				}
				isInt := dtype == typeIntDec || dtype == typeIntHex
				switch {
				case name == "manifest" && aname == "package":
					info.Package = strAt(strs, raw)
					if info.Package == "" && dtype == typeString {
						info.Package = strAt(strs, int32(data))
					}
				case name == "manifest" && (rid == attrVersionCod || aname == "versionCode") && isInt:
					info.VersionCode = int64(data)
				case name == "manifest" && (rid == attrVersionNam || aname == "versionName"):
					info.VersionName = strAt(strs, raw)
					if info.VersionName == "" && dtype == typeString {
						info.VersionName = strAt(strs, int32(data))
					}
				case name == "uses-sdk" && (rid == attrMinSDK || aname == "minSdkVersion") && isInt:
					info.MinSDK = int(data)
				}
			}
		}
		off += csz
	}
	if info.Package == "" || info.VersionCode == 0 {
		return errors.New("apk: package or versionCode missing in the manifest")
	}
	return nil
}

func strAt(s []string, i int32) string {
	if i < 0 || int(i) >= len(s) {
		return ""
	}
	return s[i]
}

func stringPool(c []byte) ([]string, error) {
	if len(c) < 28 {
		return nil, errors.New("apk: short string pool")
	}
	count := int(binary.LittleEndian.Uint32(c[8:]))
	flags := binary.LittleEndian.Uint32(c[16:])
	strStart := int(binary.LittleEndian.Uint32(c[20:]))
	utf8 := flags&(1<<8) != 0
	hdr := int(binary.LittleEndian.Uint16(c[2:]))
	if count > 1<<20 || hdr+count*4 > len(c) {
		return nil, errors.New("apk: string pool too large")
	}
	out := make([]string, count)
	for i := 0; i < count; i++ {
		o := strStart + int(binary.LittleEndian.Uint32(c[hdr+i*4:]))
		if o >= len(c) {
			continue
		}
		if utf8 {
			// u16 length (chars), u8 length (bytes), each 1 or 2 bytes
			p := o
			if c[p]&0x80 != 0 {
				p++
			}
			p++
			if p >= len(c) {
				continue
			}
			n := int(c[p])
			if c[p]&0x80 != 0 {
				if p+1 >= len(c) {
					continue
				}
				n = int(c[p]&0x7f)<<8 | int(c[p+1])
				p++
			}
			p++
			if p+n <= len(c) {
				out[i] = string(c[p : p+n])
			}
		} else {
			if o+2 > len(c) {
				continue
			}
			n := int(binary.LittleEndian.Uint16(c[o:]))
			p := o + 2
			if n&0x8000 != 0 {
				if o+4 > len(c) {
					continue
				}
				n = (n&0x7fff)<<16 | int(binary.LittleEndian.Uint16(c[o+2:]))
				p = o + 4
			}
			if p+2*n > len(c) {
				continue
			}
			u := make([]uint16, n)
			for j := range u {
				u[j] = binary.LittleEndian.Uint16(c[p+2*j:])
			}
			out[i] = string(utf16.Decode(u))
		}
	}
	return out, nil
}
