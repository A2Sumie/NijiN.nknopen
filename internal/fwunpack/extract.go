// SPDX-License-Identifier: Apache-2.0
// Clean-room local XOR table recovery from user-supplied legacy Nikon .bin
// firmware packages using constant-fill padding sector analysis.
package fwunpack

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const sectorSize = 256

// ExtractResult holds recovered XOR tables and validated input provenance.
type ExtractResult struct {
	Key         KeyTables
	Sources     []KeySourceEntry
	GeneratedAt string
	ImageCount  int
	ModuleCount int
}

type legacyImage struct {
	name string
	sha  string
	raw  []byte
	body []byte
	secs int
}

// ExtractKeyFromDir scans dir for legacy Nikon .bin files and recovers the
// shared (T1, T2, T3) 256-byte XOR tables, verifying every input image's
// module directory and both CRC-16 levels before returning.
func ExtractKeyFromDir(dir string) (ExtractResult, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ExtractResult{}, err
	}
	var paths []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(strings.ToLower(e.Name()), ".bin") {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	sort.Strings(paths)
	return ExtractKeyFromFiles(paths)
}

// ExtractKeyFromFiles recovers (T1, T2, T3) from the supplied .bin file paths.
func ExtractKeyFromFiles(paths []string) (ExtractResult, error) {
	var imgs []legacyImage
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if !IsLegacyNikonPackage(raw) {
			continue
		}
		body := raw[headerSize:]
		nSec := len(body) / sectorSize
		if nSec < 4 {
			continue
		}
		sum := sha256.Sum256(raw)
		imgs = append(imgs, legacyImage{
			name: filepath.Base(p),
			sha:  hex.EncodeToString(sum[:]),
			raw:  raw,
			body: body,
			secs: nSec,
		})
	}
	if len(imgs) == 0 {
		return ExtractResult{}, fmt.Errorf("%w: no legacy-scheme .bin files found", ErrNotLegacyPackage)
	}

	// Stage 1: Recover T1 ^ T1[0] from repeated constant-filled 256-byte sectors.
	var norm [256]byte
	haveNorm := false
	for _, im := range imgs {
		cand, ok := recoverNormalizedT1(im.body, im.secs)
		if !ok {
			continue
		}
		if !haveNorm {
			norm = cand
			haveNorm = true
		} else if cand != norm {
			return ExtractResult{}, fmt.Errorf("%w: input images disagree on T1 sector family", ErrBadContainer)
		}
	}
	if !haveNorm {
		return ExtractResult{}, fmt.Errorf("%w: no repeated padding sectors found to recover T1", ErrIncompleteCover)
	}

	// Stage 2: Resolve T1's global XOR offset using the plaintext directory in sector 0.
	t1, ok := solveT1Constant(imgs[0].body, norm)
	if !ok {
		return ExtractResult{}, fmt.Errorf("%w: failed to anchor T1 from module directory", ErrBadContainer)
	}

	// Stage 3: Gather (a, b) -> T2[a] ^ T3[b] ^ fill majority observations.
	obsVal, obsHave, coveredB := gatherPaddingObservations(imgs, t1)
	if coveredB < 256 {
		var missing []int
		for b := 0; b < 256; b++ {
			any := false
			for a := 0; a < 256; a++ {
				if obsHave[a][b] {
					any = true
					break
				}
			}
			if !any {
				missing = append(missing, b)
			}
		}
		return ExtractResult{}, fmt.Errorf("%w: covered %d/256 T3 blocks (%d missing, e.g. %v)", ErrIncompleteCover, coveredB, len(missing), missing[:minInt(len(missing), 12)])
	}

	// Stage 4: Bipartite majority propagation with gauge T2[0] = 0.
	t2, t3, ok := propagateT2T3(obsVal, obsHave)
	if !ok {
		return ExtractResult{}, fmt.Errorf("%w: bipartite table propagation incomplete", ErrIncompleteCover)
	}

	// Stage 5: Resolve per-block T3 constant using 0x00 / 0xFF byte dominance.
	refineT3Dominance(imgs, t1, t2, &t3)

	key := KeyTables{T1: t1, T2: t2, T3: t3}

	// Final gate: every input legacy image MUST decrypt cleanly with all module & package CRCs valid.
	totalMods := 0
	sources := make([]KeySourceEntry, 0, len(imgs))
	for _, im := range imgs {
		plain, err := DecryptLegacy(im.raw, key)
		if err != nil {
			return ExtractResult{}, fmt.Errorf("validation decrypt %s: %w", im.name, err)
		}
		mods, err := ParseAndValidateBody(plain[headerSize:])
		if err != nil {
			return ExtractResult{}, fmt.Errorf("validation CRC %s: %w", im.name, err)
		}
		totalMods += len(mods)
		sources = append(sources, KeySourceEntry{File: im.name, SHA256: im.sha})
	}

	return ExtractResult{
		Key:         key,
		Sources:     sources,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		ImageCount:  len(imgs),
		ModuleCount: totalMods,
	}, nil
}

func recoverNormalizedT1(body []byte, nSec int) ([256]byte, bool) {
	secCounts := make(map[[256]byte]int, 1024)
	var sec [256]byte
	for j := 0; j < nSec; j++ {
		copy(sec[:], body[j*sectorSize:(j+1)*sectorSize])
		secCounts[sec]++
	}
	normCounts := make(map[[256]byte]int)
	var bestNorm [256]byte
	bestVotes := 0
	for s, cnt := range secCounts {
		if cnt < 2 {
			continue
		}
		var n [256]byte
		s0 := s[0]
		for i := 0; i < 256; i++ {
			n[i] = s[i] ^ s0
		}
		normCounts[n]++
		if normCounts[n] > bestVotes {
			bestVotes = normCounts[n]
			bestNorm = n
		}
	}
	if bestVotes < 16 {
		return bestNorm, false
	}
	return bestNorm, true
}

func solveT1Constant(body []byte, norm [256]byte) ([256]byte, bool) {
	var bestT1 [256]byte
	bestScore := -1
	var head [256]byte

	for g := 0; g < 256; g++ {
		gb := byte(g)
		for i := dirOffsetInBody; i < 256; i++ {
			head[i] = body[i] ^ norm[i] ^ gb
		}
		count := binary.BigEndian.Uint32(head[dirOffsetInBody : dirOffsetInBody+4])
		dirSize := binary.BigEndian.Uint32(head[dirOffsetInBody+4 : dirOffsetInBody+8])
		if count == 0 || count > maxModuleCount || dirSize != uint32(48+32*count) {
			continue
		}
		if !allZero(head[dirOffsetInBody+8 : dirOffsetInBody+16]) {
			continue
		}

		// Score how many visible descriptors inside sector 0 (up to 6 entries)
		// parse cleanly with valid names, zero reserved fields, and chained extents.
		visible := int(count)
		if visible > 6 {
			visible = 6
		}
		score := 0
		expectOff := dirSize
		validAll := true
		for i := 0; i < visible; i++ {
			off := dirOffsetInBody + 16 + i*32
			if _, ok := parseModuleName(head[off : off+16]); !ok {
				validAll = false
				break
			}
			if !allZero(head[off+24 : off+32]) {
				validAll = false
				break
			}
			start := binary.BigEndian.Uint32(head[off+16 : off+20])
			length := binary.BigEndian.Uint32(head[off+20 : off+24])
			if start != expectOff || length < 2 || uint64(start)+uint64(length) > uint64(len(body)) {
				validAll = false
				break
			}
			expectOff = start + length
			score += 2
		}
		if !validAll {
			continue
		}
		if score > bestScore {
			bestScore = score
			for i := 0; i < 256; i++ {
				bestT1[i] = norm[i] ^ gb
			}
		}
	}
	return bestT1, bestScore >= 2
}

func gatherPaddingObservations(imgs []legacyImage, t1 [256]byte) ([256][256]byte, [256][256]bool, int) {
	// Cell votes: map key = (a<<16)|(b<<8)|v
	votes := make(map[uint32]uint32, 32768)
	for _, im := range imgs {
		for j := 1; j < im.secs; j++ {
			sec := im.body[j*sectorSize : (j+1)*sectorSize]
			v0 := sec[0] ^ t1[0]
			same := true
			for i := 1; i < sectorSize; i++ {
				if (sec[i] ^ t1[i]) != v0 {
					same = false
					break
				}
			}
			if !same {
				continue
			}
			a := uint32(j & 0xFF)
			b := uint32((j >> 8) & 0xFF)
			votes[(a<<16)|(b<<8)|uint32(v0)]++
		}
	}

	var obsVal [256][256]byte
	var obsHave [256][256]bool
	var obsBest [256][256]uint32
	for key, cnt := range votes {
		a := (key >> 16) & 0xFF
		b := (key >> 8) & 0xFF
		v := byte(key & 0xFF)
		if !obsHave[a][b] || cnt > obsBest[a][b] {
			obsHave[a][b] = true
			obsBest[a][b] = cnt
			obsVal[a][b] = v
		}
	}

	coveredB := 0
	for b := 0; b < 256; b++ {
		for a := 0; a < 256; a++ {
			if obsHave[a][b] {
				coveredB++
				break
			}
		}
	}
	return obsVal, obsHave, coveredB
}

func propagateT2T3(obsVal [256][256]byte, obsHave [256][256]bool) ([256]byte, [256]byte, bool) {
	var t2, t3 [256]byte
	var haveT2, haveT3 [256]bool
	haveT2[0] = true
	t2[0] = 0

	for iter := 0; iter < 64; iter++ {
		changed := false
		for b := 0; b < 256; b++ {
			var hist [256]int
			bestV := byte(0)
			bestC := 0
			for a := 0; a < 256; a++ {
				if obsHave[a][b] && haveT2[a] {
					cand := obsVal[a][b] ^ t2[a]
					hist[cand]++
					if hist[cand] > bestC {
						bestC = hist[cand]
						bestV = cand
					}
				}
			}
			if bestC > 0 && (!haveT3[b] || t3[b] != bestV) {
				haveT3[b] = true
				t3[b] = bestV
				changed = true
			}
		}
		for a := 0; a < 256; a++ {
			var hist [256]int
			bestV := byte(0)
			bestC := 0
			for b := 0; b < 256; b++ {
				if obsHave[a][b] && haveT3[b] {
					cand := obsVal[a][b] ^ t3[b]
					hist[cand]++
					if hist[cand] > bestC {
						bestC = hist[cand]
						bestV = cand
					}
				}
			}
			if bestC > 0 && (!haveT2[a] || t2[a] != bestV) {
				haveT2[a] = true
				t2[a] = bestV
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	for i := 0; i < 256; i++ {
		if !haveT2[i] || !haveT3[i] {
			return t2, t3, false
		}
	}
	return t2, t3, true
}

func refineT3Dominance(imgs []legacyImage, t1, t2 [256]byte, t3 *[256]byte) {
	for b := 0; b < 256; b++ {
		var hist [256]int64
		any := false
		for _, im := range imgs {
			for base := b * 256; base < im.secs; base += 1 << 16 {
				end := base + 256
				if end > im.secs {
					end = im.secs
				}
				for j := base; j < end; j++ {
					a := j & 0xFF
					t2a := t2[a]
					sec := im.body[j*sectorSize : (j+1)*sectorSize]
					for i := 0; i < sectorSize; i++ {
						hist[sec[i]^t1[i]^t2a]++
					}
					any = true
				}
			}
		}
		if !any {
			continue
		}
		bestC := byte(0)
		bestPair := int64(-1)
		for c := 0; c < 256; c++ {
			pair := hist[c] + hist[c^0xFF]
			if pair > bestPair {
				bestPair = pair
				bestC = byte(c)
			}
		}
		if hist[bestC] < hist[bestC^0xFF] {
			bestC ^= 0xFF
		}
		t3[b] = bestC
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
