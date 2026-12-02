// Copyright (c) 2026 Ms. Computer. All rights reserved.
// SPDX-License-Identifier: LicenseRef-MsComputer-Miner

package qualification

// The v4 fill ("mcq-fill-v4"): 4 KiB (one page) blocks,
// each the mix of its lane predecessor and RefsV4 uniformly random earlier
// blocks, with one SHA-256 pass (the seed), an AES-256-CTR keystream and the
// leaf hash per block. Lanes, slices, the reference set and the Merkle tree
// are those of v2; only the block size, the fan-in and the PRG differ.
//
// For block (lane, column), column >= 1:
//
//	prev  = block(lane, column-1)
//	ref_r = RefIndexV4(prev, r), r = 0..RefsV4-1
//	X     = prev XOR ref_0 XOR ... XOR ref_{RefsV4-1}
//	seed  = SHA-256("mcq-fill-v4" || 0x00 || nonce || u32be(lane) || u32be(column) || X)
//	block = X XOR AES-256-CTR(key = seed, iv = 0^16)
//
// A lane's first block has X = 0^4096.

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"sync"
)

const (
	// BlockSizeV4 is one page.
	BlockSizeV4 = 4 << 10
	// RefsV4 is the number of uniformly random references per block.
	RefsV4 = 8
	// MaxFillBlocksV4 bounds a v4 fill: 2^23 blocks of 4 KiB is 32 GiB,
	// the same bytes as MaxFillBlocks of 16 KiB.
	MaxFillBlocksV4 = MaxFillBlocks * (BlockSize / BlockSizeV4)

	fillDomainV4 = "mcq-fill-v4"
	// fillChunkBlocksV4 blocks of a lane are allocated at once (64 MiB).
	fillChunkBlocksV4 = 16384
)

var blockBase64LengthV4 = base64.StdEncoding.EncodedLen(BlockSizeV4)

// RefIndexV4 is the global index of reference r of (lane, column),
// column >= 1, from prev bytes 8r..8r+7: J1 (u32be) picks the position
// uniformly, J2 (u32be) the lane. The reference set is v2's: earlier blocks
// of the same lane, or the completed slices of another lane (slice 0: the
// block's own lane).
func RefIndexV4(prev []byte, f Fill, lane, column, r int) int {
	j1 := uint64(binary.BigEndian.Uint32(prev[8*r:]))
	j2 := binary.BigEndian.Uint32(prev[8*r+4:])
	slice := column / f.BlocksPerSlice
	refLane := lane
	if slice > 0 {
		refLane = int(j2 % uint32(f.Lanes))
	}
	size := column
	if refLane != lane {
		size = slice * f.BlocksPerSlice
	}
	return f.Index(refLane, int((uint64(size)*j1)>>32))
}

// GV4 is the v4 block for mix x (prev XOR the references; nil for a lane's
// first block) at (lane, column).
func GV4(x, nonce []byte, lane, column int) []byte {
	out := make([]byte, BlockSizeV4)
	if x == nil {
		x = make([]byte, BlockSizeV4)
	}
	gIntoV4(out, x, nonce, lane, column)
	return out
}

func gIntoV4(out, x, nonce []byte, lane, column int) {
	h := sha256.New()
	h.Write([]byte(fillDomainV4))
	h.Write([]byte{0})
	h.Write(nonce)
	var position [8]byte
	binary.BigEndian.PutUint32(position[0:4], uint32(lane))
	binary.BigEndian.PutUint32(position[4:8], uint32(column))
	h.Write(position[:])
	h.Write(x)
	var seed [32]byte
	h.Sum(seed[:0])
	block, err := aes.NewCipher(seed[:])
	if err != nil {
		panic(err) // a 32-byte key is always valid
	}
	var iv [16]byte
	cipher.NewCTR(block, iv[:]).XORKeyStream(out, x)
}

// FilledV4 is a computed v4 fill with its Merkle tree, held between the
// rounds.
type FilledV4 struct {
	Fill   Fill
	lanes  [][][]byte
	levels [][][32]byte
}

func (f *FilledV4) laneBlock(lane, column int) []byte {
	offset := (column % fillChunkBlocksV4) * BlockSizeV4
	return f.lanes[lane][column/fillChunkBlocksV4][offset : offset+BlockSizeV4]
}

// Block is fill block index.
func (f *FilledV4) Block(index int) []byte {
	lane, column := f.Fill.Position(index)
	return f.laneBlock(lane, column)
}

// Root is the Merkle root.
func (f *FilledV4) Root() [32]byte { return f.levels[len(f.levels)-1][0] }

func (f *FilledV4) opened(index int) OpenedBlock {
	return OpenedBlock{Index: index, Block: encodeBlock(f.Block(index)), Path: MerklePath(f.levels, index)}
}

// Open builds the v4 opening of index: the block, and for every block but
// a lane's first its predecessor and its RefsV4 references, in order.
func (f *FilledV4) Open(index int) OpeningV4 {
	head := f.opened(index)
	opening := OpeningV4{Index: index, Block: head.Block, Path: head.Path}
	lane, column := f.Fill.Position(index)
	if column > 0 {
		prev := f.Block(index - 1)
		p := f.opened(index - 1)
		opening.Prev = &p
		opening.Refs = make([]OpenedBlock, RefsV4)
		for r := range RefsV4 {
			opening.Refs[r] = f.opened(RefIndexV4(prev, f.Fill, lane, column, r))
		}
	}
	return opening
}

// ComputeFillV4 fills lane-parallel with a barrier per slice; each leaf is
// hashed inline while its block is hot. It returns ctx's error as soon as a
// lane observes it.
func ComputeFillV4(ctx context.Context, nonce []byte, f Fill) (*FilledV4, error) {
	width := Slices * f.BlocksPerSlice
	filled := &FilledV4{Fill: f, lanes: make([][][]byte, f.Lanes)}
	for lane := range filled.lanes {
		filled.lanes[lane] = make([][]byte, (width+fillChunkBlocksV4-1)/fillChunkBlocksV4)
	}
	leaves := make([][32]byte, f.Blocks())
	for slice := range Slices {
		var wg sync.WaitGroup
		for lane := range f.Lanes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				x := make([]byte, BlockSizeV4)
				for column := slice * f.BlocksPerSlice; column < (slice+1)*f.BlocksPerSlice; column++ {
					if column%256 == 0 && ctx.Err() != nil {
						return
					}
					if column%fillChunkBlocksV4 == 0 {
						filled.lanes[lane][column/fillChunkBlocksV4] = make([]byte, min(fillChunkBlocksV4, width-column)*BlockSizeV4)
					}
					out := filled.laneBlock(lane, column)
					if column == 0 {
						clear(x)
					} else {
						prev := filled.laneBlock(lane, column-1)
						copy(x, prev)
						for r := range RefsV4 {
							ref := filled.Block(RefIndexV4(prev, f, lane, column, r))
							subtle.XORBytes(x, x, ref)
						}
					}
					gIntoV4(out, x, nonce, lane, column)
					leaves[f.Index(lane, column)] = LeafHash(out)
				}
			}()
		}
		wg.Wait()
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	filled.levels = MerkleLevels(leaves)
	return filled, nil
}

func decodeBlockV4(value string) ([]byte, error) {
	block, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil || len(block) != BlockSizeV4 || base64.StdEncoding.EncodeToString(block) != value {
		return nil, errors.New("block must be canonical base64 of 4 KiB")
	}
	return block, nil
}

// VerifyOpeningV4 checks one v4 opening under root: the Merkle paths of the
// block, its predecessor and its RefsV4 references, that every reference
// index is derived from the predecessor, and that the block is GV4 of their
// mix. Same codes, in the same order, as the Python verifier.
func VerifyOpeningV4(o OpeningV4, f Fill, nonce []byte, root [32]byte) error {
	n := f.Blocks()
	if o.Index < 0 || o.Index >= n {
		return reject(CodeUnrequested, "index outside the fill")
	}
	lane, column := f.Position(o.Index)
	block, err := decodeBlockV4(o.Block)
	if err != nil {
		return reject(CodeOpeningsInvalid, err.Error())
	}
	if !VerifyPath(o.Index, n, LeafHash(block), o.Path, root) {
		return reject(CodePathInvalid, "block path")
	}
	x := make([]byte, BlockSizeV4)
	if column == 0 {
		if o.Prev != nil || o.Refs != nil {
			return reject(CodeRefInvalid, "a lane's first block has no predecessor or references")
		}
	} else {
		if o.Prev == nil || len(o.Refs) != RefsV4 {
			return reject(CodeRefInvalid, "predecessor or references missing")
		}
		prev, err := decodeBlockV4(o.Prev.Block)
		if err != nil {
			return reject(CodeOpeningsInvalid, "block encoding")
		}
		refs := make([][]byte, RefsV4)
		for r, ref := range o.Refs {
			if refs[r], err = decodeBlockV4(ref.Block); err != nil {
				return reject(CodeOpeningsInvalid, "block encoding")
			}
		}
		if o.Prev.Index != o.Index-1 {
			return reject(CodeRefInvalid, "predecessor index")
		}
		for r, ref := range o.Refs {
			if ref.Index != RefIndexV4(prev, f, lane, column, r) {
				return reject(CodeRefInvalid, "reference index is not derived from the predecessor")
			}
		}
		if !VerifyPath(o.Prev.Index, n, LeafHash(prev), o.Prev.Path, root) {
			return reject(CodePathInvalid, "predecessor path")
		}
		copy(x, prev)
		for r, ref := range o.Refs {
			if !VerifyPath(ref.Index, n, LeafHash(refs[r]), ref.Path, root) {
				return reject(CodePathInvalid, "reference path")
			}
			subtle.XORBytes(x, x, refs[r])
		}
	}
	want := make([]byte, BlockSizeV4)
	gIntoV4(want, x, nonce, lane, column)
	if subtle.ConstantTimeCompare(want, block) != 1 {
		return reject(CodeBlockInvalid, "block is not G of its inputs")
	}
	return nil
}
