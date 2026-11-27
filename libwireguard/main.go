//go:build openharmony

// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT

package main

/*
#include <errno.h>
*/
import "C"

import "unsafe"

func copyCString(dst *C.char, dstLen C.size_t, value string) C.int {
	if dst == nil || dstLen == 0 {
		return C.EINVAL
	}
	out := unsafe.Slice((*byte)(unsafe.Pointer(dst)), int(dstLen))
	if len(value) >= len(out) {
		copy(out[:len(out)-1], value)
		out[len(out)-1] = 0
		return C.ERANGE
	}
	n := copy(out, value)
	out[n] = 0
	return 0
}

func main() {}
