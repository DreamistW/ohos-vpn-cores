// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT
export const generate: () => string;
export const start: (fd: number, privateKey: string, peerPublicKey: string, endpoint: string, allowedIPs: string, keepalive: number) => string;
export const status: () => string;
export const identity: () => string;
export const stop: () => string;
export const probe: (host: string, port: number, token: string) => Promise<string>;
