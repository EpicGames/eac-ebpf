// Copyright Epic Games, Inc. All Rights Reserved.
// SPDX-License-Identifier: GPL-2.0-only OR MIT

#pragma once

#define PROTECTION_MAX_PROTECTED 16
#define PROTECTION_MAP_COUNT 10
#define PROTECTION_RINGBUF_BYTES (64 * 1024)
#define PROTECTION_COMM_LEN 16
#define PROTECTION_EXEC_RINGBUF_BYTES (256 * 1024)
#define PROTECTION_EXEC_PATH_MAX 256
#define PROTECTION_MAPPED_FILE_RINGBUF_BYTES (256 * 1024)
#define PROTECTION_MAPPED_FILE_PATH_MAX 4096
#define PROTECTION_MAPPED_FILE_SEEN_ENTRIES 8192

enum
{
	PROTECTION_DENIAL_TYPE_GAME = 1,
	PROTECTION_DENIAL_TYPE_SERVICE,
	PROTECTION_DENIAL_TYPE_BPF_MAP,
	PROTECTION_DENIAL_TYPE_FILE,
};

struct DenialRecord
{
	unsigned long long TimestampNs;
	unsigned int TargetPid;
	unsigned int SourcePid;
	unsigned int SourceTid;
	unsigned int SourceUid;
	unsigned int Mode;
	char SourceComm[PROTECTION_COMM_LEN];
	unsigned int Type;
	unsigned int TargetMapId;
	unsigned long long TargetInode;
};

struct ExecRecord
{
	unsigned long long TimestampNs;
	unsigned int Pid;
	unsigned int Uid;
	char Comm[PROTECTION_COMM_LEN];
	char Filename[PROTECTION_EXEC_PATH_MAX];
};

#define PROTECTION_MAPPED_FILE_FLAG_TRUNCATED 0x1
#define PROTECTION_MAPPED_FILE_FLAG_WRITABLE 0x2

struct MappedFileRecord
{
	unsigned long long Inode;
	unsigned long long CtimeNs;
	unsigned long long Cookie;
	unsigned int Pid;
	unsigned int Device;
	unsigned int Flags;
	unsigned short PathOffset;
	unsigned short PathLength;
	char Path[];
};

union ProcessSlot
{
	struct
	{
		unsigned int Cookie;
		unsigned int Tgid;
	};

	unsigned long long Value;
};

struct ProcessSlots
{
	union ProcessSlot Slots[PROTECTION_MAX_PROTECTED];
};
