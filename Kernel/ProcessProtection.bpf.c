// Copyright Epic Games, Inc. All Rights Reserved.
// SPDX-License-Identifier: GPL-2.0-only

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#include "ProcessProtectionEvents.h"

#define EPERM 1
#define EEXIST 17
#define ETXTBSY 26
#define PROT_EXEC 0x4
#define VM_EXEC 0x00000004
#define FMODE_WRITE 0x2
#define O_TRUNC 01000
#define S_IFMT 00170000
#define S_IFREG 0100000

char LICENSE[] SEC("license") = "GPL v2";

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, PROTECTION_MAX_PROTECTED);
	__type(key, __u32);
	__type(value, __u64);
} ProtectedTgids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, PROTECTION_MAP_COUNT);
	__type(key, __u32);
	__type(value, __u8);
} ProtectedMapIds SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, PROTECTION_RINGBUF_BYTES);
} DenialEvents SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, PROTECTION_EXEC_RINGBUF_BYTES);
} ExecEvents SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, PROTECTION_MAPPED_FILE_RINGBUF_BYTES);
} MappedFileEvents SEC(".maps");

struct MappedFileKey
{
	__u64 Inode;
	__u64 Cookie;
	__u32 Tgid;
	__u32 Device;
	__u32 Flags;
	__u32 Reserved;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, PROTECTION_MAPPED_FILE_SEEN_ENTRIES);
	__type(key, struct MappedFileKey);
	__type(value, __u8);
} MappedFileSeen SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_INODE_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct ProcessSlots);
} FileTags SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_INODE_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct ProcessSlots);
} DenyTags SEC(".maps");

volatile const __u32 ServiceTgid = 0;

__u64 ExecDropCount;
__u64 MappedFileDropCount;

#include "ProcessProtectionHelpers.bpf.h"

SEC("lsm/ptrace_access_check")
int BPF_PROG(PtraceAccessCheck, struct task_struct *Child, unsigned int Mode, int Ret)
{
	if (Ret != 0)
	{
		return Ret;
	}

	__u32 TargetTgid = BPF_CORE_READ(Child, tgid);
	__u32 SourceTgid = (__u32)(bpf_get_current_pid_tgid() >> 32);

	if (TargetTgid == ServiceTgid)
	{
		EmitDenial(PROTECTION_DENIAL_TYPE_SERVICE, TargetTgid, 0, Mode, 0);
		return -EPERM;
	}

	if (!bpf_map_lookup_elem(&ProtectedTgids, &TargetTgid))
	{
		return 0;
	}

	if (SourceTgid == TargetTgid)
	{
		return 0;
	}

	if (SourceTgid == ServiceTgid)
	{
		return 0;
	}

	EmitDenial(PROTECTION_DENIAL_TYPE_GAME, TargetTgid, 0, Mode, 0);

	return -EPERM;
}

SEC("lsm/ptrace_traceme")
int BPF_PROG(PtraceTraceme, struct task_struct *Parent, int Ret)
{
	if (Ret != 0)
	{
		return Ret;
	}

	__u32 TargetTgid = (__u32)(bpf_get_current_pid_tgid() >> 32);

	if (TargetTgid == ServiceTgid)
	{
		EmitDenial(PROTECTION_DENIAL_TYPE_SERVICE, TargetTgid, 0, 0, 0);
		return -EPERM;
	}

	if (!bpf_map_lookup_elem(&ProtectedTgids, &TargetTgid))
	{
		return 0;
	}

	EmitDenial(PROTECTION_DENIAL_TYPE_GAME, TargetTgid, 0, 0, 0);

	return -EPERM;
}

SEC("lsm/bpf_map")
int BPF_PROG(BpfMap, struct bpf_map *Map, fmode_t Fmode, int Ret)
{
	if (Ret != 0)
	{
		return Ret;
	}

	__u32 MapId = BPF_CORE_READ(Map, id);

	if (!bpf_map_lookup_elem(&ProtectedMapIds, &MapId))
	{
		return 0;
	}

	__u32 SourceTgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	if (SourceTgid == ServiceTgid)
	{
		return 0;
	}

	EmitDenial(PROTECTION_DENIAL_TYPE_BPF_MAP, 0, MapId, (__u32)Fmode, 0);

	return -EPERM;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(SchedProcessExec, struct task_struct *Task, pid_t OldPid, struct linux_binprm *Bprm)
{
	struct ExecRecord *Record = bpf_ringbuf_reserve(&ExecEvents, sizeof(*Record), 0);
	if (!Record)
	{
		__sync_fetch_and_add(&ExecDropCount, 1);
		return 0;
	}

	Record->TimestampNs = bpf_ktime_get_ns();
	Record->Pid = BPF_CORE_READ(Task, tgid);
	Record->Uid = (__u32)bpf_get_current_uid_gid();
	__builtin_memset(Record->Comm, 0, sizeof(Record->Comm));
	bpf_get_current_comm(&Record->Comm, sizeof(Record->Comm));

	__builtin_memset(Record->Filename, 0, sizeof(Record->Filename));
	const char *Filename = BPF_CORE_READ(Bprm, filename);
	bpf_probe_read_kernel_str(Record->Filename, sizeof(Record->Filename), Filename);

	bpf_ringbuf_submit(Record, 0);

	return 0;
}

SEC("lsm/mmap_file")
int BPF_PROG(MmapFile, struct file *File, unsigned long ReqProt, unsigned long Prot, unsigned long Flags, int Ret)
{
	if (Ret != 0)
	{
		return Ret;
	}

	if (!File || (Prot & PROT_EXEC) == 0)
	{
		return 0;
	}

	EmitMappedFile(File);

	return 0;
}

SEC("lsm/file_mprotect")
int BPF_PROG(FileMprotect, struct vm_area_struct *Vma, unsigned long ReqProt, unsigned long Prot, int Ret)
{
	if (Ret != 0)
	{
		return Ret;
	}

	if ((Prot & PROT_EXEC) == 0)
	{
		return 0;
	}

	if (BPF_CORE_READ(Vma, vm_flags) & VM_EXEC)
	{
		return 0;
	}

	struct file *File = Vma->vm_file;
	if (!File)
	{
		return 0;
	}

	EmitMappedFile(File);

	return 0;
}

SEC("lsm/file_open")
int BPF_PROG(FileOpen, struct file *File, int Ret)
{
	if (Ret != 0)
	{
		return Ret;
	}

	if ((File->f_mode & FMODE_WRITE) == 0 && (File->f_flags & O_TRUNC) == 0)
	{
		return 0;
	}

	struct inode *Inode = File->f_inode;
	struct ProcessSlots *FileTag = bpf_inode_storage_get(&FileTags, Inode, 0, 0);
	if (!FileTag)
	{
		return 0;
	}

	struct ProcessSlots *DenyTag = bpf_inode_storage_get(&DenyTags, Inode, 0, 0);
	if (!DenyTag)
	{
		return 0;
	}

	__u32 TargetTgid = 0;
	if (!IsProtectedFile(FileTag, DenyTag, &TargetTgid))
	{
		return 0;
	}

	EmitDenial(PROTECTION_DENIAL_TYPE_FILE, TargetTgid, 0, File->f_flags, Inode->i_ino);

	return -ETXTBSY;
}
