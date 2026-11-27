// Copyright Epic Games, Inc. All Rights Reserved.
// SPDX-License-Identifier: GPL-2.0-only

#pragma once

#define PATH_WALK_STEPS 64
#define PATH_NAME_MAX 255
#define I_CTIME_QUERIED (1u << 31)

struct inode___ctime66
{
	struct timespec64 __i_ctime;
} __attribute__((preserve_access_index));

struct inode___ctime65
{
	struct timespec64 i_ctime;
} __attribute__((preserve_access_index));

static __always_inline __u64 InodeCtimeNs(struct inode *Inode)
{
	if (bpf_core_field_exists(Inode->i_ctime_sec))
	{
		return BPF_CORE_READ(Inode, i_ctime_sec) * 1000000000ULL +
			   (BPF_CORE_READ(Inode, i_ctime_nsec) & ~I_CTIME_QUERIED);
	}

	struct inode___ctime66 *Mid = (void *)Inode;
	if (bpf_core_field_exists(Mid->__i_ctime))
	{
		return BPF_CORE_READ(Mid, __i_ctime.tv_sec) * 1000000000ULL + BPF_CORE_READ(Mid, __i_ctime.tv_nsec);
	}

	struct inode___ctime65 *Old = (void *)Inode;
	return BPF_CORE_READ(Old, i_ctime.tv_sec) * 1000000000ULL + BPF_CORE_READ(Old, i_ctime.tv_nsec);
}

static __always_inline void EmitDenial(__u32 Kind, __u32 TargetTgid, __u32 TargetMapId, __u32 Mode,
									   __u64 TargetInode)
{
	struct DenialRecord *Denial = bpf_ringbuf_reserve(&DenialEvents, sizeof(*Denial), 0);
	if (!Denial)
	{
		return;
	}

	Denial->TimestampNs = bpf_ktime_get_ns();
	Denial->TargetPid = TargetTgid;
	Denial->SourcePid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	Denial->SourceTid = (__u32)bpf_get_current_pid_tgid();
	Denial->SourceUid = (__u32)bpf_get_current_uid_gid();
	Denial->Mode = Mode;
	__builtin_memset(Denial->SourceComm, 0, sizeof(Denial->SourceComm));
	bpf_get_current_comm(&Denial->SourceComm, sizeof(Denial->SourceComm));
	Denial->Type = Kind;
	Denial->TargetMapId = TargetMapId;
	Denial->TargetInode = TargetInode;

	bpf_ringbuf_submit(Denial, 0);
}

static __always_inline bool IsProtectedProcess(union ProcessSlot Process)
{
	__u64 *Cookie = bpf_map_lookup_elem(&ProtectedTgids, &Process.Tgid);

	return Cookie && (__u32)*Cookie == Process.Cookie;
}

static __always_inline bool HasProcess(struct ProcessSlots *Tag, union ProcessSlot Process)
{
	for (int Index = 0; Index < PROTECTION_MAX_PROTECTED; ++Index)
	{
		if (Tag->Slots[Index].Value == Process.Value)
		{
			return true;
		}
	}

	return false;
}

static __always_inline bool IsProtectedFile(struct ProcessSlots *FileTag,
											struct ProcessSlots *DenyTag,
											__u32 *TargetTgid)
{
	for (int Index = 0; Index < PROTECTION_MAX_PROTECTED; ++Index)
	{
		union ProcessSlot Process = FileTag->Slots[Index];
		if (IsProtectedProcess(Process) && HasProcess(DenyTag, Process))
		{
			*TargetTgid = Process.Tgid;
			return true;
		}
	}

	return false;
}

static __always_inline void AddFileTag(struct inode *Inode, union ProcessSlot Process)
{
	struct ProcessSlots *FileTag = bpf_inode_storage_get(&FileTags, Inode, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!FileTag)
	{
		return;
	}

	for (int Index = 0; Index < PROTECTION_MAX_PROTECTED; ++Index)
	{
		union ProcessSlot Slot = FileTag->Slots[Index];
		if (Slot.Value == Process.Value)
		{
			return;
		}

		if (IsProtectedProcess(Slot))
		{
			continue;
		}

		if (__sync_val_compare_and_swap(&FileTag->Slots[Index].Value, Slot.Value, Process.Value) ==
			Slot.Value)
		{
			return;
		}
	}
}

struct PathCursor
{
	struct dentry *Dentry;
	struct mount *Mnt;
	struct dentry *MntRoot;
	bool Done;
};

enum
{
	STEP_DONE,
	STEP_MOUNT,
	STEP_NAME,
};

static __always_inline int PathStep(struct PathCursor *Cursor, struct dentry **Left)
{
	struct dentry *Dentry = Cursor->Dentry;
	struct mount *Mnt = Cursor->Mnt;

	if (Cursor->Done)
	{
		return STEP_DONE;
	}

	if (Dentry == Cursor->MntRoot)
	{
		struct mount *Parent = BPF_CORE_READ(Mnt, mnt_parent);
		if (Parent == Mnt)
		{
			return STEP_DONE;
		}

		Cursor->Dentry = BPF_CORE_READ(Mnt, mnt_mountpoint);
		Cursor->Mnt = Parent;
		Cursor->MntRoot = BPF_CORE_READ(Parent, mnt.mnt_root);
		return STEP_MOUNT;
	}

	struct dentry *Parent = BPF_CORE_READ(Dentry, d_parent);
	Cursor->Done = (Parent == Dentry);
	Cursor->Dentry = Parent;
	*Left = Dentry;
	return STEP_NAME;
}

static __always_inline void StartPathWalk(struct PathCursor *Cursor, struct file *File)
{
	struct vfsmount *Vfsmount = BPF_CORE_READ(File, f_path.mnt);

	Cursor->Dentry = BPF_CORE_READ(File, f_path.dentry);
	Cursor->Mnt = (struct mount *)((char *)Vfsmount - bpf_core_field_offset(struct mount, mnt));
	Cursor->MntRoot = BPF_CORE_READ(Vfsmount, mnt_root);
	Cursor->Done = false;
}

struct PathWalk
{
	struct PathCursor Cursor;
	struct bpf_dynptr Ring;
	__u32 Length;
	__u32 Flags;
};

static int MeasureStep(__u32 Index, struct PathWalk *Walk)
{
	struct dentry *Dentry;
	int Step = PathStep(&Walk->Cursor, &Dentry);

	if (Step == STEP_DONE)
	{
		return 1;
	}

	if (Step == STEP_NAME)
	{
		__u32 NameLength = BPF_CORE_READ(Dentry, d_name.len);
		if (NameLength > PATH_NAME_MAX || Walk->Length + 1 + NameLength > PROTECTION_MAPPED_FILE_PATH_MAX)
		{
			return 1;
		}

		Walk->Length += 1 + NameLength;
	}

	return 0;
}

static int WriteStep(__u32 Index, struct PathWalk *Walk)
{
	char Component[1 + PATH_NAME_MAX + 1];
	struct dentry *Dentry;
	int Step = PathStep(&Walk->Cursor, &Dentry);

	if (Step == STEP_DONE)
	{
		Walk->Flags = 0;
		return 1;
	}

	if (Step == STEP_NAME)
	{
		const unsigned char *Name = BPF_CORE_READ(Dentry, d_name.name);

		Component[0] = '/';
		__u64 Size = bpf_probe_read_kernel_str(&Component[1], PATH_NAME_MAX + 1, Name);

		if (Size - 1 >= PATH_NAME_MAX + 1 || Walk->Length < Size ||
			bpf_dynptr_write(&Walk->Ring, sizeof(struct MappedFileRecord) + Walk->Length - Size, Component,
							 Size, 0))
		{
			return 1;
		}

		Walk->Length -= Size;
	}

	return 0;
}

static __always_inline bool ClaimMappedFile(struct MappedFileKey *Key, struct file *File)
{
	__u8 Seen = 1;

	Key->Tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);

	__u64 *Cookie = bpf_map_lookup_elem(&ProtectedTgids, &Key->Tgid);
	if (!Cookie)
	{
		return false;
	}

	struct inode *Inode = BPF_CORE_READ(File, f_inode);

	Key->Inode = BPF_CORE_READ(Inode, i_ino);
	Key->Cookie = *Cookie;
	Key->Device = BPF_CORE_READ(Inode, i_sb, s_dev);

	if (BPF_CORE_READ(File, f_mode) & FMODE_WRITE)
	{
		Key->Flags = PROTECTION_MAPPED_FILE_FLAG_WRITABLE;
	}
	else if ((BPF_CORE_READ(Inode, i_mode) & S_IFMT) == S_IFREG)
	{
		union ProcessSlot Process = {.Cookie = (__u32)Key->Cookie, .Tgid = Key->Tgid};

		AddFileTag(File->f_inode, Process);
	}

	return bpf_map_update_elem(&MappedFileSeen, Key, &Seen, BPF_NOEXIST) != -EEXIST;
}

static __always_inline void ReleaseMappedFile(struct PathWalk *Walk, const struct MappedFileKey *Key)
{
	bpf_map_delete_elem(&MappedFileSeen, Key);
	bpf_ringbuf_discard_dynptr(&Walk->Ring, 0);
}

static __always_inline __u32 MeasurePath(struct PathWalk *Walk, struct file *File)
{
	Walk->Flags = PROTECTION_MAPPED_FILE_FLAG_TRUNCATED;
	StartPathWalk(&Walk->Cursor, File);

	struct PathCursor Start = Walk->Cursor;
	bpf_loop(PATH_WALK_STEPS + 1, MeasureStep, Walk, 0);
	Walk->Cursor = Start;

	return Walk->Length;
}

static __always_inline bool WriteMappedFile(struct PathWalk *Walk, const struct MappedFileKey *Key,
											struct file *File, __u32 Length)
{
	bpf_loop(PATH_WALK_STEPS + 1, WriteStep, Walk, 0);

	struct MappedFileRecord *Record = bpf_dynptr_data(&Walk->Ring, 0, sizeof(*Record));
	if (!Record)
	{
		return false;
	}

	Record->Inode = Key->Inode;
	Record->CtimeNs = InodeCtimeNs(BPF_CORE_READ(File, f_inode));
	Record->Cookie = Key->Cookie;
	Record->Pid = Key->Tgid;
	Record->Device = Key->Device;
	Record->PathOffset = Walk->Length;
	Record->PathLength = Length - Walk->Length;
	Record->Flags = Walk->Flags | Key->Flags;

	bpf_ringbuf_submit_dynptr(&Walk->Ring, 0);

	return true;
}

static __always_inline void EmitMappedFile(struct file *File)
{
	struct MappedFileKey Key = {};
	if (!ClaimMappedFile(&Key, File))
	{
		return;
	}

	struct PathWalk Walk = {};
	__u32 Length = MeasurePath(&Walk, File);

	if (bpf_ringbuf_reserve_dynptr(&MappedFileEvents, sizeof(struct MappedFileRecord) + Length, 0,
								   &Walk.Ring))
	{
		__sync_fetch_and_add(&MappedFileDropCount, 1);
		ReleaseMappedFile(&Walk, &Key);
		return;
	}

	if (!WriteMappedFile(&Walk, &Key, File, Length))
	{
		ReleaseMappedFile(&Walk, &Key);
	}
}
