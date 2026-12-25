// SPDX-License-Identifier: GPL-2.0
/*
 * Internal read-only UE4 memory inspection helper (built into the kernel).
 * Offsets are supplied by the privileged userspace client via KDX_SET_OFFSETS.
 *
 * This file is compiled unconditionally as obj-y; it has no Kconfig symbol
 * so it does not appear in /proc/config.gz.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/fs.h>
#include <linux/cred.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/delay.h>
#include <linux/random.h>
#include <linux/string.h>
#include <linux/ioctl.h>
#include <linux/mutex.h>
#include <linux/device.h>
#include <linux/miscdevice.h>
#include <linux/mmap_lock.h>
#include <linux/sched/signal.h>
#include <linux/dcache.h>
#include <linux/jiffies.h>
#include <linux/uidgid.h>
#include <linux/input.h>
#include <linux/input/mt.h>
#include <linux/bitops.h>
#include <linux/workqueue.h>
#include <linux/rculist.h>
#include <linux/elf.h>
#include <linux/pgtable.h>
#include <linux/kasan.h>

#include "kdx.h"

/* Runtime-configurable offsets (defaults match PUBGM 1.39.13 / 16220). */
static struct kdx_offsets kdx_ofs = {
	.r_guobjects = 0x17E8B480u,
	.r_gnames = 0x176E6650u,
	.fuobject_items = 0xC8u,
	.fuobject_num = 0x100u,
	.uobj_class_private = 0x10u,
	.uobj_fname_index = 0x18u,
	.fname_block_shift = 14u,
	.fname_entry_string = 0x0Cu,
	.world_persistent_level = 0xB8u,
	.world_gamestate = 0xAD8u,
	.level_aactors = 0xA0u,
	.level_aactors_num = 0xA8u,
	.actor_root_component = 0x260u,
	.scenecomp_world_transl = 0x200u,
	.pc_acknowledged_pawn = 0x660u,
	.pc_camera_manager = 0x680u,
	.pcm_pov_loc = 0x650u,
	.pcm_pov_rot = 0x668u,
	.pcm_pov_fov = 0x680u,
	.pcm_pov_aspect = 0x6A8u,
	.char_playername = 0xAF8u,
	.char_playerkey = 0xB18u,
	.char_teamid = 0xB78u,
	.char_bisai = 0xB94u,
	.char_health = 0x1060u,
	.char_bdead = 0x10E0u,
	.char_mesh = 0x658u,
	.mesh_bone_array = 0x858u,
	.mesh_bone_stride = 0x30u,
	.mesh_bone_trans = 0x10u,
	.mesh_component_to_world = 0x1F0u,
	.mesh_skeletal_mesh = 0x828u,
	.skeletal_raw_bone_info = 0x220u,
	.char_weapon_mgr = 0x3830u,
	.wm_current_weapon = 0x09B0u,
	.weapon_shoot_ent = 0x0C98u,
	.weapon_id_off = 0x0DE8u,
	.swe_bullet_speed = 0x15D4u,
};

#define R_GUOBJECTARRAY        ((u64)kdx_ofs.r_guobjects)
#define R_GNAMES               ((u64)kdx_ofs.r_gnames)
#define FUOBJECT_ITEMS_OFF     (kdx_ofs.fuobject_items)
#define FUOBJECT_NUM_OFF       (kdx_ofs.fuobject_num)
#define UOBJ_CLASS_PRIVATE     (kdx_ofs.uobj_class_private)
#define UOBJ_FNAME_INDEX       (kdx_ofs.uobj_fname_index)
#define FNAME_BLOCK_SHIFT      (kdx_ofs.fname_block_shift)
#define FNAME_ENTRY_STRING     (kdx_ofs.fname_entry_string)
#define WORLD_PERSISTENT_LEVEL (kdx_ofs.world_persistent_level)
#define WORLD_GAMESTATE        (kdx_ofs.world_gamestate)
#define LEVEL_AACTORS          (kdx_ofs.level_aactors)
#define LEVEL_AACTORS_NUM      (kdx_ofs.level_aactors_num)
#define ACTOR_ROOT_COMPONENT   (kdx_ofs.actor_root_component)
#define SCENECOMP_WORLD_TRANSL (kdx_ofs.scenecomp_world_transl)
#define PC_ACKNOWLEDGED_PAWN   (kdx_ofs.pc_acknowledged_pawn)
#define PC_CAMERA_MANAGER      (kdx_ofs.pc_camera_manager)
#define PCM_CACHE_POV_LOC      (kdx_ofs.pcm_pov_loc)
#define PCM_CACHE_POV_ROT      (kdx_ofs.pcm_pov_rot)
#define PCM_CACHE_POV_FOV      (kdx_ofs.pcm_pov_fov)
#define PCM_CACHE_POV_ASPECT   (kdx_ofs.pcm_pov_aspect)
#define CHAR_PLAYERNAME        (kdx_ofs.char_playername)
#define CHAR_PLAYERKEY         (kdx_ofs.char_playerkey)
#define CHAR_TEAMID            (kdx_ofs.char_teamid)
#define CHAR_BISAI             (kdx_ofs.char_bisai)
#define CHAR_HEALTH            (kdx_ofs.char_health)
#define CHAR_BDEAD             (kdx_ofs.char_bdead)
#define CHAR_MESH              (kdx_ofs.char_mesh)
#define MESH_BONE_ARRAY        (kdx_ofs.mesh_bone_array)
#define MESH_BONE_STRIDE       (kdx_ofs.mesh_bone_stride)
#define MESH_BONE_TRANS        (kdx_ofs.mesh_bone_trans)
#define MESH_COMPONENT_TO_WORLD (kdx_ofs.mesh_component_to_world)
#define MESH_SKELETAL_MESH     (kdx_ofs.mesh_skeletal_mesh)
#define SKELETAL_RAW_BONE_INFO (kdx_ofs.skeletal_raw_bone_info)
#define CHAR_WEAPON_MGR        (kdx_ofs.char_weapon_mgr)
#define WM_CURRENT_WEAPON      (kdx_ofs.wm_current_weapon)
#define WEAPON_SHOOT_ENT       (kdx_ofs.weapon_shoot_ent)
#define WEAPON_ID_OFF          (kdx_ofs.weapon_id_off)
#define SWE_BULLET_SPEED       (kdx_ofs.swe_bullet_speed)
#define FUOBJECT_ITEM_SIZE     0x18

#define KDX_BATCH      256
#define KDX_CCACHE_SZ  1024
#define KDX_MAX_ACTORS 8192
#define KDX_TARGET_COMM "com.tencent.tmg"
#define KDX_TARGET_COMM2 "MainThread-UE4"
#define KDX_NODE_NAME  "ashmem_buf"

struct kdx_item { __u64 obj; __u64 a; __u64 b; };

static DEFINE_MUTEX(kdx_lock);
static u32 kdx_pid;
static u64 kdx_base;
static u64 kdx_gnames;
static u64 kdx_world;
static u64 kdx_pl;
static u32 kdx_real_touch_count;
static u32 kdx_real_x;
static u32 kdx_real_y;
static bool kdx_real_touch;
static u64 kdx_gs;
static s32 kdx_lteam = -1;

struct kdx_ccent { u64 cls; char name[48]; };
static struct kdx_ccent kdx_ccache[KDX_CCACHE_SZ];
static unsigned long kdx_next_scan;


/* ------------------------------ primitives ------------------------------- */
static struct task_struct *kdx_get_task(u32 pid)
{
	struct task_struct *t;

	rcu_read_lock();
	t = pid_task(find_vpid(pid), PIDTYPE_PID);
	if (t)
		get_task_struct(t);
	rcu_read_unlock();
	return t;
}

static inline bool kdx_pte_attr_normal_ram(u64 val)
{
	u64 attr = val & (u64)PTE_ATTRINDX_MASK;

	/* Allow Normal / Normal-Tagged (MTE) DRAM; reject Device/MMIO & NC */
	return attr == (u64)PTE_ATTRINDX(MT_NORMAL) ||
	       attr == (u64)PTE_ATTRINDX(MT_NORMAL_TAGGED);
}

static inline bool kdx_phys_page_readable(phys_addr_t phys)
{
	unsigned long pfn = (unsigned long)(phys >> PAGE_SHIFT);

	return phys >= PHYS_OFFSET && pfn_valid(pfn) && pfn_is_map_memory(pfn);
}

/*
 * Lockless, zero-fault ARM64 page-table walk + linear-map DRAM copy.
 * Never acquires mmap_read_lock, never triggers handle_mm_fault() on
 * unmapped/demand-zero/PROT_NONE guard pages, and never mutates PTEs.
 */
static int kdx_read_page_phys(struct mm_struct *mm, unsigned long cur_va,
			      void *dst, size_t n_left, size_t *step_out)
{
	unsigned long flags;
	pgd_t *pgdp, pgd;
	p4d_t *p4dp, p4d;
	pud_t *pudp, pud;
	pmd_t *pmdp, pmd;
	pte_t *ptep, pte;
	phys_addr_t tbl_phys, pte_phys, pa;
	unsigned long pfn = 0;
	size_t off, step;
	void *kaddr;
	int rc = -EIO;

	rcu_read_lock();
	local_irq_save(flags);

	if (unlikely(!mm->pgd))
		goto out;

	pgdp = pgd_offset(mm, cur_va);
	pgd = READ_ONCE(*pgdp);
	if (pgd_none(pgd) || !pgd_present(pgd) || unlikely(pgd_leaf(pgd)) ||
	    unlikely(pgd_bad(pgd)))
		goto out;

	p4dp = p4d_offset_lockless(pgdp, pgd, cur_va);
	p4d = READ_ONCE(*p4dp);
	if (p4d_none(p4d) || !p4d_present(p4d) || unlikely(p4d_leaf(p4d)) ||
	    unlikely(p4d_bad(p4d)))
		goto out;

#if CONFIG_PGTABLE_LEVELS > 3
	tbl_phys = __p4d_to_phys(p4d);
	if (unlikely(!kdx_phys_page_readable(tbl_phys)))
		goto out;
	pudp = (pud_t *)kasan_reset_tag(
		phys_to_virt(tbl_phys + pud_index(cur_va) * sizeof(pud_t)));
	if (unlikely(!virt_addr_valid(pudp)))
		goto out;
#else
	pudp = pud_offset_lockless(p4dp, p4d, cur_va);
#endif
	pud = READ_ONCE(*pudp);
	if (pud_none(pud) || !pud_present(pud))
		goto out;
#if CONFIG_PGTABLE_LEVELS > 2
	if (unlikely(pud_leaf(pud))) {
		if (!pud_valid(pud) || (pud_val(pud) & PTE_PROT_NONE) ||
		    (!pud_user(pud) && !pud_user_exec(pud)) ||
		    !kdx_pte_attr_normal_ram(pud_val(pud)))
			goto out;
		pfn = pud_pfn(pud) + ((cur_va & ~PUD_MASK) >> PAGE_SHIFT);
		goto copy_phys;
	}
	if (unlikely(pud_bad(pud)))
		goto out;
	tbl_phys = pud_page_paddr(pud);
	if (unlikely(!kdx_phys_page_readable(tbl_phys)))
		goto out;
	pmdp = (pmd_t *)kasan_reset_tag(
		phys_to_virt(tbl_phys + pmd_index(cur_va) * sizeof(pmd_t)));
	if (unlikely(!virt_addr_valid(pmdp)))
		goto out;
#else
	if (unlikely(pud_leaf(pud) || pud_bad(pud)))
		goto out;
	pmdp = pmd_offset_lockless(pudp, pud, cur_va);
#endif
	pmd = READ_ONCE(*pmdp);
	if (pmd_none(pmd) || !pmd_present(pmd) ||
	    unlikely(pmd_present_invalid(pmd)))
		goto out;
	if (unlikely(pmd_leaf(pmd))) {
		if (!pmd_valid(pmd) || (pmd_val(pmd) & PTE_PROT_NONE) ||
		    (!pmd_user(pmd) && !pmd_user_exec(pmd)) ||
		    !kdx_pte_attr_normal_ram(pmd_val(pmd)))
			goto out;
		pfn = pmd_pfn(pmd) + ((cur_va & ~PMD_MASK) >> PAGE_SHIFT);
		goto copy_phys;
	}
	if (unlikely(pmd_bad(pmd)))
		goto out;

	tbl_phys = pmd_page_paddr(pmd);
	if (unlikely(!kdx_phys_page_readable(tbl_phys)))
		goto out;
	pte_phys = tbl_phys + pte_index(cur_va) * sizeof(pte_t);
	ptep = (pte_t *)kasan_reset_tag(phys_to_virt(pte_phys));
	if (unlikely(!virt_addr_valid(ptep)))
		goto out;
	pte = READ_ONCE(*ptep);
	if (pte_none(pte) || !pte_present(pte) || !pte_valid(pte) ||
	    (pte_val(pte) & PTE_PROT_NONE) ||
	    (!pte_user(pte) && !pte_user_exec(pte)) ||
	    ((pte_val(pte) & PTE_TYPE_MASK) != PTE_TYPE_PAGE) ||
	    !kdx_pte_attr_normal_ram(pte_val(pte)))
		goto out;
	pfn = pte_pfn(pte);

copy_phys:
	if (unlikely(pfn < PHYS_PFN_OFFSET || !pfn_valid(pfn) ||
		     !pfn_is_map_memory(pfn)))
		goto out;
	off = cur_va & ~PAGE_MASK;
	step = min_t(size_t, n_left, PAGE_SIZE - off);
	pa = ((phys_addr_t)pfn << PAGE_SHIFT) + off;
	kaddr = kasan_reset_tag(phys_to_virt(pa));
	if (unlikely(!virt_addr_valid(kaddr)))
		goto out;
	if (copy_from_kernel_nofault(dst, kaddr, step) == 0) {
		*step_out = step;
		rc = 0;
	}

out:
	local_irq_restore(flags);
	rcu_read_unlock();
	return rc;
}

static int kdx_r_mm(struct mm_struct *mm, u64 addr, void *buf, size_t n)
{
	unsigned long va;
	size_t done = 0;

	if (!mm || !addr)
		return -EIO;
	if (!n)
		return 0;

	va = (unsigned long)untagged_addr((unsigned long)addr);
	if (unlikely(!va || va >= mm->task_size || n > mm->task_size - va))
		return -EIO;

	while (done < n) {
		size_t step = 0;

		if (kdx_read_page_phys(mm, va + done, (u8 *)buf + done,
				       n - done, &step) || !step)
			return -EIO;
		done += step;
	}
	return 0;
}

static int kdx_r(struct task_struct *t, u64 addr, void *buf, size_t n)
{
	struct mm_struct *mm;
	int ret;

	if (!t || !addr)
		return -EIO;
	if (!n)
		return 0;
	mm = get_task_mm(t);
	if (!mm)
		return -EIO;
	ret = kdx_r_mm(mm, addr, buf, n);
	mmput(mm);
	return ret;
}

static int kdx_u64(struct task_struct *t, u64 addr, u64 *v)
{
	return kdx_r(t, addr, v, 8);
}

static int kdx_u32(struct task_struct *t, u64 addr, u32 *v)
{
	return kdx_r(t, addr, v, 4);
}

static int kdx_s32(struct task_struct *t, u64 addr, s32 *v)
{
	return kdx_r(t, addr, v, 4);
}

static int kdx_u8(struct task_struct *t, u64 addr, u8 *v)
{
	return kdx_r(t, addr, v, 1);
}

static int kdx_f32(struct task_struct *t, u64 addr, float *v)
{
	u32 bits;
	int r = kdx_r(t, addr, &bits, 4);

	if (!r)
		memcpy(v, &bits, 4);
	return r;
}

/* IEEE-754 bit comparisons keep floating-point instructions and compiler-rt
 * helpers out of arm64 kernel code compiled with -mgeneral-regs-only.
 * Positive finite floats have the same ordering as their unsigned bit values.
 */
static bool kdx_camera_valid_bits(const u32 loc[3], u32 fov)
{
	u32 x = loc[0] & 0x7fffffffU;
	u32 y = loc[1] & 0x7fffffffU;
	u32 z = loc[2] & 0x7fffffffU;

	return fov > 0x41200000U && fov < 0x432a0000U && /* 10 < fov < 170 */
	       x < 0x7f800000U && y < 0x7f800000U && z < 0x7f800000U &&
	       (x > 0x3f800000U || y > 0x3f800000U || z > 0x3f800000U);
}

static inline bool kdx_ptr(u64 v)
{
	return v >= 0x1000000000ULL && v < 0x800000000000ULL;
}

static bool kdx_icontains(const char *s, const char *needle);

/* ---------------------------- FName resolution --------------------------- */
static int kdx_fname(struct task_struct *t, u32 idx, char *out, int outsz)
{
	u32 blk = idx >> FNAME_BLOCK_SHIFT;
	u32 off = idx & ((1u << FNAME_BLOCK_SHIFT) - 1u);
	u64 chunk = 0, ent = 0;
	char tmp[64];
	int r;

	if (!kdx_ptr(kdx_gnames))
		return -EIO;
	r = kdx_u64(t, kdx_gnames + (u64)blk * 8, &chunk);
	if (r || !kdx_ptr(chunk))
		return -EIO;
	r = kdx_u64(t, chunk + (u64)off * 8, &ent);
	if (r || !kdx_ptr(ent))
		return -EIO;
	r = kdx_r(t, ent + FNAME_ENTRY_STRING, tmp, sizeof(tmp) - 1);
	if (r)
		return r;
	tmp[sizeof(tmp) - 1] = 0;
	strscpy(out, tmp, outsz);
	return 0;
}

static void kdx_ccache_clear(void)
{
	memset(kdx_ccache, 0, sizeof(kdx_ccache));
}

static int kdx_class_name(struct task_struct *t, u64 obj, char *out, int outsz)
{
	u64 cls = 0;
	u32 idx = 0, h;
	char tmp[48];
	int r;

	if (kdx_u64(t, obj + UOBJ_CLASS_PRIVATE, &cls) || !kdx_ptr(cls))
		return -EIO;
	h = (u32)(((cls >> 4) ^ (cls >> 13)) & (KDX_CCACHE_SZ - 1));
	if (kdx_ccache[h].cls == cls && kdx_ccache[h].name[0]) {
		strscpy(out, kdx_ccache[h].name, outsz);
		return 0;
	}
	if (kdx_u32(t, cls + UOBJ_FNAME_INDEX, &idx))
		return -EIO;
	r = kdx_fname(t, idx, tmp, sizeof(tmp));
	if (r)
		return r;
	kdx_ccache[h].cls = cls;
	strscpy(kdx_ccache[h].name, tmp, sizeof(kdx_ccache[h].name));
	strscpy(out, tmp, outsz);
	return 0;
}

/* UTF-16LE FString -> UTF-8 (BMP only; unpaired surrogates -> '?') */
static void kdx_fstring(struct task_struct *t, u64 fstr, char *out, int outsz)
{
	u64 p = 0;
	s32 num = 0;
	u32 unum = 0;
	u16 w[32];
	int n, i, o = 0;

	if (outsz <= 0)
		return;
	out[0] = 0;
	if (kdx_u64(t, fstr, &p) || kdx_u32(t, fstr + 8, &unum))
		return;
	num = (s32)unum;
	if (!kdx_ptr(p) || num <= 0)
		return;
	n = num - 1;
	if (n > 30)
		n = 30;
	if (n > (int)(sizeof(w) / sizeof(w[0])))
		n = sizeof(w) / sizeof(w[0]);
	if (kdx_r(t, p, w, (size_t)n * 2))
		return;
	for (i = 0; i < n && o < outsz - 4; i++) {
		u16 c = w[i];

		if (c == 0)
			break;
		if (c < 0x80) {
			out[o++] = (char)c;
		} else if (c < 0x800) {
			out[o++] = (char)(0xC0 | (c >> 6));
			out[o++] = (char)(0x80 | (c & 0x3F));
		} else if (c >= 0xD800 && c <= 0xDFFF) {
			out[o++] = '?';
		} else {
			out[o++] = (char)(0xE0 | (c >> 12));
			out[o++] = (char)(0x80 | ((c >> 6) & 0x3F));
			out[o++] = (char)(0x80 | (c & 0x3F));
		}
	}
	out[o] = 0;
}

static bool kdx_is_player_pawn(const char *cn)
{
	if (!cn || !cn[0])
		return false;
	return strstr(cn, "PlayerPawn") || strstr(cn, "PlayerCharacter") ||
	       strstr(cn, "STExtraPlayerCharacter") ||
	       strstr(cn, "STExtraBaseCharacter");
}

static bool kdx_is_player_controller(const char *cn)
{
	/* BP_PlayerController_CG039_C, STExtraPlayerController, ... */
	return cn && strstr(cn, "PlayerController") && !strstr(cn, "Lobby");
}

/* --------------------------- discovery / polling ------------------------- */
static void kdx_find_controller(struct task_struct *t, u64 actors, u32 an,
			       u64 *ctrl, u64 *pawn, u64 *pcm)
{
	u32 k;
	char cn[48];

	*ctrl = *pawn = *pcm = 0;
	if (!kdx_ptr(actors) || !an || an > KDX_MAX_ACTORS)
		return;
	for (k = 0; k < an; k++) {
		u64 a = 0, c = 0, p = 0;

		if (kdx_u64(t, actors + (u64)k * 8, &a) || !kdx_ptr(a))
			continue;
		if (kdx_class_name(t, a, cn, sizeof(cn)))
			continue;
		if (!kdx_is_player_controller(cn))
			continue;
		if (kdx_u64(t, a + PC_CAMERA_MANAGER, &c) || !kdx_ptr(c))
			continue;
		kdx_u64(t, a + PC_ACKNOWLEDGED_PAWN, &p);
		*ctrl = a;
		*pawn = p;
		*pcm = c;
		if (kdx_ptr(p))
			break;
	}
}

static bool kdx_check_gnames_ptr(struct task_struct *t, u64 gnames)
{
	u64 c0 = 0, e0 = 0, e1 = 0;
	char n0[8] = {0}, n1[16] = {0};

	if (!kdx_ptr(gnames) || (gnames & 7))
		return false;
	if (kdx_u64(t, gnames, &c0) || !kdx_ptr(c0))
		return false;
	if (kdx_u64(t, c0, &e0) || !kdx_ptr(e0))
		return false;
	if (kdx_u64(t, c0 + 8, &e1) || !kdx_ptr(e1))
		return false;
	if (kdx_r(t, e0 + FNAME_ENTRY_STRING, n0, 5) ||
	    kdx_r(t, e1 + FNAME_ENTRY_STRING, n1, 13))
		return false;
	return memcmp(n0, "None\0", 5) == 0 &&
	       memcmp(n1, "ByteProperty\0", 13) == 0;
}

static bool kdx_check_guobj_ptr(struct task_struct *t, u64 gu)
{
	u64 items = 0;
	u32 n = 0, slot;

	if (!kdx_ptr(gu) || !kdx_ptr(kdx_gnames))
		return false;
	if (kdx_u64(t, gu + FUOBJECT_ITEMS_OFF, &items) || !kdx_ptr(items) ||
	    (items & 7))
		return false;
	if (kdx_u32(t, gu + FUOBJECT_NUM_OFF, &n) || n < 10000u || n > 2000000u)
		return false;
	for (slot = 0; slot < 6; slot++) {
		u64 obj = 0;
		char cn[48];

		if (kdx_u64(t, items + (u64)slot * FUOBJECT_ITEM_SIZE, &obj) ||
		    !kdx_ptr(obj))
			continue;
		if (!kdx_class_name(t, obj, cn, sizeof(cn)) &&
		    (strcmp(cn, "Package") == 0 || strcmp(cn, "Class") == 0 ||
		     strcmp(cn, "ScriptStruct") == 0 || strcmp(cn, "Function") == 0))
			return true;
	}
	return false;
}

/* Structural auto-calibration across writable ELF .bss segments in case a game
 * update shifts R_GNAMES / R_GUOBJECTARRAY RVAs. Keeps existing offsets when
 * valid (0ms fast-path). */
static void kdx_autocalibrate_globals(struct task_struct *t, u64 base,
				      bool need_gn, bool need_gu)
{
	Elf64_Ehdr eh;
	Elf64_Phdr *phs;
	u8 *pg;
	u16 nph, k;

	if (!kdx_ptr(base) || (!need_gn && !need_gu))
		return;
	if (kdx_r(t, base, &eh, sizeof(eh)))
		return;
	if (eh.e_ident[0] != 0x7f || eh.e_ident[1] != 'E' ||
	    eh.e_ident[2] != 'L' || eh.e_ident[3] != 'F' ||
	    eh.e_type != ET_DYN || eh.e_phnum == 0 || eh.e_phnum > 24)
		return;
#ifdef EM_AARCH64
	if (eh.e_machine != EM_AARCH64)
		return;
#endif
	nph = eh.e_phnum;
	phs = kcalloc(nph, sizeof(*phs), GFP_KERNEL);
	pg = kmalloc(PAGE_SIZE, GFP_KERNEL);
	if (!phs || !pg) {
		kfree(phs);
		kfree(pg);
		return;
	}
	if (kdx_r(t, base + eh.e_phoff, phs, nph * sizeof(*phs)))
		goto out;

	/* Pass 1: find GNames if invalid */
	for (k = 0; k < nph && need_gn; k++) {
		u64 bss_s, bss_e, off;
		u32 step = 0;

		if (phs[k].p_type != PT_LOAD || !(phs[k].p_flags & PF_W))
			continue;
		if (phs[k].p_memsz <= phs[k].p_filesz ||
		    (phs[k].p_memsz - phs[k].p_filesz) < 0x10000ULL)
			continue;
		bss_s = ALIGN(phs[k].p_vaddr + phs[k].p_filesz, 8);
		bss_e = phs[k].p_vaddr + phs[k].p_memsz;
		if (bss_e - bss_s > (32ULL << 20))
			bss_e = bss_s + (32ULL << 20);
		for (off = bss_s; off + 8 <= bss_e && need_gn; off += PAGE_SIZE) {
			u32 len = (u32)min_t(u64, PAGE_SIZE, bss_e - off);
			u32 i;

			if (kdx_r(t, base + off, pg, len))
				continue;
			for (i = 0; i + 8 <= len; i += 8) {
				u64 v;

				memcpy(&v, pg + i, 8);
				if (kdx_ptr(v) && !(v & 0xf) &&
				    kdx_check_gnames_ptr(t, v)) {
					kdx_ofs.r_gnames = (u32)(off + i);
					kdx_gnames = v;
					need_gn = false;
					break;
				}
			}
			if ((++step & 31u) == 0)
				cond_resched();
		}
	}

	/* Pass 2: find GUObjectArray if invalid (requires valid kdx_gnames) */
	if (need_gu && kdx_ptr(kdx_gnames)) {
		kdx_ccache_clear();
		for (k = 0; k < nph && need_gu; k++) {
			u64 bss_s, bss_e, off;
			u32 step = 0;

			if (phs[k].p_type != PT_LOAD || !(phs[k].p_flags & PF_W))
				continue;
			if (phs[k].p_memsz <= phs[k].p_filesz ||
			    (phs[k].p_memsz - phs[k].p_filesz) < 0x10000ULL)
				continue;
			bss_s = ALIGN(phs[k].p_vaddr + phs[k].p_filesz, 8);
			bss_e = phs[k].p_vaddr + phs[k].p_memsz;
			if (bss_e - bss_s > (32ULL << 20))
				bss_e = bss_s + (32ULL << 20);
			for (off = bss_s; off + 0x40 <= bss_e && need_gu;
			     off += (PAGE_SIZE - 0x40)) {
				u32 len = (u32)min_t(u64, PAGE_SIZE, bss_e - off);
				u32 i;

				if (kdx_r(t, base + off, pg, len))
					continue;
				for (i = 0x10u; i + 0x20u <= len; i += 8) {
					u64 v;
					u32 num_c, max_c, j, valid_objs = 0;
					u64 rva_items = off + i;

					if (rva_items < FUOBJECT_ITEMS_OFF)
						continue;
					memcpy(&v, pg + i, 8);
					if (!kdx_ptr(v) || (v & 7))
						continue;
					memcpy(&num_c, pg + i - 0x10u, 4);
					memcpy(&max_c, pg + i - 0x0cu, 4);
					if (num_c < 50000u || num_c > 2000000u ||
					    max_c < num_c || max_c > 4000000u)
						continue;
					for (j = 0; j < 4; j++) {
						u64 obj = 0;
						char cn[48];

						if (!kdx_u64(t, v + (u64)j * FUOBJECT_ITEM_SIZE, &obj) &&
						    kdx_ptr(obj) &&
						    !kdx_class_name(t, obj, cn, sizeof(cn)) &&
						    (strcmp(cn, "Package") == 0 ||
						     strcmp(cn, "Class") == 0))
							valid_objs++;
					}
					if (valid_objs >= 2) {
						u32 cand_rva = (u32)(rva_items - FUOBJECT_ITEMS_OFF);
						u32 post_num = 0;

						kdx_ofs.r_guobjects = cand_rva;
						if (kdx_u32(t, base + cand_rva + FUOBJECT_NUM_OFF, &post_num) ||
						    post_num < 10000u || post_num > 2000000u) {
							if (FUOBJECT_ITEMS_OFF >= 0x10u)
								kdx_ofs.fuobject_num = FUOBJECT_ITEMS_OFF - 0x10u;
						}
						need_gu = false;
						break;
					}
				}
				if ((++step & 31u) == 0)
					cond_resched();
			}
		}
	}
out:
	kfree(phs);
	kfree(pg);
}

static int kdx_discover(struct task_struct *t, u64 base, struct kdx_world *w)
{
	u64 gu;
	u64 items = 0, gnames = 0;
	u32 n = 0, i;
	struct kdx_item *batch;
	u64 world = 0, pl = 0, gs = 0, actors = 0;
	u32 an = 0;
	bool need_gn = false, need_gu = false;

	memset(w, 0, sizeof(*w));
	kdx_ccache_clear();

	if (kdx_u64(t, base + R_GNAMES, &gnames) ||
	    !kdx_check_gnames_ptr(t, gnames))
		need_gn = true;
	else
		kdx_gnames = gnames;

	if (need_gn || !kdx_check_guobj_ptr(t, base + R_GUOBJECTARRAY))
		need_gu = true;

	if (need_gn || need_gu)
		kdx_autocalibrate_globals(t, base, need_gn, need_gu);

	gu = base + R_GUOBJECTARRAY;
	if (kdx_u64(t, base + R_GNAMES, &gnames) || !kdx_ptr(gnames))
		return -EIO;
	kdx_gnames = gnames;
	kdx_ccache_clear();

	if (kdx_u64(t, gu + FUOBJECT_ITEMS_OFF, &items) || !kdx_ptr(items))
		return -EIO;
	if (kdx_u32(t, gu + FUOBJECT_NUM_OFF, &n) || !n || n > 2000000)
		return -EIO;

	batch = kmalloc_array(KDX_BATCH, sizeof(*batch), GFP_KERNEL);
	if (!batch)
		return -ENOMEM;

	for (i = 0; i < n && !world; ) {
		u32 cnt = min_t(u32, KDX_BATCH, n - i), j;
		char cn[48];

		if (kdx_r(t, items + (u64)i * FUOBJECT_ITEM_SIZE, batch,
			 cnt * sizeof(*batch)))
			break;
		for (j = 0; j < cnt; j++) {
			u64 o = batch[j].obj, p = 0, g = 0;

			if (!kdx_ptr(o))
				continue;
			if (kdx_class_name(t, o, cn, sizeof(cn)))
				continue;
			if (strcmp(cn, "World") != 0)
				continue;
			if (kdx_u64(t, o + WORLD_PERSISTENT_LEVEL, &p) ||
			    kdx_u64(t, o + WORLD_GAMESTATE, &g))
				continue;
			if (kdx_ptr(p) && kdx_ptr(g)) {
				world = o;
				pl = p;
				gs = g;
				break;
			}
		}
		i += cnt;
		cond_resched();
	}
	kfree(batch);
	if (!world)
		return -ENOENT;

	if (kdx_u64(t, pl + LEVEL_AACTORS, &actors) || !kdx_ptr(actors))
		an = 0;
	else
		kdx_u32(t, pl + LEVEL_AACTORS_NUM, &an);

	kdx_world = world;
	kdx_pl = pl;
	kdx_gs = gs;

	w->world = world;
	w->persistent_level = pl;
	w->gamestate = gs;
	w->num_actors = an;
	w->status = 0;

	{
		u64 ctrl = 0, pawn = 0, pcm = 0;
		s32 team = -1;

		kdx_find_controller(t, actors, an, &ctrl, &pawn, &pcm);
		if (kdx_ptr(pawn))
			kdx_s32(t, pawn + CHAR_TEAMID, &team);
		w->controller = ctrl;
		w->local_pawn = pawn;
		w->local_team = team;
		kdx_lteam = team;
	}
	return 0;
}

static u32 kdx_classify_weapon_kind(u32 wid, const char *wcn)
{
	u32 fam;

	if (wid >= 101000u && wid < 108000u) {
		if (wid == 103001u || wid == 103002u || wid == 103003u ||
		    wid == 103008u || wid == 103011u || wid == 103012u ||
		    wid == 103015u)
			return KDX_WPN_BOLT;
		fam = wid / 1000u;
		switch (fam) {
		case 101u: return KDX_WPN_AR;
		case 102u: return KDX_WPN_SMG;
		case 103u: return KDX_WPN_DMR;
		case 104u: return KDX_WPN_SHOTGUN;
		case 105u: return KDX_WPN_LMG;
		case 106u: return KDX_WPN_PISTOL;
		default: break;
		}
	}
	if (wcn && wcn[0]) {
		if (kdx_icontains(wcn, "ShotGun") || kdx_icontains(wcn, "Shotgun"))
			return KDX_WPN_SHOTGUN;
		if (kdx_icontains(wcn, "Sniper")) {
			if (kdx_icontains(wcn, "Kar98") || kdx_icontains(wcn, "M24") ||
			    kdx_icontains(wcn, "AWM") || kdx_icontains(wcn, "Mosin") ||
			    kdx_icontains(wcn, "Win94") || kdx_icontains(wcn, "AMR") ||
			    kdx_icontains(wcn, "DSR") || kdx_icontains(wcn, "Bolt"))
				return KDX_WPN_BOLT;
			return KDX_WPN_DMR;
		}
		if (kdx_icontains(wcn, "MachineGun") || kdx_icontains(wcn, "M249") ||
		    kdx_icontains(wcn, "DP28") || kdx_icontains(wcn, "MG3"))
			return KDX_WPN_LMG;
		if (kdx_icontains(wcn, "SubMachine") || kdx_icontains(wcn, "SMG") ||
		    kdx_icontains(wcn, "UZI") || kdx_icontains(wcn, "UMP") ||
		    kdx_icontains(wcn, "Vector") || kdx_icontains(wcn, "P90") ||
		    kdx_icontains(wcn, "Bizon"))
			return KDX_WPN_SMG;
		if (kdx_icontains(wcn, "Pistol"))
			return KDX_WPN_PISTOL;
		if (kdx_icontains(wcn, "Rifle"))
			return KDX_WPN_AR;
	}
	return KDX_WPN_NONE;
}

static void kdx_read_weapon(struct task_struct *t, u64 pawn, struct kdx_frame *fr)
{
	u64 wm = 0, curw = 0, swe = 0;
	u32 wid = 0, sp_bits = 0, kind = KDX_WPN_NONE;
	char wcn[48];

	fr->weapon_id = 0;
	fr->weapon_kind = KDX_WPN_NONE;
	fr->bullet_speed_bits = 0;
	wcn[0] = 0;

	if (!CHAR_WEAPON_MGR || !WM_CURRENT_WEAPON)
		return;
	if (kdx_u64(t, pawn + CHAR_WEAPON_MGR, &wm) || !kdx_ptr(wm))
		return;
	if (kdx_u64(t, wm + WM_CURRENT_WEAPON, &curw) || !kdx_ptr(curw)) {
		fr->weapon_kind = KDX_WPN_UNARMED;
		return;
	}
	if (WEAPON_ID_OFF)
		kdx_u32(t, curw + WEAPON_ID_OFF, &wid);
	if (WEAPON_SHOOT_ENT &&
	    !kdx_u64(t, curw + WEAPON_SHOOT_ENT, &swe) && kdx_ptr(swe)) {
		if (!wid)
			kdx_u32(t, swe + 0x150u, &wid);
		if (SWE_BULLET_SPEED &&
		    !kdx_u32(t, swe + SWE_BULLET_SPEED, &sp_bits)) {
			/* IEEE-754 positive finite bits: [15000.0f .. 150000.0f] cm/s */
			if (sp_bits >= 0x466A6000U && sp_bits <= 0x48127C00U)
				fr->bullet_speed_bits = sp_bits;
		}
	}
	kdx_class_name(t, curw, wcn, sizeof(wcn));
	kind = kdx_classify_weapon_kind(wid, wcn);
	if (kind == KDX_WPN_NONE && !kdx_ptr(swe))
		kind = KDX_WPN_UNARMED;
	fr->weapon_id = wid;
	fr->weapon_kind = kind;
}

static int kdx_fill_frame(struct task_struct *t, struct kdx_frame *fr)
{
	u64 actors = 0, ctrl = 0, pawn = 0, pcm = 0;
	u32 an = 0, k;
	char cn[48];

	if (!kdx_pl)
		return -ENOENT;
	if (kdx_u64(t, kdx_pl + LEVEL_AACTORS, &actors) || !kdx_ptr(actors))
		return -ENOENT;
	if (kdx_u32(t, kdx_pl + LEVEL_AACTORS_NUM, &an) || !an || an > KDX_MAX_ACTORS)
		return -ENOENT;

	kdx_find_controller(t, actors, an, &ctrl, &pawn, &pcm);
	if (kdx_ptr(pawn)) {
		s32 team = -1;

		if (!kdx_s32(t, pawn + CHAR_TEAMID, &team))
			kdx_lteam = team;
		/* Weapon state candidates (reference layout: firing +0x14f8, aiming +0x1e30). */
		kdx_u32(t, pawn + 0x14f8u, &fr->firing);
		kdx_u32(t, pawn + 0x1e30u, &fr->aiming);
		kdx_read_weapon(t, pawn, fr);
	} else {
		kdx_lteam = -1;
	}

	/* camera POV (verified live: FOV 80.0, rot yaw -90, loc behind pawn) */
	if (kdx_ptr(pcm)) {
		u32 loc[3] = {0}, rot[3] = {0}, fov = 0, aspect = 0;
		u32 ok = 0;

		if (!kdx_r(t, pcm + PCM_CACHE_POV_LOC, loc, sizeof(loc)) &&
		    !kdx_r(t, pcm + PCM_CACHE_POV_ROT, rot, sizeof(rot)) &&
		    !kdx_u32(t, pcm + PCM_CACHE_POV_FOV, &fov) &&
		    !kdx_u32(t, pcm + PCM_CACHE_POV_ASPECT, &aspect)) {
			memcpy(fr->cam.loc, loc, sizeof(loc));
			memcpy(fr->cam.rot, rot, sizeof(rot));
			memcpy(&fr->cam.fov, &fov, sizeof(fov));
			memcpy(&fr->cam.aspect, &aspect, sizeof(aspect));
			if (kdx_camera_valid_bits(loc, fov))
				ok = 1;
		}
		fr->cam.valid = ok;
	} else {
		fr->cam.valid = 0;
	}

	/* iterate actors, collect live player pawns */
	for (k = 0; k < an && fr->count < KDX_MAX_ENT; k++) {
		u64 a = 0, root = 0;
		struct kdx_ent *e;
		u32 key = 0, ev = 0;
		s32 team = 0;
		float hp = 0, pos[3] = {0};
		u8 ai = 0, dead = 0;

		if (kdx_u64(t, actors + (u64)k * 8, &a) || !kdx_ptr(a))
			continue;
		if (a == pawn)
			continue;
		if (kdx_class_name(t, a, cn, sizeof(cn)))
			continue;
		if (!kdx_is_player_pawn(cn))
			continue;

		if (kdx_u64(t, a + ACTOR_ROOT_COMPONENT, &root) || !kdx_ptr(root))
			continue;
		if (kdx_r(t, root + SCENECOMP_WORLD_TRANSL, pos, sizeof(pos)))
			continue;

		kdx_u32(t, a + CHAR_PLAYERKEY, &key);
		kdx_s32(t, a + CHAR_TEAMID, &team);
		kdx_f32(t, a + CHAR_HEALTH, &hp);
		kdx_u8(t, a + CHAR_BISAI, &ai);
		kdx_u8(t, a + CHAR_BDEAD, &dead);

		if (ai & 1)
			ev |= KDX_FLAG_AI;
		if (dead & 1)
			ev |= KDX_FLAG_DEAD;
		if (kdx_lteam >= 0 && team == kdx_lteam)
			ev |= KDX_FLAG_LOCAL;

		e = &fr->ent[fr->count];
		e->actor = a;
		e->player_key = key;
		e->team = team;
		e->x = pos[0];
		e->y = pos[1];
		e->z = pos[2];
		e->hp = hp;
		e->flags = ev;
		kdx_fstring(t, a + CHAR_PLAYERNAME, e->name, sizeof(e->name));
		fr->count++;
	}
	/* Keep the device-wide BTN_TOUCH state in the poll header.  A held finger
	 * can remain stationary for several frames without another slot event; the
	 * slot count is then briefly zero even though BTN_TOUCH is still down. */
	fr->real_touch = READ_ONCE(kdx_real_touch) ? 1 : 0;
	fr->real_x = READ_ONCE(kdx_real_x);
	fr->real_y = READ_ONCE(kdx_real_y);
	return 0;
}

/* ---------------------- world hazards / ground loot ---------------------- */

static bool kdx_icontains(const char *s, const char *needle)
{
	size_t n;

	if (!s || !needle)
		return false;
	n = strlen(needle);
	if (!n)
		return true;
	for (; *s; s++) {
		size_t i;

		for (i = 0; i < n; i++) {
			char a = s[i], b = needle[i];

			if (!a)
				return false;
			if (a >= 'A' && a <= 'Z')
				a = (char)(a - 'A' + 'a');
			if (b >= 'A' && b <= 'Z')
				b = (char)(b - 'A' + 'a');
			if (a != b)
				break;
		}
		if (i == n)
			return true;
	}
	return false;
}

static int kdx_hazard_kind(const char *cn)
{
	if (!kdx_icontains(cn, "grenade") && !kdx_icontains(cn, "projectile") &&
	    !kdx_icontains(cn, "throw") && !kdx_icontains(cn, "molotov") &&
	    !kdx_icontains(cn, "flashbang") && !kdx_icontains(cn, "frag") &&
	    !kdx_icontains(cn, "bomb"))
		return -1;
	if (kdx_icontains(cn, "smoke"))
		return 1;
	if (kdx_icontains(cn, "molotov") || kdx_icontains(cn, "incendiary") ||
	    kdx_icontains(cn, "fire"))
		return 2;
	if (kdx_icontains(cn, "flash"))
		return 3;
	if (kdx_icontains(cn, "grenade") || kdx_icontains(cn, "frag") ||
	    kdx_icontains(cn, "projectile") || kdx_icontains(cn, "throw"))
		return 0;
	return 4;
}

static int kdx_loot_kind(const char *cn)
{
	if (kdx_icontains(cn, "weapon") || kdx_icontains(cn, "rifle") ||
	    kdx_icontains(cn, "pistol") || kdx_icontains(cn, "shotgun") ||
	    kdx_icontains(cn, "sniper") || kdx_icontains(cn, "gun"))
		return 1;
	if (kdx_icontains(cn, "ammo") || kdx_icontains(cn, "bullet"))
		return 2;
	if (kdx_icontains(cn, "armor") || kdx_icontains(cn, "helmet") ||
	    kdx_icontains(cn, "vest") || kdx_icontains(cn, "backpack"))
		return 3;
	if (kdx_icontains(cn, "med") || kdx_icontains(cn, "firstaid") ||
	    kdx_icontains(cn, "pain") || kdx_icontains(cn, "energy") ||
	    kdx_icontains(cn, "heal") || kdx_icontains(cn, "drug") ||
	    kdx_icontains(cn, "boost") || kdx_icontains(cn, "adrenaline"))
		return 4;
	if (kdx_icontains(cn, "pickup") || kdx_icontains(cn, "item") ||
	    kdx_icontains(cn, "loot") || kdx_icontains(cn, "crate") ||
	    kdx_icontains(cn, "box") || kdx_icontains(cn, "attachment") ||
	    kdx_icontains(cn, "scope") || kdx_icontains(cn, "magazine") ||
	    kdx_icontains(cn, "muzzle") || kdx_icontains(cn, "grip") ||
	    kdx_icontains(cn, "stock"))
		return 0;
	return -1;
}

static int kdx_scan_ext(struct task_struct *t, struct kdx_ext *ex)
{
	u64 actors = 0;
	u32 an = 0, k;
	char cn[48];

	memset(ex, 0, sizeof(*ex));
	if (!kdx_pl)
		return -ENOENT;
	if (kdx_u64(t, kdx_pl + LEVEL_AACTORS, &actors) || !kdx_ptr(actors))
		return -ENOENT;
	if (kdx_u32(t, kdx_pl + LEVEL_AACTORS_NUM, &an) || !an || an > KDX_MAX_ACTORS)
		return -ENOENT;

	for (k = 0; k < an; k++) {
		u64 a = 0, root = 0;
		float pos[3];
		int hk, lk;

		if (kdx_u64(t, actors + (u64)k * 8, &a) || !kdx_ptr(a))
			continue;
		if (kdx_class_name(t, a, cn, sizeof(cn)))
			continue;
		if (kdx_is_player_pawn(cn))
			continue;
		hk = kdx_hazard_kind(cn);
		lk = hk >= 0 ? -1 : kdx_loot_kind(cn);
		if (hk < 0 && lk < 0)
			continue;
		if (kdx_u64(t, a + ACTOR_ROOT_COMPONENT, &root) || !kdx_ptr(root))
			continue;
		if (kdx_r(t, root + SCENECOMP_WORLD_TRANSL, pos, sizeof(pos)))
			continue;
		if (hk >= 0) {
			struct kdx_haz *h;

			if (ex->haz_count >= KDX_MAX_HAZ)
				continue;
			h = &ex->haz[ex->haz_count++];
			h->x = pos[0]; h->y = pos[1]; h->z = pos[2];
			h->kind = (u32)hk;
			strscpy(h->name, cn, sizeof(h->name));
		} else {
			struct kdx_loot *l;

			if (ex->loot_count >= KDX_MAX_LOOT)
				continue;
			l = &ex->loot[ex->loot_count++];
			l->x = pos[0]; l->y = pos[1]; l->z = pos[2];
			l->kind = (u32)lk;
			strscpy(l->name, cn, sizeof(l->name));
		}
	}
	return 0;
}

/* ------------------------- real skeleton extraction ---------------------- */

/*
 * Calibrated on PUBGM 1.39.13 (OPD2413, x64):
 *   ASTExtraPlayerCharacter + 0x658 -> USkeletalMeshComponent
 *   mesh + 0x1F0                   -> ComponentToWorld FTransform
 *   mesh + 0x848                   -> TArray<FTransform> bone array
 *   FTransform stride 0x30, Translation at +0x10
 * The kernel only copies floats (no FPU use); the client applies the
 * quaternion/translation/scale and projects each joint.
 */
static const u8 kdx_bone_map70[KDX_BONE_IDX_COUNT] = {
	1, 2, 3, 4, 5, 6, 8,            /* pelvis -> spine -> neck -> head */
	13, 14, 15, 16, 17,             /* arm A: clavicle -> shoulder -> elbow -> wrist -> finger */
	35, 36, 37, 38, 39,             /* arm B */
	58, 59, 60, 61,                 /* leg A: hip -> knee -> ankle -> toe */
	62, 63, 64, 65                  /* leg B */
};

/* 68-bone LOD/character layout: head at 7/8, arms 11..14/18 and 33..35/37/38,
 * legs 56..63. Normalised into the same 25 output slots. */
static const u8 kdx_bone_map68[KDX_BONE_IDX_COUNT] = {
	1, 2, 3, 4, 5, 6, 8,
	11, 12, 13, 14, 18,
	33, 34, 35, 37, 38,
	56, 57, 58, 59,
	60, 61, 62, 63
};

/* 65-bone layout: head 6/8, arms 11..15 and 32..36, legs 53..60. */
static const u8 kdx_bone_map65[KDX_BONE_IDX_COUNT] = {
	1, 2, 3, 4, 5, 6, 8,
	11, 12, 13, 14, 15,
	32, 33, 34, 35, 36,
	53, 54, 55, 56,
	57, 58, 59, 60
};

/* Alternate 70-bone layout (bone5 duplicates bone4, arms 7..11/35..39,
 * legs 56..63).  Head slots 5/6 are selected dynamically below. */
static const u8 kdx_bone_map70b[KDX_BONE_IDX_COUNT] = {
	1, 2, 3, 4, 6, 29, 31,
	7, 8, 9, 10, 11,
	35, 36, 37, 38, 39,
	56, 57, 58, 59,
	60, 61, 62, 63
};

static u32 kdx_positive_fbits(const u8 *buf, u32 stride, u32 idx)
{
	u32 v = 0;

	memcpy(&v, buf + idx * stride + MESH_BONE_TRANS + 8, 4);
	if (v & 0x80000000u)
		return 0;
	return v;
}

static void kdx_pick_top2(const u8 *buf, u32 stride, u32 cnt,
			  const u8 *cand, u32 n, u8 *head, u8 *top)
{
	u32 best = 0, second = 0;
	int bi = -1, si = -1;
	u32 i;

	for (i = 0; i < n; i++) {
		u32 idx = cand[i];
		u32 v;

		if (idx >= cnt)
			continue;
		v = kdx_positive_fbits(buf, stride, idx);
		if (v > best) {
			second = best;
			si = bi;
			best = v;
			bi = (int)idx;
		} else if (v > second) {
			second = v;
			si = (int)idx;
		}
	}
	if (bi < 0) {
		*head = 5;
		*top = 6;
		return;
	}
	*top = (u8)bi;
	*head = (si >= 0) ? (u8)si : (u8)bi;
}

/* --------------------- bone-name based layout mapping -------------------- */

#define KDX_SKEL_CACHE 24
struct kdx_skel_cache_ent {
	u64 skel;
	u64 info;
	u32 cnt;
	u32 valid;
	u8 map[KDX_BONE_IDX_COUNT];
};
static struct kdx_skel_cache_ent kdx_skel_cache[KDX_SKEL_CACHE];
static u32 kdx_skel_next;

static int kdx_build_name_map(struct task_struct *t, u64 info, u32 bone_cnt, u32 info_cnt, u8 *map)
{
	int pelvis = -1, spine = -1, spine1 = -1, spine2 = -1, neck = -1;
	int head = -1, headtop = -1;
	int clav[2] = {-1, -1}, upper[2] = {-1, -1}, fore[2] = {-1, -1};
	int hand[2] = {-1, -1}, finger[2] = {-1, -1};
	int thigh[2] = {-1, -1}, calf[2] = {-1, -1}, foot[2] = {-1, -1}, toe[2] = {-1, -1};
	u32 lim = bone_cnt < info_cnt ? bone_cnt : info_cnt;
	u32 i, n = lim < 140u ? lim : 140u;

	for (i = 0; i < n; i++) {
		u32 fn = 0;
		char nm[KDX_BONE_NAME_LEN];
		int side;

		if (kdx_r(t, info + (u64)i * 16, &fn, 4))
			continue;
		if (kdx_fname(t, fn, nm, sizeof(nm)))
			continue;

		if (kdx_icontains(nm, "Twist") || kdx_icontains(nm, "Roll") ||
		    kdx_icontains(nm, "ik_") || kdx_icontains(nm, "_ik") ||
		    kdx_icontains(nm, "vb_") || kdx_icontains(nm, "_vb") ||
		    kdx_icontains(nm, "weapon") || kdx_icontains(nm, "gun") ||
		    kdx_icontains(nm, "attach") || kdx_icontains(nm, "socket") ||
		    kdx_icontains(nm, "cloth") || kdx_icontains(nm, "skirt") ||
		    kdx_icontains(nm, "cape") || kdx_icontains(nm, "backpack") ||
		    kdx_icontains(nm, "bag") || kdx_icontains(nm, "strap") ||
		    kdx_icontains(nm, "helmet") || kdx_icontains(nm, "hair") ||
		    kdx_icontains(nm, "prop") || kdx_icontains(nm, "target") ||
		    kdx_icontains(nm, "helper") || kdx_icontains(nm, "virtual"))
			continue;

		if (kdx_icontains(nm, "Pelvis")) { if (pelvis < 0) pelvis = (int)i; continue; }
		if (kdx_icontains(nm, "Spine_03") || kdx_icontains(nm, "Spine3")) { spine2 = (int)i; continue; }
		if (kdx_icontains(nm, "Spine_02") || kdx_icontains(nm, "Spine2")) { spine1 = (int)i; continue; }
		if (kdx_icontains(nm, "Spine_01") || kdx_icontains(nm, "Spine1")) { spine = (int)i; continue; }
		if (kdx_icontains(nm, "Spine")) { if (spine < 0) spine = (int)i; continue; }
		if (kdx_icontains(nm, "Neck")) { if (neck < 0) neck = (int)i; continue; }
		if (kdx_icontains(nm, "HeadNub")) { headtop = (int)i; continue; }
		if (kdx_icontains(nm, "Head")) { if (head < 0) head = (int)i; continue; }

		{
			size_t nl = strlen(nm);
			char tail = nl ? nm[nl - 1] : 0;

			if (kdx_icontains(nm, "-L-") || kdx_icontains(nm, "Left") ||
			    kdx_icontains(nm, "_L_") ||
			    strncmp(nm, "L_", 2) == 0 || strncmp(nm, "l_", 2) == 0 ||
			    (nl >= 2 && (nm[nl - 2] == '_' || nm[nl - 2] == '-') &&
			    (tail == 'l' || tail == 'L')))
				side = 0;
			else if (kdx_icontains(nm, "-R-") || kdx_icontains(nm, "Right") ||
				 kdx_icontains(nm, "_R_") ||
				 strncmp(nm, "R_", 2) == 0 || strncmp(nm, "r_", 2) == 0 ||
				 (nl >= 2 && (nm[nl - 2] == '_' || nm[nl - 2] == '-') &&
				 (tail == 'r' || tail == 'R')))
				side = 1;
			else
				continue;
		}

		if (kdx_icontains(nm, "Clavicle")) { if (clav[side] < 0) clav[side] = (int)i; }
		else if (kdx_icontains(nm, "UpperArm")) { if (upper[side] < 0) upper[side] = (int)i; }
		else if (kdx_icontains(nm, "Forearm") || kdx_icontains(nm, "LowerArm")) { if (fore[side] < 0) fore[side] = (int)i; }
		else if (kdx_icontains(nm, "Hand")) { if (hand[side] < 0) hand[side] = (int)i; }
		else if (kdx_icontains(nm, "Finger") || kdx_icontains(nm, "Index") ||
			 kdx_icontains(nm, "Thumb")) { if (finger[side] < 0) finger[side] = (int)i; }
		else if (kdx_icontains(nm, "Thigh")) { if (thigh[side] < 0) thigh[side] = (int)i; }
		else if (kdx_icontains(nm, "Calf") || kdx_icontains(nm, "LowerLeg")) { if (calf[side] < 0) calf[side] = (int)i; }
		else if (kdx_icontains(nm, "Foot")) { if (foot[side] < 0) foot[side] = (int)i; }
		else if (kdx_icontains(nm, "Toe") || kdx_icontains(nm, "Ball")) { if (toe[side] < 0) toe[side] = (int)i; }
	}

	if (pelvis < 0 || spine < 0 || neck < 0 || head < 0)
		return -1;

	memset(map, 0xff, KDX_BONE_IDX_COUNT);
	map[0] = (u8)pelvis;
	map[1] = (u8)spine;
	map[2] = (u8)(spine1 >= 0 ? spine1 : spine);
	map[3] = (u8)(spine2 >= 0 ? spine2 : (spine1 >= 0 ? spine1 : spine));
	map[4] = (u8)neck;
	map[5] = (u8)head;
	map[6] = (u8)(headtop >= 0 ? headtop : head);
	for (i = 0; i < 2; i++) {
		u32 b = 7 + i * 5;
		u32 l = 17 + i * 4;

		/* Never bridge missing limbs across left/right sides or jump missing clavicle straight to hand. */
		if (clav[i] >= 0) map[b + 0] = (u8)clav[i];
		else if (upper[i] >= 0) map[b + 0] = (u8)upper[i];
		if (upper[i] >= 0) map[b + 1] = (u8)upper[i];
		if (fore[i] >= 0) map[b + 2] = (u8)fore[i];
		if (hand[i] >= 0) map[b + 3] = (u8)hand[i];
		if (finger[i] >= 0) map[b + 4] = (u8)finger[i];

		if (thigh[i] >= 0) map[l + 0] = (u8)thigh[i];
		if (calf[i] >= 0) map[l + 1] = (u8)calf[i];
		if (foot[i] >= 0) map[l + 2] = (u8)foot[i];
		if (toe[i] >= 0) map[l + 3] = (u8)toe[i];
	}
	return 0;
}

static int kdx_scan_bones(struct task_struct *t, struct kdx_bone_frame *bf)
{
	u64 actors = 0;
	u32 an = 0, k;
	u32 stride = MESH_BONE_STRIDE;
	u8 *buf;
	char cn[48];

	memset(bf, 0, sizeof(*bf));
	if (!kdx_pl)
		return -ENOENT;
	if (stride < 0x20 || stride > 0x80)
		return -EINVAL;
	if (kdx_u64(t, kdx_pl + LEVEL_AACTORS, &actors) || !kdx_ptr(actors))
		return -ENOENT;
	if (kdx_u32(t, kdx_pl + LEVEL_AACTORS_NUM, &an) || !an || an > KDX_MAX_ACTORS)
		return -ENOENT;

	buf = kmalloc(8192, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	for (k = 0; k < an && bf->count < KDX_MAX_BONE_ENT; k++) {
		u64 a = 0, mesh = 0, q = 0;
		u32 cnt = 0, need, j;
		u8 map[KDX_BONE_IDX_COUNT];
		float tf[12];
		struct kdx_bone_ent *e;

		if (kdx_u64(t, actors + (u64)k * 8, &a) || !kdx_ptr(a))
			continue;
		if (kdx_class_name(t, a, cn, sizeof(cn)))
			continue;
		if (!kdx_is_player_pawn(cn))
			continue;
		if (kdx_u64(t, a + CHAR_MESH, &mesh) || !kdx_ptr(mesh))
			continue;
		if (kdx_r(t, mesh + MESH_COMPONENT_TO_WORLD, tf, sizeof(tf)))
			continue;
		if (kdx_u64(t, mesh + MESH_BONE_ARRAY, &q) || !kdx_ptr(q))
			continue;
		if (kdx_u32(t, mesh + MESH_BONE_ARRAY + 8, &cnt) || cnt < 24 || cnt > 160)
			continue;
		need = cnt * stride;
		if (need > 8192)
			continue;
		if (kdx_r(t, q, buf, need))
			continue;

		{
			static const u8 cand_head[] = { 5, 6, 7, 8, 11, 12 };
			static const u8 cand_head_b[] = { 28, 29, 30, 31, 32 };
			u8 head = 5, top = 6;
			bool mapped = false;
			u64 skel = 0, info = 0;
			u32 icnt = 0, ci;

			if (!kdx_u64(t, mesh + MESH_SKELETAL_MESH, &skel) && kdx_ptr(skel) &&
			    !kdx_u64(t, skel + SKELETAL_RAW_BONE_INFO, &info) && kdx_ptr(info) &&
			    !kdx_u32(t, skel + SKELETAL_RAW_BONE_INFO + 8, &icnt) && icnt >= 24 && icnt <= 256) {
				for (ci = 0; ci < KDX_SKEL_CACHE; ci++) {
					struct kdx_skel_cache_ent *ce = &kdx_skel_cache[ci];

					if (ce->valid && ce->skel == skel && ce->info == info && ce->cnt == cnt) {
						memcpy(map, ce->map, sizeof(map));
						mapped = true;
						break;
					}
				}
				if (!mapped && kdx_build_name_map(t, info, cnt, icnt, map) == 0) {
					struct kdx_skel_cache_ent *ce = &kdx_skel_cache[kdx_skel_next++ % KDX_SKEL_CACHE];

					ce->skel = skel;
					ce->info = info;
					ce->cnt = cnt;
					ce->valid = 1;
					memcpy(ce->map, map, sizeof(map));
					mapped = true;
				}
			}
			if (mapped)
				goto bone_map_ready;

			if (cnt == 70 &&
			    memcmp(buf + 4 * stride + MESH_BONE_TRANS,
				   buf + 5 * stride + MESH_BONE_TRANS, 12) == 0) {
				memcpy(map, kdx_bone_map70b, sizeof(map));
				kdx_pick_top2(buf, stride, cnt, cand_head_b,
					      ARRAY_SIZE(cand_head_b), &head, &top);
			} else {
				if (cnt == 68)
					memcpy(map, kdx_bone_map68, sizeof(map));
				else if (cnt == 65)
					memcpy(map, kdx_bone_map65, sizeof(map));
				else
					memcpy(map, kdx_bone_map70, sizeof(map));
				kdx_pick_top2(buf, stride, cnt, cand_head,
					      ARRAY_SIZE(cand_head), &head, &top);
			}
			map[5] = head;
			map[6] = top;
		}
bone_map_ready:

		e = &bf->ent[bf->count];
		e->actor = a;
		e->count = KDX_BONE_IDX_COUNT;
		memcpy(e->quat, tf, 16);
		memcpy(e->trans, tf + 4, 12);
		memcpy(e->scale, tf + 8, 12);
		for (j = 0; j < KDX_BONE_IDX_COUNT; j++) {
			u32 idx = map[j];
			u32 off;

			if (idx >= cnt)
				continue;
			off = idx * stride + MESH_BONE_TRANS;
			if (off + 12 > need)
				continue;
			memcpy(e->bone[j], buf + off, 12);
		}
		bf->count++;
	}
	kfree(buf);
	return 0;
}

/* ------------------------- touchscreen injection ------------------------- */

/*
 * Register a passive input handler with a filter so we observe real hardware
 * touches, suppress spurious BTN_TOUCH UP while synthetic touch is held, and
 * deliver synthetic slot events directly to open handles (e.g. evdev) under
 * dev->event_lock without touching dev->mt->slots[] (which the hardware driver's
 * input_mt_sync_frame() would otherwise kill on the very next scan frame).
 */
static DEFINE_MUTEX(kdx_touch_lock);
static struct input_handle *kdx_touch_handle;
static struct input_dev *kdx_touch_dev;
static int kdx_touch_slot = -1;
static int kdx_touch_tracking = 0;
static u32 kdx_last_hw_tid = 0;
static int kdx_last_major;
static int kdx_last_press;
static bool kdx_touch_down;
static bool kdx_touch_handler_registered;
static bool kdx_touch_active;
static atomic_t kdx_touch_injecting = ATOMIC_INIT(0);
static bool kdx_btn_down;
static bool kdx_tool_down;
static int kdx_last_rawx = -1;
static int kdx_last_rawy = -1;
static bool kdx_real_slot_active[KDX_MAX_TOUCH_POINTS];
static int kdx_real_slot_x[KDX_MAX_TOUCH_POINTS];
static int kdx_real_slot_y[KDX_MAX_TOUCH_POINTS];
static u32 kdx_real_slot_tid[KDX_MAX_TOUCH_POINTS];
static int kdx_real_cur_slot;
static bool kdx_pub_slot_active[KDX_MAX_TOUCH_POINTS];
static int kdx_pub_slot_x[KDX_MAX_TOUCH_POINTS];
static int kdx_pub_slot_y[KDX_MAX_TOUCH_POINTS];
static u32 kdx_pub_slot_tid[KDX_MAX_TOUCH_POINTS];

static bool kdx_is_touchscreen(struct input_dev *dev)
{
	if (!test_bit(EV_ABS, dev->evbit))
		return false;
	if (!test_bit(ABS_MT_POSITION_X, dev->absbit) ||
	    !test_bit(ABS_MT_POSITION_Y, dev->absbit) ||
	    !test_bit(ABS_MT_TRACKING_ID, dev->absbit))
		return false;
	if (!test_bit(INPUT_PROP_DIRECT, dev->propbit))
		return false;
	if (dev->name && strstr(dev->name, "pen"))
		return false;
	if (input_abs_get_max(dev, ABS_MT_POSITION_X) <=
	    input_abs_get_min(dev, ABS_MT_POSITION_X))
		return false;
	if (input_abs_get_max(dev, ABS_MT_POSITION_Y) <=
	    input_abs_get_min(dev, ABS_MT_POSITION_Y))
		return false;
	return true;
}

static int kdx_touch_connect(struct input_handler *handler,
			     struct input_dev *dev,
			     const struct input_device_id *id)
{
	struct input_handle *h;
	unsigned long flags;
	int err;

	if (!kdx_is_touchscreen(dev))
		return -ENODEV;

	mutex_lock(&kdx_touch_lock);
	if (kdx_touch_handle) {
		mutex_unlock(&kdx_touch_lock);
		return -EBUSY;
	}
	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h) {
		mutex_unlock(&kdx_touch_lock);
		return -ENOMEM;
	}
	h->dev = dev;
	h->handler = handler;
	h->name = "fts_mt_sync";
	err = input_register_handle(h);
	if (err) {
		kfree(h);
		mutex_unlock(&kdx_touch_lock);
		return err;
	}
	err = input_open_device(h);
	if (err) {
		input_unregister_handle(h);
		kfree(h);
		mutex_unlock(&kdx_touch_lock);
		return err;
	}
	spin_lock_irqsave(&dev->event_lock, flags);
	kdx_touch_handle = h;
	kdx_touch_dev = dev;
	kdx_touch_down = false;
	kdx_touch_slot = -1;
	kdx_real_touch = test_bit(BTN_TOUCH, dev->key);
	kdx_btn_down = kdx_real_touch;
	kdx_tool_down = test_bit(BTN_TOOL_FINGER, dev->key);
	kdx_last_rawx = -1;
	kdx_last_rawy = -1;
	kdx_real_touch_count = 0;
	{
		int cur_slot = test_bit(ABS_MT_SLOT, dev->absbit) ?
			input_abs_get_val(dev, ABS_MT_SLOT) : 0;

		kdx_real_cur_slot = (cur_slot >= 0 && cur_slot < KDX_MAX_TOUCH_POINTS) ?
			cur_slot : 0;
	}
	memset(kdx_real_slot_active, 0, sizeof(kdx_real_slot_active));
	memset(kdx_real_slot_tid, 0, sizeof(kdx_real_slot_tid));
	memset(kdx_pub_slot_active, 0, sizeof(kdx_pub_slot_active));
	memset(kdx_pub_slot_tid, 0, sizeof(kdx_pub_slot_tid));
	spin_unlock_irqrestore(&dev->event_lock, flags);
	mutex_unlock(&kdx_touch_lock);
	return 0;
}

static void kdx_touch_disconnect(struct input_handle *handle)
{
	struct input_dev *dev = handle->dev;
	unsigned long flags;

	mutex_lock(&kdx_touch_lock);
	if (kdx_touch_handle == handle) {
		spin_lock_irqsave(&dev->event_lock, flags);
		kdx_touch_handle = NULL;
		kdx_touch_dev = NULL;
		kdx_touch_down = false;
		kdx_touch_slot = -1;
		kdx_real_touch = false;
		kdx_btn_down = false;
		kdx_tool_down = false;
		kdx_last_rawx = -1;
		kdx_last_rawy = -1;
		kdx_real_touch_count = 0;
		memset(kdx_real_slot_active, 0, sizeof(kdx_real_slot_active));
		memset(kdx_real_slot_tid, 0, sizeof(kdx_real_slot_tid));
		memset(kdx_pub_slot_active, 0, sizeof(kdx_pub_slot_active));
		memset(kdx_pub_slot_tid, 0, sizeof(kdx_pub_slot_tid));
		spin_unlock_irqrestore(&dev->event_lock, flags);
	}
	mutex_unlock(&kdx_touch_lock);
	input_close_device(handle);
	input_unregister_handle(handle);
	kfree(handle);
}

static const struct input_device_id kdx_touch_ids[] = {
	{
		.flags = INPUT_DEVICE_ID_MATCH_EVBIT | INPUT_DEVICE_ID_MATCH_ABSBIT,
		.evbit = { BIT_MASK(EV_ABS) },
		.absbit = {
			[BIT_WORD(ABS_MT_POSITION_X)] = BIT_MASK(ABS_MT_POSITION_X),
		},
	},
	{ },
};

/*
 * Filter runs under dev->event_lock before evdev in dev->h_list.
 * Tracks true hardware slots and keeps BTN_TOUCH / BTN_TOOL_FINGER asserted
 * while synthetic touch is active, even when all physical fingers lift.
 */
static bool kdx_touch_filter(struct input_handle *handle, unsigned int type,
			     unsigned int code, int value)
{
	struct input_dev *dev = handle->dev;
	int i;

	if (atomic_read(&kdx_touch_injecting))
		return false;

	if (type == EV_KEY && code == BTN_TOUCH) {
		kdx_real_touch = (value != 0);
		if (value == 0) {
			if (kdx_touch_down) {
				kdx_btn_down = true;
				return true;
			}
			kdx_btn_down = false;
			return false;
		}
		if (kdx_btn_down)
			return true;
		kdx_btn_down = true;
		return false;
	}

	if (type == EV_KEY && code == BTN_TOOL_FINGER) {
		if (value == 0) {
			if (kdx_touch_down)
				return true;
			kdx_tool_down = false;
			return false;
		}
		if (kdx_tool_down)
			return true;
		kdx_tool_down = true;
		return false;
	}

	if (type == EV_ABS) {
		int slot = kdx_real_cur_slot;

		if (slot < 0 || slot >= KDX_MAX_TOUCH_POINTS)
			slot = 0;
		if (code == ABS_MT_SLOT) {
			kdx_real_cur_slot = (value >= 0 && value < KDX_MAX_TOUCH_POINTS) ? value : 0;
		} else if (code == ABS_MT_TRACKING_ID) {
			if (value >= 0) {
				kdx_real_slot_active[slot] = true;
				kdx_real_slot_tid[slot] = (u32)value;
				if (value < 1000000)
					WRITE_ONCE(kdx_last_hw_tid, (u32)value);
			} else {
				kdx_real_slot_active[slot] = false;
				kdx_real_slot_tid[slot] = 0;
			}
		} else if (code == ABS_MT_POSITION_X) {
			kdx_real_slot_x[slot] = value;
		} else if (code == ABS_MT_POSITION_Y) {
			kdx_real_slot_y[slot] = value;
		}
	} else if (type == EV_SYN && code == SYN_REPORT) {
		int first = -1;
		u32 cnt = 0;

		for (i = 0; i < KDX_MAX_TOUCH_POINTS; i++) {
			if (dev && dev->mt && i < dev->mt->num_slots) {
				bool act = input_mt_is_active(&dev->mt->slots[i]);

				kdx_real_slot_active[i] = act;
				if (act) {
					kdx_real_slot_tid[i] = (u32)input_mt_get_value(&dev->mt->slots[i], ABS_MT_TRACKING_ID);
					kdx_real_slot_x[i] = input_mt_get_value(&dev->mt->slots[i], ABS_MT_POSITION_X);
					kdx_real_slot_y[i] = input_mt_get_value(&dev->mt->slots[i], ABS_MT_POSITION_Y);
				} else {
					kdx_real_slot_tid[i] = 0;
				}
			}
			kdx_pub_slot_active[i] = kdx_real_slot_active[i];
			kdx_pub_slot_x[i] = kdx_real_slot_x[i];
			kdx_pub_slot_y[i] = kdx_real_slot_y[i];
			kdx_pub_slot_tid[i] = kdx_real_slot_tid[i];
			if (kdx_pub_slot_active[i]) {
				if (first < 0)
					first = i;
				cnt++;
			}
		}
		WRITE_ONCE(kdx_real_touch, cnt > 0);
		WRITE_ONCE(kdx_real_touch_count, cnt);
		if (first >= 0 && dev) {
			int maxx = input_abs_get_max(dev, ABS_MT_POSITION_X);
			int maxy = input_abs_get_max(dev, ABS_MT_POSITION_Y);
			int minx = input_abs_get_min(dev, ABS_MT_POSITION_X);
			int miny = input_abs_get_min(dev, ABS_MT_POSITION_Y);
			int rx_i = kdx_pub_slot_x[first] - minx;
			int ry_i = kdx_pub_slot_y[first] - miny;
			u32 rx = rx_i > 0 ? (u32)rx_i : 0u;
			u32 ry = ry_i > 0 ? (u32)ry_i : 0u;

			if (maxx > minx) {
				if (rx > (u32)(maxx - minx))
					rx = (u32)(maxx - minx);
				WRITE_ONCE(kdx_real_x, (u32)(((u64)rx * 65535ULL) /
							      (u64)(maxx - minx)));
			}
			if (maxy > miny) {
				if (ry > (u32)(maxy - miny))
					ry = (u32)(maxy - miny);
				WRITE_ONCE(kdx_real_y, (u32)(((u64)ry * 65535ULL) /
							      (u64)(maxy - miny)));
			}
		}
	}
	return false;
}

static struct input_handler kdx_touch_handler = {
	.connect = kdx_touch_connect,
	.disconnect = kdx_touch_disconnect,
	.filter = kdx_touch_filter,
	.name = "fts_mt_sync",
	.id_table = kdx_touch_ids,
};

static int kdx_touch_raw(struct input_dev *dev, int code, u32 norm, int *out)
{
	int mn = input_abs_get_min(dev, code);
	int mx = input_abs_get_max(dev, code);
	u32 span;

	if (mx <= mn)
		return -EINVAL;
	if (norm > 65535u)
		norm = 65535u;
	span = (u32)(mx - mn);
	*out = mn + (int)(((u64)norm * (u64)span) / 65535ULL);
	return 0;
}

static int kdx_touch_map_xy(struct input_dev *dev, u32 x, u32 y, u32 rotation,
			    int *rawx, int *rawy)
{
	u32 rx, ry;

	switch (rotation & 3u) {
	case 1:
		rx = y;
		ry = x;
		break;
	case 2:
		rx = 65535u - x;
		ry = 65535u - y;
		break;
	case 3:
		rx = 65535u - y;
		ry = 65535u - x;
		break;
	default:
		rx = x;
		ry = y;
		break;
	}
	if (kdx_touch_raw(dev, ABS_MT_POSITION_X, rx, rawx))
		return -EINVAL;
	if (kdx_touch_raw(dev, ABS_MT_POSITION_Y, ry, rawy))
		return -EINVAL;
	return 0;
}

static int kdx_touch_pick_slot(struct input_dev *dev)
{
	int max_slot = 0;
	int current_free = -1;
	int mid_lo, mid_hi, span, start;
	int i, idx;

	if (test_bit(ABS_MT_SLOT, dev->absbit)) {
		max_slot = input_abs_get_max(dev, ABS_MT_SLOT);
		if (max_slot < 0)
			max_slot = 0;
		if (max_slot >= KDX_MAX_TOUCH_POINTS)
			max_slot = KDX_MAX_TOUCH_POINTS - 1;
	}
	/* Prefer randomized upper-mid free slots (6..8) so 2-6 finger physical play (0..5) never collides and telemetry avoids fixed slot 9. */
	mid_lo = max_slot >= 8 ? 6 : (max_slot >= 4 ? max_slot - 2 : 1);
	mid_hi = max_slot > 8 ? 8 : max_slot;
	if (mid_hi >= mid_lo) {
		span = mid_hi - mid_lo + 1;
		start = (int)(get_random_u32() % (u32)span);
		for (i = 0; i < span; i++) {
			idx = mid_lo + ((start + i) % span);
			if (!kdx_real_slot_active[idx]) {
				if (idx != kdx_touch_slot)
					return idx;
				current_free = idx;
			}
		}
	}
	for (i = mid_hi + 1; i <= max_slot; i++) {
		if (!kdx_real_slot_active[i]) {
			if (i != kdx_touch_slot)
				return i;
			current_free = i;
		}
	}
	for (i = mid_lo - 1; i >= 0; i--) {
		if (!kdx_real_slot_active[i]) {
			if (i != kdx_touch_slot)
				return i;
			current_free = i;
		}
	}
	return current_free;
}

static int kdx_next_synth_tid(void)
{
	u32 base = READ_ONCE(kdx_last_hw_tid);
	u32 cand;

	if (base > 60000u)
		base = 120u;
	cand = (u32)kdx_touch_tracking + 1u;
	if (cand <= base + 16u || cand > base + 256u)
		cand = base + 32u + (get_random_u32() & 15u);
	kdx_touch_tracking = (int)cand;
	return kdx_touch_tracking;
}

static int kdx_pick_major(struct input_dev *dev, bool is_down)
{
	int mx = input_abs_get_max(dev, ABS_MT_TOUCH_MAJOR);
	int lo, hi, v;

	if (mx <= 0)
		return 0;
	lo = mx / 28 > 0 ? mx / 28 : 1;
	hi = mx / 13 > lo ? mx / 13 : lo + 1;
	if (is_down || kdx_last_major < lo || kdx_last_major > hi) {
		v = lo + (int)(get_random_u32() % (u32)(hi - lo + 1));
	} else {
		int step = (int)(get_random_u32() % 3u) - 1;
		v = kdx_last_major + step;
		if (v < lo) v = lo;
		if (v > hi) v = hi;
	}
	kdx_last_major = v;
	return v;
}

static int kdx_pick_pressure(struct input_dev *dev, bool is_down)
{
	int mx = input_abs_get_max(dev, ABS_MT_PRESSURE);
	int mid, rad, lo, hi, v;

	if (mx <= 0)
		return 0;
	mid = mx / 2 > 0 ? mx / 2 : mx;
	rad = mx / 10 > 0 ? mx / 10 : 1;
	lo = mid - rad > 0 ? mid - rad : 1;
	hi = mid + rad <= mx ? mid + rad : mx;
	if (is_down || kdx_last_press < lo || kdx_last_press > hi) {
		v = lo + (int)(get_random_u32() % (u32)(hi - lo + 1));
	} else {
		int delta = ((int)(get_random_u32() % 5u) - 2) * (rad / 4 > 0 ? rad / 4 : 1);
		v = kdx_last_press + delta;
		if (v < lo) v = lo;
		if (v > hi) v = hi;
	}
	kdx_last_press = v;
	return v;
}

static void kdx_deliver_events(struct input_handle *h,
			       const struct input_value *vals,
			       unsigned int count)
{
	struct input_dev *dev = h->dev;
	struct input_handle *grab, *other;
	unsigned int i;

	rcu_read_lock();
	grab = rcu_dereference(dev->grab);
	if (grab) {
		if (grab != h && grab->open) {
			if (grab->handler->events)
				grab->handler->events(grab, vals, count);
			else if (grab->handler->event)
				for (i = 0; i < count; i++)
					grab->handler->event(grab, vals[i].type,
							     vals[i].code, vals[i].value);
		}
	} else {
		list_for_each_entry_rcu(other, &dev->h_list, d_node) {
			if (other == h || !other->open)
				continue;
			if (other->handler->events)
				other->handler->events(other, vals, count);
			else if (other->handler->event)
				for (i = 0; i < count; i++)
					other->handler->event(other, vals[i].type,
							      vals[i].code, vals[i].value);
		}
	}
	rcu_read_unlock();
}

#define KDX_PUSH_VAL(t, c, v) do {				\
	if (n < ARRAY_SIZE(vals)) {				\
		vals[n].type = (__u16)(t);			\
		vals[n].code = (__u16)(c);			\
		vals[n].value = (__s32)(v);			\
		n++;						\
	}							\
} while (0)

static void kdx_touch_emit(struct input_handle *h, u32 action, u32 x, u32 y,
			   u32 rotation)
{
	struct input_dev *dev = h->dev;
	struct input_value vals[16];
	unsigned long flags;
	int rawx = 0, rawy = 0;
	int hw_slot = 0;
	int tries, max_tries;
	unsigned int n = 0;

	if (action == 1 || action == 2) {
		if (kdx_touch_map_xy(dev, x, y, rotation, &rawx, &rawy))
			return;
	}

	max_tries = (action == 3) ? 200 : 25;
	for (tries = 0; tries < max_tries; tries++) {
		spin_lock_irqsave(&dev->event_lock, flags);
		if (dev->num_vals == 0)
			break;
		spin_unlock_irqrestore(&dev->event_lock, flags);
		udelay(5);
	}
	if (tries == max_tries) {
		if (action != 3)
			return;
		spin_lock_irqsave(&dev->event_lock, flags);
	}

	atomic_set(&kdx_touch_injecting, 1);
	/*
	 * Use kdx_real_cur_slot (last ABS_MT_SLOT actually delivered to evdev /
	 * InputReader), NOT dev->mt->slot!  On Android 6.6, input_handle_abs_event()
	 * defers ABS_MT_SLOT emission while updating dev->mt->slot immediately, so
	 * hardware idle-slot scans leave dev->mt->slot=9 even when evdev/InputReader
	 * is still on slot 0/1/2.  Furthermore, always emit ABS_MT_SLOT explicitly
	 * before every synthetic frame so evdev never misroutes events.
	 */
	if (kdx_real_cur_slot >= 0 && kdx_real_cur_slot < KDX_MAX_TOUCH_POINTS) {
		hw_slot = kdx_real_cur_slot;
	} else {
		int v = test_bit(ABS_MT_SLOT, dev->absbit) ?
			input_abs_get_val(dev, ABS_MT_SLOT) : 0;

		hw_slot = (v >= 0 && v < KDX_MAX_TOUCH_POINTS) ? v : 0;
	}

	if (action == 1) {
		int slot;

		if (kdx_touch_down && kdx_touch_slot >= 0 &&
		    !kdx_real_slot_active[kdx_touch_slot]) {
			KDX_PUSH_VAL(EV_ABS, ABS_MT_SLOT, kdx_touch_slot);
			KDX_PUSH_VAL(EV_ABS, ABS_MT_TRACKING_ID, -1);
			if (!kdx_real_touch) {
				if (kdx_btn_down) {
					KDX_PUSH_VAL(EV_KEY, BTN_TOUCH, 0);
					kdx_btn_down = false;
				}
				if (kdx_tool_down) {
					KDX_PUSH_VAL(EV_KEY, BTN_TOOL_FINGER, 0);
					kdx_tool_down = false;
				}
			}
			if (hw_slot != kdx_touch_slot)
				KDX_PUSH_VAL(EV_ABS, ABS_MT_SLOT, hw_slot);
			KDX_PUSH_VAL(EV_SYN, SYN_REPORT, 0);
			kdx_deliver_events(h, vals, n);
			n = 0;
			kdx_touch_down = false;
		}
		slot = kdx_touch_pick_slot(dev);
		if (slot < 0)
			goto out;
		kdx_touch_slot = slot;
		kdx_next_synth_tid();
		KDX_PUSH_VAL(EV_ABS, ABS_MT_SLOT, slot);
		KDX_PUSH_VAL(EV_ABS, ABS_MT_TRACKING_ID, kdx_touch_tracking);
		KDX_PUSH_VAL(EV_ABS, ABS_MT_POSITION_X, rawx);
		KDX_PUSH_VAL(EV_ABS, ABS_MT_POSITION_Y, rawy);
		if (test_bit(ABS_MT_PRESSURE, dev->absbit)) {
			int pv = kdx_pick_pressure(dev, true);
			if (pv > 0)
				KDX_PUSH_VAL(EV_ABS, ABS_MT_PRESSURE, pv);
		}
		if (test_bit(ABS_MT_TOUCH_MAJOR, dev->absbit)) {
			int mv = kdx_pick_major(dev, true);
			if (mv > 0)
				KDX_PUSH_VAL(EV_ABS, ABS_MT_TOUCH_MAJOR, mv);
		}
		if (!kdx_btn_down) {
			KDX_PUSH_VAL(EV_KEY, BTN_TOUCH, 1);
			kdx_btn_down = true;
		}
		if (!kdx_tool_down) {
			KDX_PUSH_VAL(EV_KEY, BTN_TOOL_FINGER, 1);
			kdx_tool_down = true;
		}
		if (hw_slot != slot)
			KDX_PUSH_VAL(EV_ABS, ABS_MT_SLOT, hw_slot);
		KDX_PUSH_VAL(EV_SYN, SYN_REPORT, 0);
		kdx_deliver_events(h, vals, n);
		kdx_touch_down = true;
		kdx_last_rawx = rawx;
		kdx_last_rawy = rawy;
		goto out;
	}
	if (action == 2) {
		if (!kdx_touch_down || kdx_touch_slot < 0)
			goto out;
		if (kdx_real_slot_active[kdx_touch_slot]) {
			int slot = kdx_touch_pick_slot(dev);

			if (slot < 0) {
				kdx_touch_down = false;
				goto out;
			}
			kdx_touch_slot = slot;
			kdx_next_synth_tid();
			KDX_PUSH_VAL(EV_ABS, ABS_MT_SLOT, slot);
			KDX_PUSH_VAL(EV_ABS, ABS_MT_TRACKING_ID, kdx_touch_tracking);
			KDX_PUSH_VAL(EV_ABS, ABS_MT_POSITION_X, rawx);
			KDX_PUSH_VAL(EV_ABS, ABS_MT_POSITION_Y, rawy);
			if (test_bit(ABS_MT_PRESSURE, dev->absbit)) {
				int pv = kdx_pick_pressure(dev, true);
				if (pv > 0)
					KDX_PUSH_VAL(EV_ABS, ABS_MT_PRESSURE, pv);
			}
			if (test_bit(ABS_MT_TOUCH_MAJOR, dev->absbit)) {
				int mv = kdx_pick_major(dev, true);
				if (mv > 0)
					KDX_PUSH_VAL(EV_ABS, ABS_MT_TOUCH_MAJOR, mv);
			}
			if (!kdx_btn_down) {
				KDX_PUSH_VAL(EV_KEY, BTN_TOUCH, 1);
				kdx_btn_down = true;
			}
			if (!kdx_tool_down) {
				KDX_PUSH_VAL(EV_KEY, BTN_TOOL_FINGER, 1);
				kdx_tool_down = true;
			}
			if (hw_slot != slot)
				KDX_PUSH_VAL(EV_ABS, ABS_MT_SLOT, hw_slot);
			KDX_PUSH_VAL(EV_SYN, SYN_REPORT, 0);
			kdx_deliver_events(h, vals, n);
			kdx_last_rawx = rawx;
			kdx_last_rawy = rawy;
			goto out;
		}
		if (rawx == kdx_last_rawx && rawy == kdx_last_rawy &&
		    kdx_btn_down && kdx_tool_down)
			goto out;
		KDX_PUSH_VAL(EV_ABS, ABS_MT_SLOT, kdx_touch_slot);
		if (rawx != kdx_last_rawx)
			KDX_PUSH_VAL(EV_ABS, ABS_MT_POSITION_X, rawx);
		if (rawy != kdx_last_rawy)
			KDX_PUSH_VAL(EV_ABS, ABS_MT_POSITION_Y, rawy);
		if (test_bit(ABS_MT_TOUCH_MAJOR, dev->absbit) && ((get_random_u32() & 3u) == 0u)) {
			int prev_m = kdx_last_major;
			int mv = kdx_pick_major(dev, false);
			if (mv > 0 && mv != prev_m)
				KDX_PUSH_VAL(EV_ABS, ABS_MT_TOUCH_MAJOR, mv);
		}
		if (test_bit(ABS_MT_PRESSURE, dev->absbit) && ((get_random_u32() & 3u) == 1u)) {
			int prev_p = kdx_last_press;
			int pv = kdx_pick_pressure(dev, false);
			if (pv > 0 && pv != prev_p)
				KDX_PUSH_VAL(EV_ABS, ABS_MT_PRESSURE, pv);
		}
		if (!kdx_btn_down) {
			KDX_PUSH_VAL(EV_KEY, BTN_TOUCH, 1);
			kdx_btn_down = true;
		}
		if (!kdx_tool_down) {
			KDX_PUSH_VAL(EV_KEY, BTN_TOOL_FINGER, 1);
			kdx_tool_down = true;
		}
		if (hw_slot != kdx_touch_slot)
			KDX_PUSH_VAL(EV_ABS, ABS_MT_SLOT, hw_slot);
		KDX_PUSH_VAL(EV_SYN, SYN_REPORT, 0);
		kdx_deliver_events(h, vals, n);
		kdx_last_rawx = rawx;
		kdx_last_rawy = rawy;
		goto out;
	}
	if (action == 3) {
		if (!kdx_touch_down || kdx_touch_slot < 0)
			goto out;
		if (!kdx_real_slot_active[kdx_touch_slot]) {
			KDX_PUSH_VAL(EV_ABS, ABS_MT_SLOT, kdx_touch_slot);
			KDX_PUSH_VAL(EV_ABS, ABS_MT_TRACKING_ID, -1);
			if (!kdx_real_touch) {
				if (kdx_btn_down) {
					KDX_PUSH_VAL(EV_KEY, BTN_TOUCH, 0);
					kdx_btn_down = false;
				}
				if (kdx_tool_down) {
					KDX_PUSH_VAL(EV_KEY, BTN_TOOL_FINGER, 0);
					kdx_tool_down = false;
				}
			}
			if (hw_slot != kdx_touch_slot)
				KDX_PUSH_VAL(EV_ABS, ABS_MT_SLOT, hw_slot);
			KDX_PUSH_VAL(EV_SYN, SYN_REPORT, 0);
			kdx_deliver_events(h, vals, n);
		}
		kdx_touch_down = false;
		kdx_last_rawx = -1;
		kdx_last_rawy = -1;
	}
out:
	atomic_set(&kdx_touch_injecting, 0);
	spin_unlock_irqrestore(&dev->event_lock, flags);
}
#undef KDX_PUSH_VAL

static struct delayed_work kdx_touch_work;
static unsigned long kdx_touch_last_jiffies;

#define KDX_TOUCH_TIMEOUT_MS 600

static void kdx_touch_watchdog(struct work_struct *work)
{
	mutex_lock(&kdx_touch_lock);
	if (kdx_touch_down && kdx_touch_handle &&
	    time_after(jiffies, kdx_touch_last_jiffies +
		       msecs_to_jiffies(KDX_TOUCH_TIMEOUT_MS))) {
		kdx_touch_emit(kdx_touch_handle, 3, 0, 0, 0);
	}
	mutex_unlock(&kdx_touch_lock);
	if (kdx_touch_active)
		schedule_delayed_work(&kdx_touch_work, msecs_to_jiffies(100));
}

static int kdx_touch_inject(struct kdx_touch_req *rq)
{
	int ret = 0;

	mutex_lock(&kdx_touch_lock);
	if (!kdx_touch_handle || !kdx_touch_dev) {
		ret = -ENODEV;
	} else if (rq->action == 4) {
		kdx_touch_last_jiffies = jiffies;
	} else {
		kdx_touch_emit(kdx_touch_handle, rq->action, rq->x, rq->y,
			       rq->rotation);
		if (rq->action == 1 || rq->action == 2)
			kdx_touch_last_jiffies = jiffies;
	}
	mutex_unlock(&kdx_touch_lock);
	return ret;
}

/* -------------------- autonomous target / device node -------------------- */

/*
 * Scan the task list for the game's main process and derive the load base of
 * libUE4.so from its executable, offset-zero VMA. Runs from ioctl context, so
 * no root helper process is needed. Called with kdx_lock held; throttled.
 */
static void kdx_autodetect_locked(void)
{
	struct task_struct *p, *cand = NULL;
	struct mm_struct *mm;
	struct vm_area_struct *vma;
	u32 pid = 0;
	u64 base = 0;

	if (time_before(jiffies, kdx_next_scan))
		return;
	kdx_next_scan = jiffies + HZ / 2;

	rcu_read_lock();
	for_each_process(p) {
		if (strncmp(p->comm, KDX_TARGET_COMM, strlen(KDX_TARGET_COMM)) == 0 ||
		    strncmp(p->comm, KDX_TARGET_COMM2, strlen(KDX_TARGET_COMM2)) == 0) {
			cand = p;
			get_task_struct(cand);
			break;
		}
	}
	rcu_read_unlock();

	if (cand) {
		pid = task_pid_nr(cand);
		mm = get_task_mm(cand);
		if (mm) {
			VMA_ITERATOR(vmi, mm, 0);

			mmap_read_lock(mm);
			for_each_vma(vmi, vma) {
				const char *name;

				if (!vma->vm_file || !(vma->vm_flags & VM_EXEC) ||
				    vma->vm_pgoff != 0)
					continue;
				name = vma->vm_file->f_path.dentry->d_name.name;
				if (name && strstr(name, "libUE4.so")) {
					base = (u64)vma->vm_start;
					break;
				}
			}
			mmap_read_unlock(mm);
			mmput(mm);
		}
		put_task_struct(cand);
	}

	if (base) {
		if (pid != kdx_pid || base != kdx_base) {
			kdx_ccache_clear();
			kdx_gnames = 0;
			kdx_world = kdx_pl = kdx_gs = 0;
			kdx_lteam = -1;
			kdx_pid = pid;
			kdx_base = base;
		}
	} else if (kdx_pid) {
		kdx_ccache_clear();
		kdx_gnames = 0;
		kdx_world = kdx_pl = kdx_gs = 0;
		kdx_lteam = -1;
		kdx_pid = 0;
		kdx_base = 0;
	}
}

/* --------------------------------- ioctl --------------------------------- */
struct kdx_file_ctx {
	bool authed;
};

static u64 kdx_auth_mac(u64 ch)
{
	u64 x = ch ^ 0x9E3779B97F4A7C15ULL;

	x *= 0xBF58476D1CE4E5B9ULL;
	x ^= x >> 27;
	x *= 0x94D049BB133111EBULL;
	return x ^ (x >> 31);
}

static int kdx_open(struct inode *inode, struct file *f)
{
	struct kdx_file_ctx *ctx;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;
	f->private_data = ctx;
	return 0;
}

static int kdx_release(struct inode *inode, struct file *f)
{
	kfree(f->private_data);
	f->private_data = NULL;
	return 0;
}

static long kdx_ioctl(struct file *f, unsigned int cmd, unsigned long arg)
{
	struct kdx_file_ctx *ctx = f->private_data;
	void __user *u = (void __user *)arg;
	long ret = 0;

	if (cmd == KDX_AUTH) {
		struct kdx_auth_req aq;

		if (!ctx)
			return -EINVAL;
		if (copy_from_user(&aq, u, sizeof(aq)))
			return -EFAULT;
		if (aq.challenge == 0 || aq.response != kdx_auth_mac(aq.challenge))
			return -ENOTTY;
		ctx->authed = true;
		aq.version = 1u;
		aq.response ^= 0x5A5A5A5A5A5A5A5AULL;
		if (copy_to_user(u, &aq, sizeof(aq)))
			return -EFAULT;
		return 0;
	}

	if (!ctx || !ctx->authed)
		return -ENOTTY;

	mutex_lock(&kdx_lock);
	kdx_autodetect_locked();
	mutex_unlock(&kdx_lock);

	switch (cmd) {
	case KDX_SET_TARGET: {
		struct kdx_target tg;
		struct task_struct *t;

		if (copy_from_user(&tg, u, sizeof(tg)))
			return -EFAULT;
		if (!tg.pid || !tg.base || (tg.base & 0xfff) || !kdx_ptr(tg.base))
			return -EINVAL;
		t = kdx_get_task(tg.pid);
		if (!t)
			return -ESRCH;
		mutex_lock(&kdx_lock);
		kdx_ccache_clear();
		kdx_pid = tg.pid;
		kdx_base = tg.base;
		kdx_gnames = 0;
		kdx_world = kdx_pl = kdx_gs = 0;
		kdx_lteam = -1;
		ret = kdx_u64(t, kdx_base + R_GNAMES, &kdx_gnames);
		if (!ret && !kdx_ptr(kdx_gnames))
			ret = -EIO;
		mutex_unlock(&kdx_lock);
		put_task_struct(t);
		return ret;
	}
	case KDX_SET_OFFSETS: {
		struct kdx_offsets o;

		if (copy_from_user(&o, u, sizeof(o)))
			return -EFAULT;
		if (!o.r_guobjects || !o.r_gnames ||
		    o.fname_block_shift < 8 || o.fname_block_shift > 20)
			return -EINVAL;
		mutex_lock(&kdx_lock);
		kdx_ofs = o;
		kdx_ccache_clear();
		kdx_gnames = 0;
		kdx_world = kdx_pl = kdx_gs = 0;
		kdx_lteam = -1;
		mutex_unlock(&kdx_lock);
		return 0;
	}
	case KDX_GET_OFFSETS: {
		struct kdx_offsets o;

		mutex_lock(&kdx_lock);
		o = kdx_ofs;
		mutex_unlock(&kdx_lock);
		if (copy_to_user(u, &o, sizeof(o)))
			return -EFAULT;
		return 0;
	}
	case KDX_RESET:
		mutex_lock(&kdx_lock);
		kdx_pid = 0;
		kdx_base = 0;
		kdx_gnames = 0;
		kdx_world = kdx_pl = kdx_gs = 0;
		kdx_lteam = -1;
		kdx_ccache_clear();
		mutex_unlock(&kdx_lock);
		return 0;
	case KDX_DISCOVER: {
		struct kdx_world w;
		struct task_struct *t;

		memset(&w, 0, sizeof(w));
		mutex_lock(&kdx_lock);
		if (!kdx_pid) {
			w.status = -ENOENT;
			ret = -ENOENT;
		} else {
			t = kdx_get_task(kdx_pid);
			if (!t) {
				w.status = -ESRCH;
				ret = -ESRCH;
			} else {
				ret = kdx_discover(t, kdx_base, &w);
				put_task_struct(t);
				if (ret && !w.status)
					w.status = ret;
			}
		}
		mutex_unlock(&kdx_lock);
		if (copy_to_user(u, &w, sizeof(w)) && !ret)
			ret = -EFAULT;
		return ret;
	}
	case KDX_POLL: {
		struct kdx_frame *fr;
		struct task_struct *t;

		fr = kzalloc(sizeof(*fr), GFP_KERNEL);
		if (!fr)
			return -ENOMEM;
		mutex_lock(&kdx_lock);
		if (!kdx_pid || !kdx_world) {
			ret = -ENOENT;
		} else {
			t = kdx_get_task(kdx_pid);
			if (!t) {
				ret = -ESRCH;
			} else {
				ret = kdx_fill_frame(t, fr);
				put_task_struct(t);
			}
		}
		mutex_unlock(&kdx_lock);
		if (!ret && copy_to_user(u, fr, sizeof(*fr)))
			ret = -EFAULT;
		kfree(fr);
		return ret;
	}
	case KDX_SCAN_EXT: {
		struct kdx_ext *ex;
		struct task_struct *t;

		ex = kzalloc(sizeof(*ex), GFP_KERNEL);
		if (!ex)
			return -ENOMEM;
		mutex_lock(&kdx_lock);
		if (!kdx_pid || !kdx_world) {
			ret = -ENOENT;
		} else {
			t = kdx_get_task(kdx_pid);
			if (!t) {
				ret = -ESRCH;
			} else {
				ret = kdx_scan_ext(t, ex);
				put_task_struct(t);
			}
		}
		mutex_unlock(&kdx_lock);
		if (!ret && copy_to_user(u, ex, sizeof(*ex)))
			ret = -EFAULT;
		kfree(ex);
		return ret;
	}
	case KDX_READ: {
		struct kdx_read_req *rq;
		struct task_struct *t;

		rq = kmalloc(sizeof(*rq), GFP_KERNEL);
		if (!rq)
			return -ENOMEM;
		if (copy_from_user(rq, u, sizeof(*rq))) {
			kfree(rq);
			return -EFAULT;
		}
		if (rq->len == 0 || rq->len > KDX_READ_MAX) {
			kfree(rq);
			return -EINVAL;
		}
		mutex_lock(&kdx_lock);
		if (!kdx_pid || !kdx_base) {
			ret = -ENOENT;
		} else {
			t = kdx_get_task(kdx_pid);
			if (!t) {
				ret = -ESRCH;
			} else {
				ret = kdx_r(t, rq->addr, rq->data, rq->len);
				put_task_struct(t);
			}
		}
		rq->status = (__s32)ret;
		mutex_unlock(&kdx_lock);
		if (copy_to_user(u, rq, sizeof(*rq)))
			ret = -EFAULT;
		kfree(rq);
		return ret;
	}
	case KDX_POLL_BONES: {
		struct kdx_bone_frame *bf;
		struct task_struct *t;

		bf = kzalloc(sizeof(*bf), GFP_KERNEL);
		if (!bf)
			return -ENOMEM;
		mutex_lock(&kdx_lock);
		if (!kdx_pid || !kdx_world) {
			ret = -ENOENT;
		} else {
			t = kdx_get_task(kdx_pid);
			if (!t) {
				ret = -ESRCH;
			} else {
				ret = kdx_scan_bones(t, bf);
				put_task_struct(t);
			}
		}
		mutex_unlock(&kdx_lock);
		if (!ret && copy_to_user(u, bf, sizeof(*bf)))
			ret = -EFAULT;
		kfree(bf);
		return ret;
	}
	case KDX_BONE_NAMES: {
		struct kdx_bone_names_req *rq;
		struct task_struct *t;
		u64 mesh = 0, skel = 0, info = 0;
		u32 icnt = 0, i;

		rq = kzalloc(sizeof(*rq), GFP_KERNEL);
		if (!rq)
			return -ENOMEM;
		if (copy_from_user(rq, u, sizeof(*rq))) {
			kfree(rq);
			return -EFAULT;
		}
		mutex_lock(&kdx_lock);
		if (!kdx_pid || !rq->actor) {
			ret = -ENOENT;
		} else {
			t = kdx_get_task(kdx_pid);
			if (!t) {
				ret = -ESRCH;
			} else {
				ret = kdx_u64(t, rq->actor + CHAR_MESH, &mesh);
				if (!ret && (!kdx_ptr(mesh) ||
					     kdx_u64(t, mesh + MESH_SKELETAL_MESH, &skel) ||
					     !kdx_ptr(skel) ||
					     kdx_u64(t, skel + SKELETAL_RAW_BONE_INFO, &info) ||
					     !kdx_ptr(info) ||
					     kdx_u32(t, skel + SKELETAL_RAW_BONE_INFO + 8, &icnt)))
					ret = -ENOENT;
				if (!ret) {
					if (icnt > KDX_MAX_BONE_NAMES)
						icnt = KDX_MAX_BONE_NAMES;
					rq->count = icnt;
					for (i = 0; i < icnt; i++) {
						u32 fn = 0;

						if (kdx_r(t, info + (u64)i * 16, &fn, 4))
							continue;
						kdx_fname(t, fn, rq->name[i], KDX_BONE_NAME_LEN);
					}
				}
				put_task_struct(t);
			}
		}
		rq->status = (__s32)ret;
		mutex_unlock(&kdx_lock);
		if (copy_to_user(u, rq, sizeof(*rq)))
			ret = -EFAULT;
		kfree(rq);
		return ret;
	}
	case KDX_TOUCH: {
		struct kdx_touch_req rq;

		if (copy_from_user(&rq, u, sizeof(rq)))
			return -EFAULT;
		return kdx_touch_inject(&rq);
	}
	case KDX_TOUCH_POINTS: {
		struct kdx_touch_points tp;
		struct input_dev *dev;
		bool pub_act[KDX_MAX_TOUCH_POINTS];
		int pub_x[KDX_MAX_TOUCH_POINTS];
		int pub_y[KDX_MAX_TOUCH_POINTS];
		u32 pub_tid[KDX_MAX_TOUCH_POINTS];
		int i;

		memset(&tp, 0, sizeof(tp));
		mutex_lock(&kdx_touch_lock);
		dev = kdx_touch_dev;
		if (dev) {
			unsigned long flags;
			int minx = input_abs_get_min(dev, ABS_MT_POSITION_X);
			int maxx = input_abs_get_max(dev, ABS_MT_POSITION_X);
			int miny = input_abs_get_min(dev, ABS_MT_POSITION_Y);
			int maxy = input_abs_get_max(dev, ABS_MT_POSITION_Y);

			spin_lock_irqsave(&dev->event_lock, flags);
			memcpy(pub_act, kdx_pub_slot_active, sizeof(pub_act));
			memcpy(pub_x, kdx_pub_slot_x, sizeof(pub_x));
			memcpy(pub_y, kdx_pub_slot_y, sizeof(pub_y));
			memcpy(pub_tid, kdx_pub_slot_tid, sizeof(pub_tid));
			spin_unlock_irqrestore(&dev->event_lock, flags);

			for (i = 0; i < KDX_MAX_TOUCH_POINTS && tp.count < KDX_MAX_TOUCH_POINTS; i++) {
				struct kdx_touch_point *p;

				if (!pub_act[i])
					continue;
				p = &tp.pt[tp.count];
				p->active = ((u32)(i + 1) << 16) | (pub_tid[i] & 0xffffu);
				if (maxx > minx) {
					int rx = pub_x[i] - minx;
					if (rx < 0) rx = 0;
					if (rx > maxx - minx) rx = maxx - minx;
					p->x = (u32)(((u64)rx * 65535ULL) /
						      (u64)(maxx - minx));
				}
				if (maxy > miny) {
					int ry = pub_y[i] - miny;
					if (ry < 0) ry = 0;
					if (ry > maxy - miny) ry = maxy - miny;
					p->y = (u32)(((u64)ry * 65535ULL) /
						      (u64)(maxy - miny));
				}
				tp.count++;
			}
		}
		mutex_unlock(&kdx_touch_lock);
		if (copy_to_user(u, &tp, sizeof(tp)))
			return -EFAULT;
		return 0;
	}
	default:
		return -ENOTTY;
	}
}

static const struct file_operations kdx_fops = {
	.owner = THIS_MODULE,
	.open = kdx_open,
	.release = kdx_release,
	.unlocked_ioctl = kdx_ioctl,
#ifdef CONFIG_COMPAT
	.compat_ioctl = kdx_ioctl,
#endif
};

static struct miscdevice kdx_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = KDX_NODE_NAME,
	.fops = &kdx_fops,
	.mode = 0666,
};

static int __init kdx_init(void)
{
	int ret = misc_register(&kdx_misc);

	if (ret < 0)
		return ret;
	ret = input_register_handler(&kdx_touch_handler);
	if (!ret)
		kdx_touch_handler_registered = true;
	kdx_touch_active = true;
	INIT_DELAYED_WORK(&kdx_touch_work, kdx_touch_watchdog);
	kdx_touch_last_jiffies = jiffies;
	schedule_delayed_work(&kdx_touch_work, msecs_to_jiffies(100));
	return 0;
}

static void __exit kdx_exit(void)
{
	kdx_touch_active = false;
	cancel_delayed_work_sync(&kdx_touch_work);
	if (kdx_touch_handler_registered) {
		input_unregister_handler(&kdx_touch_handler);
		kdx_touch_handler_registered = false;
	}
	misc_deregister(&kdx_misc);
}

late_initcall(kdx_init);
module_exit(kdx_exit);

MODULE_LICENSE("GPL");
