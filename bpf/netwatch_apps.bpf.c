// SPDX-License-Identifier: (MIT OR GPL-2.0-only)
// Per-app blocking for Netwatch: refuses connect() and unconnected UDP sends of
// the programs named in the "rules" map. Loaded by bin/netwatch-apps (root).
//
// A program is recognised by the last three parts of its executable's path on
// its filesystem (usr/lib/chromium/chromium -> lib/chromium/chromium), read
// from the kernel's own record of the running file, not from anything the
// process can set. A package update keeps the path, so the rule keeps working.
#include <linux/types.h>
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>

#define PARTS 3
#define PART_LEN 64

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct qstr { const unsigned char *name; };
struct dentry { struct dentry *d_parent; struct qstr d_name; };
struct path { struct dentry *dentry; };
struct file { struct path f_path; };
struct mm_struct { struct file *exe_file; };
struct task_struct { struct mm_struct *mm; };
#pragma clang attribute pop

struct rule_key {
  char part[PARTS][PART_LEN];   // file name first, then its folders
  __u8 addr[16];                // IPv6, or IPv4 as ::ffff:a.b.c.d; all zero: every address
};

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, 65536);
  __type(key, struct rule_key);
  __type(value, __u32);         // slot in "hits"
} rules SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1024);
  __type(key, __u32);
  __type(value, __u64);         // refused attempts
} hits SEC(".maps");

static __always_inline int verdict(const __u32 addr[4])
{
  struct rule_key key = {};
  struct task_struct *task = (void *)bpf_get_current_task();
  struct dentry *d = BPF_CORE_READ(task, mm, exe_file, f_path.dentry);

  if (!d)
    return 1;                   // a kernel thread
  for (int i = 0; i < PARTS; i++) {
    struct dentry *parent = BPF_CORE_READ(d, d_parent);
    if (!parent || parent == d)
      break;
    bpf_probe_read_kernel_str(key.part[i], PART_LEN, BPF_CORE_READ(d, d_name.name));
    d = parent;
  }

  __u32 *slot = bpf_map_lookup_elem(&rules, &key);
  if (!slot) {
    __builtin_memcpy(key.addr, addr, 16);
    slot = bpf_map_lookup_elem(&rules, &key);
  }
  if (!slot)
    return 1;
  __u32 at = *slot;
  __u64 *count = bpf_map_lookup_elem(&hits, &at);
  if (count)
    __sync_fetch_and_add(count, 1);
  return 0;                     // the program gets EPERM
}

static __always_inline int check4(struct bpf_sock_addr *ctx)
{
  __u32 ip = ctx->user_ip4;
  if ((bpf_ntohl(ip) >> 24) == 127 || ip == 0)
    return 1;                   // this machine
  __u32 addr[4] = { 0, 0, bpf_htonl(0xffff), ip };
  return verdict(addr);
}

static __always_inline int check6(struct bpf_sock_addr *ctx)
{
  __u32 addr[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3] };
  if (!addr[0] && !addr[1]) {
    if (!addr[2] && (!addr[3] || addr[3] == bpf_htonl(1)))
      return 1;                 // :: and ::1
    if (addr[2] == bpf_htonl(0xffff) && ((bpf_ntohl(addr[3]) >> 24) == 127 || !addr[3]))
      return 1;                 // ::ffff:127.0.0.0/8
  }
  return verdict(addr);
}

SEC("cgroup/connect4") int nw_connect4(struct bpf_sock_addr *ctx) { return check4(ctx); }
SEC("cgroup/connect6") int nw_connect6(struct bpf_sock_addr *ctx) { return check6(ctx); }
SEC("cgroup/sendmsg4") int nw_sendmsg4(struct bpf_sock_addr *ctx) { return check4(ctx); }
SEC("cgroup/sendmsg6") int nw_sendmsg6(struct bpf_sock_addr *ctx) { return check6(ctx); }

char LICENSE[] SEC("license") = "Dual MIT/GPL";
