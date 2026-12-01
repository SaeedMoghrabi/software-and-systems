#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

struct cmps243_exec_key { char name[16]; };
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 32);
    __type(key, struct cmps243_exec_key);
    __type(value, __u32);
} rules SEC(".maps");

SEC("lsm/bprm_check_security")
int BPF_PROG(check_exec, struct linux_binprm *bprm, int ret)
{
    struct cmps243_exec_key command = {};
    __u32 uid = bpf_get_current_uid_gid();
    if (ret || !uid)
        return ret;
    const unsigned char *name = BPF_CORE_READ(bprm, file, f_path.dentry, d_name.name);
    long length = bpf_probe_read_kernel_str(command.name, sizeof(command.name), name);
    if (length <= 0 || length >= sizeof(command.name))
        return 0;
    __u32 *ssh_only = bpf_map_lookup_elem(&rules, &command);
    if (!ssh_only)
        return 0;
    if (*ssh_only) {
        bool ssh = false;
        struct task_struct *task = (void *)bpf_get_current_task();
        for (int i = 0; i < 32 && task; i++) {
            char comm[16] = {};
            BPF_CORE_READ_STR_INTO(&comm, task, comm);
            if ((comm[0] == 's' && comm[1] == 's' && comm[2] == 'h' && comm[3] == 'd') &&
                (comm[4] == 0 || (comm[4] == '-' && comm[5] == 's' && comm[6] == 'e' && comm[7] == 's' && comm[8] == 's' && comm[9] == 'i' && comm[10] == 'o' && comm[11] == 'n' && comm[12] == 0))) {
                ssh = true;
                break;
            }
            struct task_struct *parent = BPF_CORE_READ(task, real_parent);
            if (parent == task)
                break;
            task = parent;
        }
        if (!ssh)
            return 0;
    }
    bpf_printk("exec-deny uid=%u command=%s", uid, command.name);
    return -13;
}
char LICENSE[] SEC("license") = "GPL";


