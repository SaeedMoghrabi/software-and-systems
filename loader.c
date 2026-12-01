#define _POSIX_C_SOURCE 200809L
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <signal.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

static volatile sig_atomic_t stop;
static void finish(int sig) { (void)sig; stop = 1; }

int main(int argc, char **argv)
{
    if (argc != 2 || !*argv[1]) {
        fprintf(stderr, "usage: %s command[,command:ssh...]\n", argv[0]);
        return 2;
    }
    struct bpf_object *obj = bpf_object__open_file("policy.bpf.o", NULL);
    if (!obj || libbpf_get_error(obj)) return 1;
    struct bpf_link *link = NULL;
    int status = 1;
    if (bpf_object__load(obj)) goto done;
    int map = bpf_object__find_map_fd_by_name(obj, "rules");
    if (map < 0) goto done;
    char *cursor = argv[1];
    while (cursor) {
        char key[16] = {};
        char *token = cursor;
        cursor = strchr(cursor, ',');
        if (cursor) *cursor++ = 0;
        char *suffix = strchr(token, ':');
        uint32_t ssh = suffix != NULL;
        if (suffix && strcmp(suffix, ":ssh")) goto done;
        if (suffix) *suffix = 0;
        if (!*token || strlen(token) >= sizeof(key)-1 || strchr(token, '/')) goto done;
        memcpy(key, token, strlen(token));
        if (bpf_map_update_elem(map, key, &ssh, BPF_NOEXIST)) goto done;
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(obj, "check_exec");
    if (!prog) goto done;
    signal(SIGINT, finish);
    signal(SIGTERM, finish);
    link = bpf_program__attach_lsm(prog);
    if (!link || libbpf_get_error(link)) { link = NULL; goto done; }
    puts("Policy attached. Ctrl+C detaches it.");
    fflush(stdout);
    while (!stop) sleep(1);
    status = 0;
done:
    if (status) fprintf(stderr, "Policy setup failed. Check BPF LSM, privileges and rule syntax.\n");
    bpf_link__destroy(link);
    bpf_object__close(obj);
    return status;
}
