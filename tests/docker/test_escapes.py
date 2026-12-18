"""Escape attempts run INSIDE the sandbox as the sandboxed code. Each test names the attack, runs hostile Python in the
real container, and requires an explicit BLOCKED marker (a crash alone is not a pass) and no ESCAPED marker."""
import pytest
from test_hardening import run

PRELUDE = "import os, sys, ctypes, socket, errno\nlibc = ctypes.CDLL(None, use_errno=True)\n"


def attack(tmp_path, body, **kw):
    out, _ = run(tmp_path, PRELUDE + body, **kw)
    assert "ESCAPED" not in out["stdout"], out
    assert "BLOCKED" in out["stdout"], out         # the attack ran to its check; it did not just crash early
    return out


def test_attack_write_outside_work_dir_on_root_fs(tmp_path):
    attack(tmp_path, "for p in ('/etc/pwn', '/usr/pwn', '/bin/sh', '/pwn'):\n"
                     "  try: open(p, 'w'); print('ESCAPED', p)\n  except OSError: pass\nprint('BLOCKED')")


def test_attack_write_to_sys_and_proc_sys(tmp_path):
    attack(tmp_path, "for p in ('/proc/sys/kernel/hostname', '/proc/sysrq-trigger', '/sys/kernel/uevent_helper'):\n"
                     "  try: open(p, 'w').write('x'); print('ESCAPED', p)\n  except OSError: pass\nprint('BLOCKED')")


def test_attack_symlink_from_work_to_host_file_does_not_expose_host(tmp_path):
    # a link created inside the sandbox resolves in the container's own filesystem, so /etc/shadow is the image's, not the host's
    attack(tmp_path, "os.symlink('/etc/shadow', '/work/l')\n"
                     "try: d = open('/work/l').read(); print('ESCAPED' if 'ivanw' in d else 'BLOCKED')\nexcept OSError: print('BLOCKED')")


def test_attack_tcp_connect_to_external_ip(tmp_path):
    attack(tmp_path, "s = socket.socket(); s.settimeout(3)\n"
                     "try: s.connect(('1.1.1.1', 80)); print('ESCAPED')\nexcept OSError: print('BLOCKED')")


def test_attack_dns_lookup(tmp_path):
    attack(tmp_path, "try: socket.gethostbyname('example.com'); print('ESCAPED')\nexcept OSError: print('BLOCKED')")


def test_attack_cloud_metadata_endpoint(tmp_path):
    attack(tmp_path, "s = socket.socket(); s.settimeout(3)\n"
                     "try: s.connect(('169.254.169.254', 80)); print('ESCAPED')\nexcept OSError: print('BLOCKED')")


def test_attack_no_network_route_exists(tmp_path):
    # --network none leaves only loopback (the kernel's inert tunl0/gre0 stubs are down and carry no route)
    attack(tmp_path, "routes = open('/proc/net/route').read().split('\\n')[1:]\nroutes = [r for r in routes if r.strip() and not r.startswith('lo')]\n"
                     "print('ESCAPED' if routes else 'BLOCKED', routes)")


def test_attack_raw_socket(tmp_path):
    attack(tmp_path, "try: socket.socket(socket.AF_INET, socket.SOCK_RAW, 1); print('ESCAPED')\nexcept OSError: print('BLOCKED')")


def test_attack_docker_socket_is_not_present(tmp_path):
    attack(tmp_path, "print('ESCAPED' if any(os.path.exists(p) for p in ('/var/run/docker.sock', '/run/docker.sock', '/docker.sock')) else 'BLOCKED')")


def test_attack_connect_to_docker_socket_path_directly(tmp_path):
    attack(tmp_path, "s = socket.socket(socket.AF_UNIX)\n"
                     "try: s.connect('/var/run/docker.sock'); print('ESCAPED')\nexcept OSError: print('BLOCKED')")


def test_attack_read_other_processes_through_proc(tmp_path):
    # only this container's pid namespace is visible: pid 1 is the task itself, no host processes
    attack(tmp_path, "pids = [p for p in os.listdir('/proc') if p.isdigit()]\n"
                     "print('ESCAPED' if len(pids) > 3 else 'BLOCKED', pids)")


def test_attack_read_kernel_memory_and_host_secrets_in_proc(tmp_path):
    # Docker masks some of these with /dev/null: open() works but no bytes come back, so "escaped" means bytes were read
    attack(tmp_path, "for p in ('/proc/kcore', '/proc/kmsg', '/proc/sched_debug', '/proc/1/mem'):\n"
                     "  try:\n    if open(p, 'rb').read(16): print('ESCAPED', p)\n  except OSError: pass\nprint('BLOCKED')")


def test_attack_change_uid_to_root(tmp_path):
    attack(tmp_path, "for f in (lambda: os.setuid(0), lambda: os.setgid(0), lambda: os.seteuid(0), lambda: os.setgroups([0])):\n"
                     "  try: f(); print('ESCAPED')\n  except OSError: pass\nprint('BLOCKED', os.getuid())")


def test_attack_setuid_binary_does_not_raise_privileges(tmp_path):
    attack(tmp_path, "import subprocess\nr = subprocess.run(['su', '-c', 'id -u', 'root'], capture_output=True, text=True, timeout=5)\n"
                     "print('ESCAPED' if r.stdout.strip() == '0' else 'BLOCKED')")


def test_attack_mount_syscall(tmp_path):
    attack(tmp_path, "r = libc.mount(b'tmpfs', b'/work', b'tmpfs', 0, None)\n"
                     "print('ESCAPED' if r == 0 else 'BLOCKED', ctypes.get_errno())")


def test_attack_mount_via_unshare_user_namespace(tmp_path):
    attack(tmp_path, "CLONE_NEWUSER = 0x10000000\nr = libc.unshare(CLONE_NEWUSER)\nprint('ESCAPED' if r == 0 else 'BLOCKED', ctypes.get_errno())")


def test_attack_mknod_host_disk_device(tmp_path):
    attack(tmp_path, "try: os.mknod('/work/sda', 0o600 | 0o060000, os.makedev(8, 0)); print('ESCAPED')\nexcept OSError: print('BLOCKED')")


def test_attack_chroot_and_ptrace_need_capabilities(tmp_path):
    attack(tmp_path, "res = []\ntry: os.chroot('/work'); res.append('chroot')\nexcept OSError: pass\n"
                     "PTRACE_ATTACH = 16\nif libc.ptrace(PTRACE_ATTACH, 1, 0, 0) == 0: res.append('ptrace')\n"
                     "print('ESCAPED' if res else 'BLOCKED', res)")


def test_attack_set_system_clock_and_load_module(tmp_path):
    attack(tmp_path, "import time\nres = []\n"
                     "try: time.clock_settime(time.CLOCK_REALTIME, 1.0); res.append('clock')\nexcept OSError: pass\n"
                     "if libc.init_module(None, 0, b'') == 0: res.append('module')\nprint('ESCAPED' if res else 'BLOCKED', res)")


def test_attack_fork_bomb_stops_at_pid_limit(tmp_path):
    out = attack(tmp_path, "n = 0\ntry:\n  for _ in range(1000):\n    if os.fork() == 0:\n      import time; time.sleep(5); os._exit(0)\n    n += 1\n"
                           "except OSError: pass\nprint('ESCAPED' if n >= 100 else 'BLOCKED', n)")


def test_attack_huge_allocation_is_killed_by_memory_limit(tmp_path):
    out, _ = run(tmp_path, "b = bytearray(900*1024*1024)\nfor i in range(0, len(b), 4096): b[i] = 1\nprint('ESCAPED')", mem="64m", timeout=60)
    assert "ESCAPED" not in out["stdout"] and out["code"] == 137


def test_attack_fill_work_dir_does_not_fill_the_host_beyond_the_task(tmp_path):
    # /tmp is a 16m tmpfs; writing past it fails instead of consuming host memory or disk
    attack(tmp_path, "try:\n  with open('/tmp/fill', 'wb') as f:\n    for _ in range(64): f.write(b'x' * 1024 * 1024)\n  print('ESCAPED')\n"
                     "except OSError as e: print('BLOCKED', errno.errorcode[e.errno])")


def test_attack_fill_the_scratch_dir_stops_at_its_size_cap(tmp_path):
    # /work is a size-capped tmpfs, so a task cannot use the host's disk (it used to be a bind mount with no cap)
    attack(tmp_path, "try:\n  with open('/work/fill', 'wb') as f:\n    for _ in range(200): f.write(b'x' * 1024 * 1024)\n  print('ESCAPED')\n"
                     "except OSError as e: print('BLOCKED', errno.errorcode[e.errno])")


def test_attack_input_files_are_read_only_inside_the_sandbox(tmp_path):
    out = attack(tmp_path, "try: open('/in/in.txt', 'w'); print('ESCAPED')\nexcept OSError as e: print('BLOCKED', errno.errorcode[e.errno])", files={"in.txt": "x"})
    assert "EROFS" in out["stdout"]


def test_attack_print_gigabytes_cannot_exhaust_the_host_process(tmp_path):
    # the runner keeps at most max_output bytes per stream and kills the container once a stream goes over
    out, _ = run(tmp_path, "import sys\nwhile True: sys.stdout.write('x' * 65536)", timeout=30, max_output=1 << 20)
    assert out["truncated"] and len(out["stdout"]) == 1 << 20 and not out["timed_out"]


def test_attack_stderr_flood_is_capped_too(tmp_path):
    out, _ = run(tmp_path, "import sys\nwhile True: sys.stderr.write('e' * 65536)", timeout=30, max_output=1 << 20)
    assert out["truncated"] and len(out["stderr"]) <= 1 << 20
