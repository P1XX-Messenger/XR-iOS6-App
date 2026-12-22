/* XR6 demo tweak: proves that MobileSubstrate loads a tweak in a guest app.
 * It makes no library calls; the syscalls go straight through svc #0x80, so the
 * dylib needs no iOS SDK to link. The loader writes this file from any process. */
static const char xr6_path[] = "/var/mobile/xr6-tweak-loaded.txt";
static const char xr6_text[] = "XR6 demo tweak loaded\n";

static int xr6_syscall(int number, int arg0, int arg1, int arg2) {
    register int r0 __asm__("r0") = number;
    register int r1 __asm__("r1") = arg0;
    register int r2 __asm__("r2") = arg1;
    register int r3 __asm__("r3") = arg2;
    __asm__ volatile("svc #0x80"
                     : "+r"(r0)
                     : "r"(r1), "r"(r2), "r"(r3)
                     : "memory");
    return r0;
}

__attribute__((constructor)) static void xr6_demo_tweak(void) {
    /* SYS_open = 5, O_WRONLY | O_CREAT | O_TRUNC = 0x601, mode 0644. */
    int fd = xr6_syscall(5, (int)xr6_path, 0x601, 0644);
    if (fd < 0) {
        return;
    }
    /* SYS_write = 4. */
    xr6_syscall(4, fd, (int)xr6_text, (int)sizeof(xr6_text) - 1);
    /* SYS_close = 6. */
    xr6_syscall(6, fd, 0, 0);
}
