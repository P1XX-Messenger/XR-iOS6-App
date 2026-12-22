/* XR6 demo tweak: proves that MobileSubstrate loads a tweak in a guest app.
 * It links only against libSystem (open, write, close), so the dylib needs no iOS 6
 * headers. Every guest process that loads it writes this file in its data volume. */
extern int open(const char *path, int flags, ...);
extern long write(int fd, const void *buffer, unsigned long count);
extern int close(int fd);

static const char xr6_path[] = "/var/mobile/xr6-tweak-loaded.txt";
static const char xr6_text[] = "XR6 demo tweak loaded\n";

__attribute__((constructor)) static void xr6_demo_tweak(void) {
    /* O_WRONLY | O_CREAT | O_TRUNC = 0x601, mode 0644. */
    int fd = open(xr6_path, 0x601, 0644);
    if (fd < 0) {
        return;
    }
    write(fd, xr6_text, sizeof(xr6_text) - 1);
    close(fd);
}
