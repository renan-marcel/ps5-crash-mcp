/*
 * C POSIX/FreeBSD shim for ps5-crashd (PS5 Crash & /dev/klog Inspector).
 * Scans safe PS5 crash/log directories, reads bounded report slices without
 * path traversal, and tails /dev/klog strictly in O_NONBLOCK mode.
 */
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
    uint32_t root_idx;
    uint32_t _pad;
    uint64_t size_bytes;
    int64_t mtime_sec;
    char name[64];
} Ps5CrashReport;

static const char *const k_root_names[4] = {
    "crash",
    "temp",
    "local",
    "launcher",
};

static const char *const k_root_dirs[4] = {
    "/data/crash",
    "/user/temp",
    "/data/ps5-crash-mcp",
    "/data/ps5launcher",
};

static int str_contains_ci(const char *hay, const char *needle) {
    if (!needle || !needle[0]) return 1;
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return 1;
    }
    return 0;
}

static int is_safe_filename(const char *name) {
    if (!name || !name[0] || name[0] == '.') return 0;
    if (strcasecmp(name, "pin.txt") == 0) return 0;
    size_t len = strlen(name);
    if (len >= 64) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)name[i];
        if (c == '/' || c == '\\') return 0;
        if (c == '.' && i + 1 < len && name[i + 1] == '.') return 0;
        if (!isalnum(c) && c != '.' && c != '-' && c != '_') return 0;
    }
    return 1;
}

static int is_interesting_ext(const char *name) {
    const char *dot = strrchr(name, '.');
    if (!dot) return 0;
    return strcasecmp(dot, ".txt") == 0 ||
           strcasecmp(dot, ".log") == 0 ||
           strcasecmp(dot, ".dmp") == 0 ||
           strcasecmp(dot, ".core") == 0 ||
           strcasecmp(dot, ".crash") == 0 ||
           strcasecmp(dot, ".json") == 0;
}

uint32_t ps5_crash_list_reports(const char *search,
                                Ps5CrashReport *out,
                                uint32_t max_out,
                                uint32_t *total_out) {
    Ps5CrashReport buf[64];
    uint32_t count = 0;
    uint32_t total = 0;

    for (uint32_t r = 0; r < 4; r++) {
        DIR *d = opendir(k_root_dirs[r]);
        if (!d) continue;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (!is_safe_filename(de->d_name)) continue;
            if (!is_interesting_ext(de->d_name)) continue;
            if (search && search[0] &&
                !str_contains_ci(de->d_name, search) &&
                !str_contains_ci(k_root_names[r], search)) {
                continue;
            }
            char full[256];
            int n = snprintf(full, sizeof(full), "%s/%s", k_root_dirs[r], de->d_name);
            if (n <= 0 || (size_t)n >= sizeof(full)) continue;
            struct stat st;
            if (stat(full, &st) != 0 || !S_ISREG(st.st_mode)) continue;
            total++;
            if (count < 64) {
                memset(&buf[count], 0, sizeof(buf[count]));
                buf[count].root_idx = r;
                buf[count].size_bytes = (uint64_t)st.st_size;
                buf[count].mtime_sec = (int64_t)st.st_mtime;
                strncpy(buf[count].name, de->d_name, sizeof(buf[count].name) - 1);
                count++;
            }
        }
        closedir(d);
    }

    if (total_out) *total_out = total;
    if (!out || max_out == 0) return 0;

    /* Insertion sort descending by mtime_sec (newest first). */
    for (uint32_t i = 1; i < count; i++) {
        Ps5CrashReport key = buf[i];
        int32_t j = (int32_t)i - 1;
        while (j >= 0 && buf[j].mtime_sec < key.mtime_sec) {
            buf[j + 1] = buf[j];
            j--;
        }
        buf[j + 1] = key;
    }

    uint32_t ret = count < max_out ? count : max_out;
    memcpy(out, buf, (size_t)ret * sizeof(Ps5CrashReport));
    return ret;
}

int32_t ps5_crash_read_report_slice(uint32_t root_idx,
                                    const char *filename,
                                    uint64_t offset,
                                    uint8_t *out_buf,
                                    uint32_t max_bytes,
                                    uint64_t *file_size_out) {
    if (root_idx >= 4 || !is_safe_filename(filename) || !out_buf || max_bytes == 0) {
        return -EINVAL;
    }
    char full[256];
    int n = snprintf(full, sizeof(full), "%s/%s", k_root_dirs[root_idx], filename);
    if (n <= 0 || (size_t)n >= sizeof(full)) return -ENAMETOOLONG;

    int fd = open(full, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return -errno;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    if (file_size_out) *file_size_out = (uint64_t)st.st_size;

    if (offset >= (uint64_t)st.st_size) {
        close(fd);
        return 0;
    }
    if (lseek(fd, (off_t)offset, SEEK_SET) < 0) {
        int e = errno;
        close(fd);
        return -e;
    }

    uint32_t total = 0;
    while (total < max_bytes) {
        ssize_t r = read(fd, out_buf + total, max_bytes - total);
        if (r > 0) {
            total += (uint32_t)r;
        } else if (r == 0) {
            break;
        } else {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            int e = errno;
            close(fd);
            return total > 0 ? (int32_t)total : -e;
        }
    }
    close(fd);
    return (int32_t)total;
}

int32_t ps5_crash_klog_available(void) {
    int fd = open("/dev/klog", O_RDONLY | O_NONBLOCK);
    if (fd < 0) return 0;
    close(fd);
    return 1;
}

/*
 * Check if ps5-logd (unified /dev/klog owner on :9100) is active OR /dev/klog
 * is already held by another reader (EBUSY).
 * Returns: 0 = free, 1 = port 9100 active, 2 = /dev/klog EBUSY.
 */
int32_t ps5_crash_detect_logd_or_busy(void) {
    /* 1. Probe 127.0.0.1:9100 with a short non-blocking TCP connect (250 ms). */
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s >= 0) {
        int flags = fcntl(s, F_GETFL, 0);
        if (flags >= 0) (void)fcntl(s, F_SETFL, flags | O_NONBLOCK);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(9100);
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int rc = connect(s, (struct sockaddr *)&sa, sizeof(sa));
        int active = 0;
        if (rc == 0) {
            active = 1;
        } else if (errno == EINPROGRESS) {
            struct pollfd pfd;
            pfd.fd = s;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            if (poll(&pfd, 1, 250) > 0) {
                int soerr = 0;
                socklen_t len = sizeof(soerr);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, &soerr, &len) == 0 && soerr == 0) {
                    active = 1;
                }
            }
        }
        close(s);
        if (active) return 1;
    }

    /* 2. Probe /dev/klog for EBUSY (single-reader lock held by another process). */
    int fd = open("/dev/klog", O_RDONLY | O_NONBLOCK);
    if (fd < 0) {
        if (errno == EBUSY) return 2;
        return 0;
    }
    close(fd);
    return 0;
}

/*
 * Drain /dev/klog in strictly non-blocking mode, retaining the final `max_bytes`
 * in a small ring buffer so we return the freshest kernel/app output without
 * ever blocking the daemon loop.
 */
int32_t ps5_crash_read_klog_tail(uint8_t *out_buf, uint32_t max_bytes) {
    if (!out_buf || max_bytes == 0) return -EINVAL;
    if (max_bytes > 4096) max_bytes = 4096;

    int fd = open("/dev/klog", O_RDONLY | O_NONBLOCK);
    if (fd < 0) return -errno;

    uint8_t ring[4096];
    uint32_t write_pos = 0;
    uint32_t filled = 0;
    uint8_t tmp[512];

    for (int iter = 0; iter < 64; iter++) {
        ssize_t r = read(fd, tmp, sizeof(tmp));
        if (r > 0) {
            for (ssize_t i = 0; i < r; i++) {
                ring[write_pos] = tmp[i];
                write_pos = (write_pos + 1) % max_bytes;
                if (filled < max_bytes) filled++;
            }
        } else if (r == 0) {
            break;
        } else {
            if (errno == EINTR) continue;
            break; /* EAGAIN / EWOULDBLOCK: drained cleanly */
        }
    }
    close(fd);

    uint32_t start = (filled < max_bytes) ? 0 : write_pos;
    for (uint32_t i = 0; i < filled; i++) {
        out_buf[i] = ring[(start + i) % max_bytes];
    }
    return (int32_t)filled;
}
