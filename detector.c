#define _POSIX_C_SOURCE 200809L
#include <dirent.h>
#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include "detector.h"

#define READ_LIMIT (1024 * 1024)   /* first 1 MiB only */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t count[256] = {0};
    for (size_t i = 0; i < len; i++)
        count[buf[i]]++;

    double h = 0.0;
    for (int b = 0; b < 256; b++) {
        if (count[b] == 0)
            continue;
        double p = (double)count[b] / (double)len;
        h -= p * log2(p);
    }
    return h;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    /* O_NOFOLLOW rejects symlinks; O_NONBLOCK keeps a FIFO from hanging */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(READ_LIMIT);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < READ_LIMIT) {
        ssize_t r = read(fd, buf + total, READ_LIMIT - total);
        if (r < 0) {
            free(buf);
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        total += (size_t)r;
    }
    close(fd);

    int result = 0;
    if (total > 0 && shannon_entropy(buf, total) >= threshold)
        result = 1;

    free(buf);
    return result;
}

size_t scan_dir(const char *dir, double threshold, char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t n = 0;
    struct dirent *e;
    while (n < max && (e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;

        size_t plen = strlen(dir) + 1 + strlen(e->d_name) + 1;
        char *path = malloc(plen);
        if (path == NULL)
            break;
        snprintf(path, plen, "%s/%s", dir, e->d_name);

        struct stat st;
        if (lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
            looks_encrypted(path, threshold) == 1) {
            flagged[n++] = path;      /* caller frees */
        } else {
            free(path);
        }
    }

    closedir(d);
    return n;
}
