#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_FILE_SIZE (1024 * 1024)

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};

    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double entropy = 0.0;

    for (size_t i = 0; i < 256; i++) {
        if (freq[i] == 0)
            continue;

        double p = (double)freq[i] / (double)len;
        entropy -= p * (log(p) / log(2.0));
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    struct stat st;

    if (lstat(path, &st) == -1 || !S_ISREG(st.st_mode))
        return -1;

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd == -1)
        return -1;

    struct stat opened;
    if (fstat(fd, &opened) == -1 ||
        !S_ISREG(opened.st_mode) ||
        st.st_dev != opened.st_dev ||
        st.st_ino != opened.st_ino) {
        close(fd);
        return -1;
    }

    uint8_t buffer[MAX_FILE_SIZE];
    size_t total = 0;

    while (total < sizeof(buffer)) {
        ssize_t n = read(fd, buffer + total, sizeof(buffer) - total);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            close(fd);
            return -1;
        }

        if (n == 0)
            break;

        total += (size_t)n;
    }

    close(fd);

    if (total == 0)
        return 0;

    return shannon_entropy(buffer, total) >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *dp = opendir(dir);
    if (dp == NULL)
        return 0;

    size_t count = 0;
    size_t dir_len = strlen(dir);
    int has_slash = dir_len > 0 && dir[dir_len - 1] == '/';

    struct dirent *entry;

    while (count < max && (entry = readdir(dp)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        struct stat st;
        size_t name_len = strlen(entry->d_name);

        if (dir_len > SIZE_MAX - name_len - 2)
            continue;

        size_t path_len = dir_len + (has_slash ? 0 : 1) + name_len;

        char *full_path = malloc(path_len + 1);
        if (full_path == NULL)
            break;

        memcpy(full_path, dir, dir_len);

        size_t offset = dir_len;
        if (!has_slash)
            full_path[offset++] = '/';

        memcpy(full_path + offset, entry->d_name, name_len);
        full_path[path_len] = '\0';

        if (lstat(full_path, &st) == 0 && S_ISREG(st.st_mode) &&
            looks_encrypted(full_path, threshold) == 1) {
            flagged[count++] = full_path;
        } else {
            free(full_path);
        }
    }

    closedir(dp);
    return count;
}
