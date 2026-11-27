/* Minimal standalone harness for the ORIGINAL local ap_normalize_path().
 * The URL unescape stage below is a simplified model, not the real httpd runtime.
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef size_t apr_size_t;
#define AP_DECLARE(type) type
#define AP_NORMALIZE_ALLOW_RELATIVE     (1u << 0)
#define AP_NORMALIZE_NOT_ABOVE_ROOT     (1u << 1)
#define AP_NORMALIZE_DECODE_UNRESERVED  (1u << 2)
#define AP_NORMALIZE_MERGE_SLASHES      (1u << 3)
#define AP_NORMALIZE_DROP_PARAMETERS    (1u << 4)
/* POSIX semantics: httpd treats backslash as a slash only on case-blind platforms. */
#ifdef CASE_BLIND_FILESYSTEM
#define IS_SLASH(s) ((s) == '/' || (s) == '\\')
#else
#define IS_SLASH(s) ((s) == '/')
#endif
#define IS_SLASH_OR_NUL(s) ((s) == '\0' || IS_SLASH(s))
#define apr_isxdigit(c) isxdigit((unsigned char)(c))
#define apr_isalnum(c) isalnum((unsigned char)(c))
#define UNRESERVED(c) (apr_isalnum(c) || ((c) && strchr("-._~", (c))))
#define TEST_CHAR(c, f) UNRESERVED(c)

static char x2c(const char *what)
{
    char digit;
    digit = (what[0] >= 'A' ? ((what[0] & 0xdf) - 'A') + 10 : (what[0] - '0'));
    digit *= 16;
    digit += (what[1] >= 'A' ? ((what[1] & 0xdf) - 'A') + 10 : (what[1] - '0'));
    return digit;
}

#include "normalize.c"

/* Model of the URL-unescaping stage. Return 400 for malformed %-escapes,
 * 404 for forbidden decoded NUL and slash, 0 otherwise. */
static int unescape(char *url, int keep_unreserved)
{
    char *readp = url, *writep = url;
    while (*readp) {
        if (*readp == '%') {
            if (!readp[1] || !readp[2] ||
                !apr_isxdigit(readp[1]) || !apr_isxdigit(readp[2])) return 400;
            char decoded = x2c(readp + 1);
            if (decoded == '\0' || IS_SLASH(decoded)) return 404;
            if (keep_unreserved && UNRESERVED(decoded)) {
                *writep++ = *readp++;
                *writep++ = *readp++;
                *writep++ = *readp++;
            } else {
                *writep++ = decoded;
                readp += 3;
            }
        } else {
            *writep++ = *readp++;
        }
    }
    *writep = '\0';
    return 0;
}

/* Detect a complete '..' segment, not merely substrings such as '/..hidden'. */
static int has_parent_segment(const char *path)
{
    while (*path) {
        if (path[0] == '.' && path[1] == '.' &&
            (path[2] == '/' || path[2] == '\0')) return 1;
        const char *slash = strchr(path, '/');
        if (!slash) break;
        path = slash + 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "legacy") &&
                      strcmp(argv[1], "keep-unreserved"))) {
        fprintf(stderr, "Usage: %s legacy|keep-unreserved\n", argv[0]);
        return 2;
    }
    const int keep = strcmp(argv[1], "keep-unreserved") == 0;
    char line[512];
    while (fgets(line, sizeof line, stdin)) {
        size_t n = strlen(line);
        if (n && line[n - 1] != '\n' && !feof(stdin)) {
            int c;
            while ((c = getchar()) != '\n' && c != EOF) {}
            fprintf(stderr, "SKIP: input path exceeds 510 bytes\n");
            continue;
        }
        line[strcspn(line, "\r\n")] = '\0';
        if (!*line) continue;
        char path[sizeof line];
        memcpy(path, line, strlen(line) + 1);
        if (!ap_normalize_path(path, AP_NORMALIZE_NOT_ABOVE_ROOT |
                                      AP_NORMALIZE_MERGE_SLASHES |
                                      AP_NORMALIZE_DECODE_UNRESERVED)) {
            printf("%-34s -> 400 rejected by normalization\n", line);
            continue;
        }
        char normalized[sizeof line];
        memcpy(normalized, path, strlen(path) + 1);
        int status = unescape(path, keep);
        const char *verdict = status == 400 ? "400 malformed escape" :
                              status == 404 ? "404 forbidden escape" :
                              has_parent_segment(path) ? "TRAVERSAL (parent segment)" : "safe";
        printf("%-34s -> normalized %-28s -> unescaped %-24s %s\n",
               line, normalized, path, verdict);
    }
    return 0;
}
