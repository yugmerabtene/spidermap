#include "spidermap/string.h"
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>

size_t sp_strlcpy(char *dst, const char *src, size_t dstsize) {
    size_t srclen = strlen(src);
    if (dstsize > 0) {
        size_t copy = srclen >= dstsize ? dstsize - 1 : srclen;
        memcpy(dst, src, copy);
        dst[copy] = '\0';
    }
    return srclen;
}

size_t sp_strlcat(char *dst, const char *src, size_t dstsize) {
    size_t dstlen = strlen(dst);
    if (dstlen >= dstsize) return dstlen + strlen(src);
    return dstlen + sp_strlcpy(dst + dstlen, src, dstsize - dstlen);
}

char *sp_strdup(const char *s) {
    if (!s) return NULL;
    size_t len = strlen(s) + 1;
    char *d = (char *)malloc(len);
    if (d) memcpy(d, s, len);
    return d;
}

char *sp_strndup(const char *s, size_t n) {
    if (!s) return NULL;
    size_t len = strlen(s);
    if (len > n) len = n;
    char *d = (char *)malloc(len + 1);
    if (d) { memcpy(d, s, len); d[len] = '\0'; }
    return d;
}

sp_err_t sp_strbuf_init(sp_strbuf_t *sb, size_t initial_cap) {
    if (!sb) return SP_ERR_INVAL;
    sb->cap = initial_cap ? initial_cap : 64;
    sb->data = (char *)malloc(sb->cap);
    if (!sb->data) return SP_ERR_NOMEM;
    sb->data[0] = '\0';
    sb->len = 0;
    return SP_OK;
}

void sp_strbuf_destroy(sp_strbuf_t *sb) {
    if (sb) { free(sb->data); memset(sb, 0, sizeof(*sb)); }
}

sp_err_t sp_strbuf_append(sp_strbuf_t *sb, const char *str) {
    return sp_strbuf_append_n(sb, str, strlen(str));
}

sp_err_t sp_strbuf_append_n(sp_strbuf_t *sb, const char *str, size_t n) {
    if (!sb || !str) return SP_ERR_INVAL;
    while (sb->len + n + 1 > sb->cap) {
        size_t newcap = sb->cap * 2;
        char *d = (char *)realloc(sb->data, newcap);
        if (!d) return SP_ERR_NOMEM;
        sb->data = d;
        sb->cap = newcap;
    }
    memcpy(sb->data + sb->len, str, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return SP_OK;
}

sp_err_t sp_strbuf_appendf(sp_strbuf_t *sb, const char *fmt, ...) {
    if (!sb || !fmt) return SP_ERR_INVAL;
    char tmp[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return SP_ERR_INVAL;
    return sp_strbuf_append_n(sb, tmp, (size_t)n);
}

void sp_strbuf_clear(sp_strbuf_t *sb) {
    if (sb) { sb->len = 0; if (sb->data) sb->data[0] = '\0'; }
}

void sp_strbuf_trim(sp_strbuf_t *sb) {
    if (!sb || !sb->data) return;
    while (sb->len > 0 && isspace((unsigned char)sb->data[sb->len - 1])) sb->len--;
    sb->data[sb->len] = '\0';
}

void sp_strbuf_lower(sp_strbuf_t *sb) {
    if (!sb || !sb->data) return;
    for (size_t i = 0; i < sb->len; i++) sb->data[i] = (char)tolower((unsigned char)sb->data[i]);
}

void sp_strbuf_upper(sp_strbuf_t *sb) {
    if (!sb || !sb->data) return;
    for (size_t i = 0; i < sb->len; i++) sb->data[i] = (char)toupper((unsigned char)sb->data[i]);
}

char **sp_str_split(const char *str, char delim, size_t *count) {
    if (!str || !count) return NULL;
    *count = 0;
    size_t cap = 8;
    char **parts = (char **)malloc(cap * sizeof(char *));
    if (!parts) return NULL;
    const char *start = str;
    for (const char *p = str; ; p++) {
        if (*p == delim || *p == '\0') {
            if (*count >= cap) { cap *= 2; parts = (char **)realloc(parts, cap * sizeof(char *)); }
            parts[*count] = sp_strndup(start, (size_t)(p - start));
            (*count)++;
            if (*p == '\0') break;
            start = p + 1;
        }
    }
    return parts;
}

void sp_str_split_free(char **parts, size_t count) {
    if (!parts) return;
    for (size_t i = 0; i < count; i++) free(parts[i]);
    free(parts);
}

char *sp_str_join(const char **parts, size_t count, const char *sep) {
    if (!parts || count == 0) return sp_strdup("");
    size_t total = 0;
    size_t seplen = sep ? strlen(sep) : 0;
    for (size_t i = 0; i < count; i++) total += strlen(parts[i]);
    total += seplen * (count > 0 ? count - 1 : 0);
    char *result = (char *)malloc(total + 1);
    if (!result) return NULL;
    result[0] = '\0';
    for (size_t i = 0; i < count; i++) {
        if (i > 0 && sep) strcat(result, sep);
        strcat(result, parts[i]);
    }
    return result;
}

void sp_str_trim(char *str) {
    if (!str) return;
    char *start = str;
    while (*start && isspace((unsigned char)*start)) start++;
    char *end = start + strlen(start) - 1;
    while (end > start && isspace((unsigned char)*end)) end--;
    size_t len = (size_t)(end - start + 1);
    memmove(str, start, len);
    str[len] = '\0';
}

void sp_str_lower(char *str) {
    if (!str) return;
    for (; *str; str++) *str = (char)tolower((unsigned char)*str);
}

void sp_str_upper(char *str) {
    if (!str) return;
    for (; *str; str++) *str = (char)toupper((unsigned char)*str);
}

bool sp_str_glob_match(const char *pattern, const char *str) {
    if (!pattern || !str) return false;
    while (*pattern) {
        if (*pattern == '*') {
            pattern++;
            if (!*pattern) return true;
            while (*str) { if (sp_str_glob_match(pattern, str)) return true; str++; }
            return false;
        }
        if (*pattern == '?' || *pattern == *str) { pattern++; str++; }
        else return false;
    }
    return *str == '\0';
}

bool sp_str_starts_with(const char *str, const char *prefix) {
    if (!str || !prefix) return false;
    return strncmp(str, prefix, strlen(prefix)) == 0;
}

bool sp_str_ends_with(const char *str, const char *suffix) {
    if (!str || !suffix) return false;
    size_t slen = strlen(str), xlen = strlen(suffix);
    return slen >= xlen && strcmp(str + slen - xlen, suffix) == 0;
}
