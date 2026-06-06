#ifndef SPIDERMAP_STRING_H
#define SPIDERMAP_STRING_H

#include "types.h"

size_t   sp_strlcpy(char *dst, const char *src, size_t dstsize);
size_t   sp_strlcat(char *dst, const char *src, size_t dstsize);
char    *sp_strdup(const char *s);
char    *sp_strndup(const char *s, size_t n);

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} sp_strbuf_t;

sp_err_t sp_strbuf_init(sp_strbuf_t *sb, size_t initial_cap);
void     sp_strbuf_destroy(sp_strbuf_t *sb);
sp_err_t sp_strbuf_append(sp_strbuf_t *sb, const char *str);
sp_err_t sp_strbuf_append_n(sp_strbuf_t *sb, const char *str, size_t n);
sp_err_t sp_strbuf_appendf(sp_strbuf_t *sb, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
void     sp_strbuf_clear(sp_strbuf_t *sb);
void     sp_strbuf_trim(sp_strbuf_t *sb);
void     sp_strbuf_lower(sp_strbuf_t *sb);
void     sp_strbuf_upper(sp_strbuf_t *sb);

char   **sp_str_split(const char *str, char delim, size_t *count);
void     sp_str_split_free(char **parts, size_t count);
char    *sp_str_join(const char **parts, size_t count, const char *sep);

void     sp_str_trim(char *str);
void     sp_str_lower(char *str);
void     sp_str_upper(char *str);
bool     sp_str_glob_match(const char *pattern, const char *str);
bool     sp_str_starts_with(const char *str, const char *prefix);
bool     sp_str_ends_with(const char *str, const char *suffix);

#endif
