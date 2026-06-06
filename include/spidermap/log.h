#ifndef SPIDERMAP_LOG_H
#define SPIDERMAP_LOG_H

#include "types.h"
#include <pthread.h>
#include <stdio.h>

typedef enum {
    SP_LOG_ERROR = 0,
    SP_LOG_WARN  = 1,
    SP_LOG_INFO  = 2,
    SP_LOG_DEBUG = 3,
    SP_LOG_TRACE = 4
} sp_log_level_t;

typedef struct {
    sp_log_level_t level;
    FILE *file;
    pthread_mutex_t lock;
    sp_log_callback_t callback;
    void *callback_ud;
    bool color;
    bool initialized;
} sp_logger_t;

sp_err_t sp_log_init(sp_logger_t *log, sp_log_level_t level);
void     sp_log_destroy(sp_logger_t *log);
void     sp_log_set_level(sp_logger_t *log, sp_log_level_t level);
void     sp_log_set_file(sp_logger_t *log, FILE *f);
void     sp_log_set_callback(sp_logger_t *log, sp_log_callback_t cb, void *ud);
void     sp_log_set_color(sp_logger_t *log, bool enable);

void sp_log_msg(sp_logger_t *log, sp_log_level_t level,
                const char *file, int line, const char *fmt, ...)
    __attribute__((format(printf, 5, 6)));

const char *sp_log_level_str(sp_log_level_t level);

#define sp_log_error(log, ...) \
    sp_log_msg((log), SP_LOG_ERROR, __FILE__, __LINE__, __VA_ARGS__)
#define sp_log_warn(log, ...) \
    sp_log_msg((log), SP_LOG_WARN, __FILE__, __LINE__, __VA_ARGS__)
#define sp_log_info(log, ...) \
    sp_log_msg((log), SP_LOG_INFO, __FILE__, __LINE__, __VA_ARGS__)
#define sp_log_debug(log, ...) \
    sp_log_msg((log), SP_LOG_DEBUG, __FILE__, __LINE__, __VA_ARGS__)
#define sp_log_trace(log, ...) \
    sp_log_msg((log), SP_LOG_TRACE, __FILE__, __LINE__, __VA_ARGS__)

#endif
