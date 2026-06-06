#include "spidermap/log.h"
#include <stdarg.h>
#include <string.h>
#include <time.h>

sp_err_t sp_log_init(sp_logger_t *log, sp_log_level_t level) {
    if (!log) return SP_ERR_INVAL;
    memset(log, 0, sizeof(*log));
    log->level = level;
    log->file = stderr;
    log->color = true;
    pthread_mutex_init(&log->lock, NULL);
    log->initialized = true;
    return SP_OK;
}

void sp_log_destroy(sp_logger_t *log) {
    if (log) pthread_mutex_destroy(&log->lock);
}

void sp_log_set_level(sp_logger_t *log, sp_log_level_t level) {
    if (log) log->level = level;
}

void sp_log_set_file(sp_logger_t *log, FILE *f) {
    if (log) log->file = f ? f : stderr;
}

void sp_log_set_callback(sp_logger_t *log, sp_log_callback_t cb, void *ud) {
    if (log) { log->callback = cb; log->callback_ud = ud; }
}

void sp_log_set_color(sp_logger_t *log, bool enable) {
    if (log) log->color = enable;
}

void sp_log_msg(sp_logger_t *log, sp_log_level_t level,
                const char *file, int line, const char *fmt, ...) {
    if (!log || !log->initialized || level > log->level) return;
    if (log->callback) {
        char buf[1024];
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(buf, sizeof(buf), fmt, ap);
        va_end(ap);
        log->callback((int)level, buf, log->callback_ud);
        return;
    }
    pthread_mutex_lock(&log->lock);
    fprintf(log->file, "[%s] %s:%d: ", sp_log_level_str(level), file ? file : "?", line);
    va_list ap;
    va_start(ap, fmt);
    vfprintf(log->file, fmt, ap);
    va_end(ap);
    fprintf(log->file, "\n");
    fflush(log->file);
    pthread_mutex_unlock(&log->lock);
}

const char *sp_log_level_str(sp_log_level_t level) {
    switch (level) {
        case SP_LOG_ERROR: return "ERROR";
        case SP_LOG_WARN:  return "WARN";
        case SP_LOG_INFO:  return "INFO";
        case SP_LOG_DEBUG: return "DEBUG";
        case SP_LOG_TRACE: return "TRACE";
        default: return "?";
    }
}
