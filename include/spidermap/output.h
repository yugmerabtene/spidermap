#ifndef SPIDERMAP_OUTPUT_H
#define SPIDERMAP_OUTPUT_H

#include "types.h"
#include <stdio.h>
#include <pthread.h>

typedef enum {
    SP_JSON_PRETTY = 0,
    SP_JSON_COMPACT
} sp_json_style_t;

typedef struct {
    sp_output_format_t format;
    sp_json_style_t    json_style;
    FILE              *fp;
    bool               owns_fp;
    bool               header_written;
    bool               first_host;
    size_t             host_count;
    size_t             port_count;
    pthread_mutex_t    lock;
    bool               color;
    int64_t            start_time;
} sp_output_writer_t;

sp_err_t sp_output_create(sp_output_writer_t **out, sp_output_format_t fmt,
                          const char *path);
sp_err_t sp_output_create_fp(sp_output_writer_t **out, sp_output_format_t fmt,
                             FILE *fp);
sp_err_t sp_output_set_json_style(sp_output_writer_t *out, sp_json_style_t style);
sp_err_t sp_output_set_color(sp_output_writer_t *out, bool enable);

sp_err_t sp_output_write_header(sp_output_writer_t *out,
                                const sp_scan_result_t *result);
sp_err_t sp_output_write_host(sp_output_writer_t *out,
                              const sp_host_result_t *host);
sp_err_t sp_output_write_footer(sp_output_writer_t *out,
                                const sp_scan_result_t *result);
sp_err_t sp_output_write_result(sp_output_writer_t *out,
                                const sp_scan_result_t *result);

sp_err_t sp_output_flush(sp_output_writer_t *out);
void     sp_output_destroy(sp_output_writer_t *out);

sp_err_t sp_output_json_write_header(sp_output_writer_t *out,
                                     const sp_scan_result_t *result);
sp_err_t sp_output_json_write_host(sp_output_writer_t *out,
                                   const sp_host_result_t *host);
sp_err_t sp_output_json_write_footer(sp_output_writer_t *out,
                                     const sp_scan_result_t *result);

sp_err_t sp_output_xml_write_header(sp_output_writer_t *out,
                                    const sp_scan_result_t *result);
sp_err_t sp_output_xml_write_host(sp_output_writer_t *out,
                                  const sp_host_result_t *host);
sp_err_t sp_output_xml_write_footer(sp_output_writer_t *out,
                                    const sp_scan_result_t *result);

sp_err_t sp_output_csv_write_header(sp_output_writer_t *out,
                                    const sp_scan_result_t *result);
sp_err_t sp_output_csv_write_host(sp_output_writer_t *out,
                                  const sp_host_result_t *host);
sp_err_t sp_output_csv_write_footer(sp_output_writer_t *out,
                                    const sp_scan_result_t *result);

sp_err_t sp_output_text_write_header(sp_output_writer_t *out,
                                     const sp_scan_result_t *result);
sp_err_t sp_output_text_write_host(sp_output_writer_t *out,
                                   const sp_host_result_t *host);
sp_err_t sp_output_text_write_footer(sp_output_writer_t *out,
                                     const sp_scan_result_t *result);

sp_err_t sp_output_ndjson_write_host(sp_output_writer_t *out,
                                     const sp_host_result_t *host);
sp_err_t sp_output_ndjson_write_scan(sp_output_writer_t *out,
                                     const sp_scan_result_t *result);

#endif
