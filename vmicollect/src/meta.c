/*
 * meta.c - JSON subor s metadatami vedla kazdej snimky (.json).
 *
 * Tento subor je rozhranie medzi zberom a vsetkym, co pride po nom.
 * Su v nom presne tie cisla, ktore potrebujes na vyhodnotenie vykonu
 * (pause_ms, capture_ms, priepustnost) aj na dalsie spracovanie
 * (cesta k datam, hash, ktore stranky sa zmenili).
 *
 * JSON si zapisujeme sami - je to par riadkov a modul tak nema dalsiu
 * zavislost.
 */

#define _GNU_SOURCE
#include "vmic.h"
#include "tasks_walk.h"
#include "util.h"
#include "log.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void json_str(FILE *f, const char *s)
{
    fputc('"', f);
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
        case '"':  fputs("\\\"", f); break;
        case '\\': fputs("\\\\", f); break;
        case '\n': fputs("\\n", f);  break;
        case '\r': fputs("\\r", f);  break;
        case '\t': fputs("\\t", f);  break;
        default:
            if (c < 0x20) fprintf(f, "\\u%04x", c);
            else          fputc(c, f);
        }
    }
    fputc('"', f);
}

/* comm procesu su bajty, nie UTF-8 (prctl PR_SET_NAME prijme hocico).
   Mimo tlacitelneho ASCII ide kazdy bajt ako \u00XX, takze JSON je vzdy
   platny a povodne bajty sa daju vratit cez latin-1. */
static void json_comm(FILE *f, const char *s)
{
    fputc('"', f);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\')     fprintf(f, "\\%c", c);
        else if (c < 0x20 || c > 0x7e) fprintf(f, "\\u%04x", c);
        else                           fputc(c, f);
    }
    fputc('"', f);
}

/* Vrstva "tasks_walk": prechod init_task.tasks hned po citani (tasks_walk.c).
   task_va je retazec, lebo 64-bitova VA sa do cisla JSON (double) nezmesti. */
static void tasks_walk_emit(FILE *f, const vmic_tasks_walk_t *tw)
{
    fprintf(f, ",\n  \"tasks_walk\": {\n");
    fprintf(f, "    \"schema\": \"vmicollect/tasks-walk/1\",\n");
    fprintf(f, "    \"consistent\": %s,\n", tw->consistent ? "true" : "false");
    if (tw->skipped[0]) {
        fprintf(f, "    \"skipped\": "); json_str(f, tw->skipped); fprintf(f, ",\n");
    }
    if (tw->has_pob)
        fprintf(f, "    \"page_offset_base\": \"0x%" PRIx64 "\",\n", tw->page_offset_base);
    else
        fprintf(f, "    \"page_offset_base\": null,\n");
    fprintf(f, "    \"attempts\": [");
    for (size_t i = 0; i < tw->attempt_count; i++) {
        const vmic_tw_attempt_t *a = &tw->attempts[i];
        fprintf(f, "%s{\"duration_us\": %" PRIu64 ", \"reads\": %" PRIu64
                   ", \"nodes\": %" PRIu64 ", \"stop\": ",
                i ? ", " : "", a->duration_us, a->reads, a->nodes);
        if (a->stop[0]) json_str(f, a->stop); else fputs("null", f);
        fputc('}', f);
    }
    fprintf(f, "],\n");
    fprintf(f, "    \"nodes\": [");
    for (size_t i = 0; i < tw->node_count; i++) {
        const vmic_tw_node_t *n = &tw->nodes[i];
        fprintf(f, "%s\n      [\"0x%" PRIx64 "\", %d, %d, ", i ? "," : "",
                n->task_va, (int)n->pid, (int)n->tgid);
        json_comm(f, n->comm);
        fprintf(f, ", %s]", n->kernel_thread ? "true" : "false");
    }
    fprintf(f, "%s]\n  }", tw->node_count ? "\n    " : "");
}

static int meta_path(const vmic_snapshot_t *s, char *path, size_t n)
{
    char name[VMIC_NAME_MAX + 16];
    snprintf(name, sizeof(name), "%s.json", s->id);
    return vmic_join(path, n, s->cfg->dir, name) == 0 ? VMIC_OK : VMIC_ERR;
}

static void meta_emit(FILE *f, const vmic_snapshot_t *s, const char *hash_hex);

int vmic_meta_write(const vmic_snapshot_t *s, char *out_path, size_t n)
{
    char path[VMIC_PATH_MAX];
    if (meta_path(s, path, sizeof(path)) != VMIC_OK) return VMIC_ERR;

    FILE *f = fopen(path, "we");
    if (!f) {
        LOGE("meta: nedaji sa vytvorit '%s': %s", path, strerror(errno));
        return VMIC_ERR;
    }
    char hex[VMIC_SHA256_BYTES * 2 + 1] = "";
    if (s->has_hash) vmic_hex(s->sha256, VMIC_SHA256_BYTES, hex);
    meta_emit(f, s, hex);
    int err = ferror(f);
    if (fclose(f) != 0 || err) {
        LOGE("meta: zapis '%s' zlyhal", path);
        return VMIC_ERR;
    }
    if (out_path) snprintf(out_path, n, "%s", path);
    return VMIC_OK;
}

int vmic_meta_render(const vmic_snapshot_t *s, const char *hash_hex,
                     char **buf, size_t *len, char *out_path, size_t n)
{
    char path[VMIC_PATH_MAX];
    if (meta_path(s, path, sizeof(path)) != VMIC_OK) return VMIC_ERR;
    *buf = NULL;
    FILE *f = open_memstream(buf, len);
    if (!f) return VMIC_FATAL;
    meta_emit(f, s, hash_hex);
    int err = ferror(f);
    if (fclose(f) != 0 || err) {
        free(*buf);
        *buf = NULL;
        return VMIC_ERR;
    }
    if (out_path) snprintf(out_path, n, "%s", path);
    return VMIC_OK;
}

static void meta_emit(FILE *f, const vmic_snapshot_t *s, const char *hex)
{
    const vmic_config_t *cfg = s->cfg;

    char iso[48];
    vmic_ts_iso(iso, sizeof(iso), &s->wall);

    double mbps = (s->stats.read_seconds > 0.0)
        ? ((double)s->stats.bytes_read / (1024.0 * 1024.0)) / s->stats.read_seconds
        : 0.0;

    fprintf(f, "{\n");
    fprintf(f, "  \"schema\": \"vmicollect/1\",\n");
    fprintf(f, "  \"version\": \"%s\",\n", VMIC_VERSION);
    fprintf(f, "  \"seq\": %" PRIu64 ",\n", s->seq);
    fprintf(f, "  \"id\": ");        json_str(f, s->id);   fprintf(f, ",\n");
    fprintf(f, "  \"path\": ");      json_str(f, s->path); fprintf(f, ",\n");
    fprintf(f, "  \"timestamp\": "); json_str(f, iso);     fprintf(f, ",\n");
    fprintf(f, "  \"timestamp_unix\": %lld.%03ld,\n",
            (long long)s->wall.tv_sec, s->wall.tv_nsec / 1000000L);

    /* --- cielova VM --- */
    fprintf(f, "  \"vm\": {\n");
    fprintf(f, "    \"domain\": ");  json_str(f, s->vm->domain);  fprintf(f, ",\n");
    fprintf(f, "    \"backend\": "); json_str(f, s->vm->backend); fprintf(f, ",\n");
    if (s->vm->has_vmid)
        fprintf(f, "    \"vmid\": %" PRIu64 ",\n", s->vm->vmid);
    if (s->vm->has_memsize)
        fprintf(f, "    \"memsize\": %" PRIu64 ",\n", s->vm->memsize);
    if (s->vm->has_max_paddr)
        fprintf(f, "    \"max_paddr\": %" PRIu64 ",\n", s->vm->max_paddr);
    if (s->vm->has_vcpus)
        fprintf(f, "    \"num_vcpus\": %u,\n", s->vm->num_vcpus);
    fprintf(f, "    \"address_width\": %u,\n", s->vm->address_width);
    fprintf(f, "    \"page_mode\": "); json_str(f, s->vm->page_mode);
    fprintf(f, "\n  },\n");

    /* --- ako sa zbieralo (a co to stalo) --- */
    fprintf(f, "  \"capture\": {\n");
    fprintf(f, "    \"regions\": [");
    for (size_t i = 0; i < cfg->region_count; i++)
        fprintf(f, "%s{\"start\": %" PRIu64 ", \"size\": %" PRIu64 "}",
                i ? ", " : "", cfg->regions[i].start, cfg->regions[i].size);
    fprintf(f, "],\n");
    fprintf(f, "    \"chunk_size\": %zu,\n", cfg->chunk_size);
    /* to, co sa NAOZAJ stalo - backend bez pause() VM nezastavi, aj ked
       to config ziada */
    fprintf(f, "    \"paused\": %s,\n", s->paused ? "true" : "false");
    fprintf(f, "    \"pause_ms\": %.3f,\n", s->pause_ms);
    fprintf(f, "    \"pause_exceeded\": %s,\n", s->pause_exceeded ? "true" : "false");
    /* Vyznam casov pri zapise mimo cyklu (output.async, verzia 1.1) je
       v vmic.h pri vmic_snapshot_t.async_write. */
    fprintf(f, "    \"capture_ms\": %.3f,\n", s->capture_ms);
    fprintf(f, "    \"backend_read_ms\": %.3f,\n", s->backend_read_ms);
    /* prechod zoznamu procesov je samostatny cas, v capture_ms nie je */
    if (s->tasks_walk)
        fprintf(f, "    \"tasks_walk_ms\": %.3f,\n", s->tasks_walk_ms);
    fprintf(f, "    \"begin_ms\": %.3f,\n", s->begin_ms);
    fprintf(f, "    \"queue_wait_ms\": %.3f,\n", s->queue_wait_ms);
    fprintf(f, "    \"rusage\": {\"majflt\": %" PRIu64 ", \"minflt\": %" PRIu64
               ", \"nvcsw\": %" PRIu64 ", \"nivcsw\": %" PRIu64 ", \"cpu_ms\": %.3f},\n",
            s->ru_majflt, s->ru_minflt, s->ru_nvcsw, s->ru_nivcsw, s->ru_cpu_ms);
    fprintf(f, "    \"write_ms\": %.3f,\n", s->write_ms);
    fprintf(f, "    \"total_ms\": %.3f\n", s->total_ms);
    fprintf(f, "  },\n");

    /* --- surove pocitadla --- */
    fprintf(f, "  \"stats\": {\n");
    fprintf(f, "    \"bytes_requested\": %" PRIu64 ",\n", s->stats.bytes_requested);
    fprintf(f, "    \"bytes_read\": %" PRIu64 ",\n", s->stats.bytes_read);
    fprintf(f, "    \"chunks\": %" PRIu64 ",\n", s->stats.chunks);
    fprintf(f, "    \"read_errors\": %" PRIu64 ",\n", s->stats.read_errors);
    fprintf(f, "    \"filled_zero\": %" PRIu64 ",\n", s->stats.filled_zero);
    fprintf(f, "    \"read_mib_s\": %.2f\n", mbps);
    fprintf(f, "  },\n");

    /* --- planovac (blok A8): meskanie tohto cyklu a zmeskane sloty
           PRED nim - tak ma dlhy beh evidenciu pri kazdej vzorke, nie len
           v zaverecnom logu --- */
    fprintf(f, "  \"sched\": {\"lateness_s\": %.6f, \"skipped_before\": "
               "%" PRIu64 "},\n",
            s->sched_lateness_s, s->sched_skipped_before);

    /* --- vysledok --- */
    fprintf(f, "  \"output\": {\n");
    fprintf(f, "    \"writer\": ");  json_str(f, cfg->writer); fprintf(f, ",\n");
    fprintf(f, "    \"full\": %s,\n", s->is_full ? "true" : "false");
    fprintf(f, "    \"fsync\": %s,\n", cfg->fsync ? "true" : "false");
    fprintf(f, "    \"async\": %s,\n", s->async_write ? "true" : "false");
    fprintf(f, "    \"mlock\": %s,\n", cfg->mlock ? "true" : "false");
    if (s->async_write) {
        fprintf(f, "    \"queue_pool_bytes\": %" PRIu64 ",\n", s->queue_pool_bytes);
        fprintf(f, "    \"queue_jobs\": %" PRIu64 ",\n", s->queue_jobs);
        fprintf(f, "    \"queue_bytes\": %" PRIu64 ",\n", s->queue_bytes);
        fprintf(f, "    \"sha_ms\": %.3f,\n", s->sha_ms);
        fprintf(f, "    \"data_closed_ms\": %.3f,\n", s->data_closed_ms);
    }
    if (s->chain_id)
        fprintf(f, "    \"chain_id\": %" PRIu64 ",\n", s->chain_id);
    fprintf(f, "    \"bytes_logical\": %" PRIu64 ",\n", s->bytes_logical);
    fprintf(f, "    \"bytes_on_disk\": %" PRIu64 ",\n", s->bytes_on_disk);
    if (s->pages_total) {
        fprintf(f, "    \"pages_total\": %" PRIu64 ",\n", s->pages_total);
        fprintf(f, "    \"pages_changed\": %" PRIu64 ",\n", s->pages_changed);
        fprintf(f, "    \"page_size\": %u,\n", cfg->delta_page_size);
        fprintf(f, "    \"changed_ratio\": %.6f,\n",
                (double)s->pages_changed / (double)s->pages_total);
    }
    fprintf(f, "    \"sha256_covers_file\": %s,\n",
            s->hash_covers_file ? "true" : "false");
    fprintf(f, "    \"hash_deferred\": %s,\n", s->hash_deferred ? "true" : "false");
    fprintf(f, "    \"sha256\": "); json_str(f, hex);
    fprintf(f, "\n  }");

    /* --- per-bin priznakovy vektor ------------------------------- */
    /*
     * Blok je tu iba vtedy, ked vektor naozaj vznikol a presiel kontrolou
     * invariantu (pozri perbin.c). Jeho chybanie je teda informacia, nie
     * detail formatu - nikdy sa nedopisuje prazdny alebo nulovy vektor.
     *
     * `entropy_mean` sa vypisuje iba pri zapnutej entropii. Ked je
     * [features].entropy vypnuta, kluc v objekte binu NIE JE - nula by sa
     * nedala odlisit od naozaj nulovej entropie. To, ze sa bin nezmenil,
     * hovori `has_changed`; entropy_mean je vtedy 0 a je to definovane.
     */
    if (s->features && s->features->bins_total) {
        const vmic_features_t *ft = s->features;
        fprintf(f, ",\n  \"features\": {\n");
        fprintf(f, "    \"schema\": \"hyptcn3/perbin/1\",\n");
        fprintf(f, "    \"bin_bytes\": %" PRIu64 ",\n", ft->bin_bytes);
        fprintf(f, "    \"page_size\": %u,\n", ft->page_size);
        fprintf(f, "    \"entropy\": %s,\n", ft->entropy ? "true" : "false");
        fprintf(f, "    \"compute_ms\": %.3f,\n", ft->compute_ms);
        fprintf(f, "    \"bins_total\": %zu,\n", ft->bins_total);
        /* Oblasti, nad ktorymi biny vznikli. Bez nich sa z ulozenej snimky
           neda overit, ze bin nesiaha do diery vo fyzickom priestore.
           Nevolaju sa "memslots" zamerne: su to EFEKTIVNE oblasti zberu
           odvodene z memslotov, pricom susediace su zlucene - pri tejto VM
           10 memslotov dava 5 oblasti. Nazvat ich memslotmi by znamenalo
           tvrdit o sidecari nieco, co v nom nie je. */
        fprintf(f, "    \"regions\": [");
        for (size_t i = 0; i < ft->region_count; i++)
            fprintf(f, "%s{\"gpa\": %" PRIu64 ", \"bytes\": %" PRIu64 "}",
                    i ? ", " : "", ft->regions[i].start, ft->regions[i].size);
        fprintf(f, "],\n");
        fprintf(f, "    \"bins\": [\n");
        for (size_t i = 0; i < ft->bins_total; i++) {
            const vmic_bin_t *b = &ft->bins[i];
            double denom = (double)b->pages_total;
            fprintf(f, "      {\"bin\": %" PRIu64 ", \"gpa\": %" PRIu64
                       ", \"pages_total\": %" PRIu64
                       ", \"pages_changed\": %" PRIu64
                       ", \"changed_ratio\": %.6f, \"zero_ratio\": %.6f",
                    b->bin, b->gpa, b->pages_total, b->pages_changed,
                    denom > 0.0 ? (double)b->pages_changed / denom : 0.0,
                    denom > 0.0 ? (double)b->pages_zero / denom : 0.0);
            if (ft->entropy)
                fprintf(f, ", \"entropy_mean\": %.6f",
                        b->pages_changed
                            ? b->entropy_sum / (double)b->pages_changed : 0.0);
            fprintf(f, ", \"has_changed\": %d}%s\n",
                    b->pages_changed ? 1 : 0,
                    (i + 1 < ft->bins_total) ? "," : "");
        }
        fprintf(f, "    ]\n  }");
    }
    /* Iba pri zapnutom [tasks_walk] - inak je sidecar bajt po bajte taky
       ako pred jeho zavedenim. */
    if (s->tasks_walk)
        tasks_walk_emit(f, s->tasks_walk);
    fprintf(f, "\n}\n");
}

/* ------------------------------------------------------------------ */
/* Alarm (blok A6): alarm.json = posledny, alarms.jsonl = historia     */
/* ------------------------------------------------------------------ */

/* Kompaktny jedno-riadkovy JSON objekt alarmu (bez konca riadku). */
static void alarm_fprint(FILE *f, const vmic_alarm_t *a)
{
    struct timespec ts = {
        (time_t)(a->ts_unix_ms / 1000ull),
        (long)(a->ts_unix_ms % 1000ull) * 1000000L,
    };
    char iso[48];
    vmic_ts_iso(iso, sizeof(iso), &ts);

    fprintf(f, "{\"schema\": \"hyptcn3/alarm/1\", ");
    fprintf(f, "\"timestamp\": "); json_str(f, iso);
    fprintf(f, ", \"timestamp_unix_ms\": %" PRIu64, a->ts_unix_ms);
    fprintf(f, ", \"seq\": %" PRIu64, a->seq);
    fprintf(f, ", \"chain_id\": %" PRIu64, a->chain_id);
    fprintf(f, ", \"zdroj\": "); json_str(f, a->zdroj);
    fprintf(f, ", \"score\": %.6g", a->score);
    fprintf(f, ", \"top_bins\": [");
    for (size_t i = 0; i < a->top_bins_n && i < VMIC_ALARM_TOPBINS; i++)
        fprintf(f, "%s%" PRIu64, i ? ", " : "", a->top_bins[i]);
    fprintf(f, "], \"invariants\": ");
    json_str(f, a->invariants);
    fprintf(f, "}");
}

int vmic_alarm_write(const char *dir, const vmic_alarm_t *a)
{
    char path[VMIC_PATH_MAX];

    /* posledny alarm - prehliadne ho clovek aj skript bez prehladavania */
    if (vmic_join(path, sizeof(path), dir, "alarm.json") != 0) return VMIC_ERR;
    FILE *f = fopen(path, "we");
    if (!f) {
        LOGE("alarm: nedaji sa vytvorit '%s': %s", path, strerror(errno));
        return VMIC_ERR;
    }
    alarm_fprint(f, a);
    fputc('\n', f);
    int err = ferror(f);
    if (fclose(f) != 0 || err) {
        LOGE("alarm: zapis '%s' zlyhal", path);
        return VMIC_ERR;
    }

    /* historia - kazdy alarm jeden riadok, append je atomicky dost na to,
       aby sa riadky nemiesali */
    if (vmic_join(path, sizeof(path), dir, "alarms.jsonl") != 0) return VMIC_ERR;
    f = fopen(path, "ae");
    if (!f) {
        LOGE("alarm: nedaji sa dopisat do '%s': %s", path, strerror(errno));
        return VMIC_ERR;
    }
    alarm_fprint(f, a);
    fputc('\n', f);
    err = ferror(f);
    if (fclose(f) != 0 || err) {
        LOGE("alarm: zapis '%s' zlyhal", path);
        return VMIC_ERR;
    }
    return VMIC_OK;
}
