/*
 * tasks_walk.c - prechod zoznamu procesov hosta init_task.tasks cez read_pa.
 *
 * Preco to vobec existuje, je v tasks_walk.h. Tu je iba mechanika:
 *
 *   pokus:  pob  = u64 na [tasks_walk].page_offset_base_pa
 *           head = init_task_va + off_tasks
 *           link = u64 na init_task_pa + off_tasks          (tasks.next)
 *           kym link != head:
 *               uzol VA = link - off_tasks, PA = VA - pob
 *               jedno citanie useku s tasks, pid, tgid, comm, mm
 *               link = tasks.next uzla
 *
 * init_task aj page_offset_base su v obraze jadra, nie v priamom mapovani,
 * preto ich fyzicke adresy pocita runner (z kallsyms a iomem hosta) a sem
 * prichadzaju hotove. Pri KASLR sa page_offset_base meni pri kazdom
 * nabehnuti hosta - preto sa cita v KAZDOM pokuse, nie raz z configu.
 * Vsetky ostatne uzly su v priamom mapovani, ktore je linearne: GPA = VA -
 * page_offset_base, a usek task_struct sa da precitat jednym volanim.
 *
 * Pokus, ktory sa neuzavrie, sa zastavi s kratkym dovodom (rovnake texty,
 * ake pouziva offline parser) a cely prechod sa zopakuje. VM sa nikdy
 * nepozastavuje: cely pokus trva milisekundy, takze sanca, ze ho prerusi
 * fork/exit, je o rady mensia nez pri citani cez celu snimku.
 */

#define _GNU_SOURCE
#include "tasks_walk.h"
#include "log.h"
#include "util.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct vmic_tw_walker {
    const vmic_config_t *cfg;
    vmic_tasks_walk_t    res;
    uint8_t             *buf;            /* usek jedneho task_struct       */
    uint64_t             lo, hi;         /* usek = [lo, hi) od zaciatku    */
    uint64_t            *seen;           /* mnozina navstivenych odkazov   */
    size_t               seen_cap;       /* mocnina 2, aspon 2 * limit     */
};

/* kanonicka VA jadra: hornych 17 bitov su jednotky */
static bool kernel_va(uint64_t v)
{
    return (v >> 47) == 0x1ffffu;
}

static uint64_t mono_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static uint64_t get_u64(const uint8_t *p)
{
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static int32_t get_i32(const uint8_t *p)
{
    int32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

int vmic_tw_create(vmic_tw_walker_t **out, const vmic_config_t *cfg)
{
    *out = NULL;
    vmic_tw_walker_t *w = calloc(1, sizeof(*w));
    if (!w) return VMIC_FATAL;
    w->cfg = cfg;

    /* usek, ktory pokryje vsetky citane polia uzla naraz */
    const uint64_t off[5] = { cfg->tw_off_tasks, cfg->tw_off_pid, cfg->tw_off_tgid,
                              cfg->tw_off_comm, cfg->tw_off_mm };
    const uint64_t len[5] = { 8, 4, 4, VMIC_TW_COMM, 8 };
    w->lo = UINT64_MAX;
    w->hi = 0;
    for (int i = 0; i < 5; i++) {
        if (off[i] < w->lo) w->lo = off[i];
        if (off[i] + len[i] > w->hi) w->hi = off[i] + len[i];
    }

    w->seen_cap = 16;
    while (w->seen_cap < 2 * cfg->tw_limit) w->seen_cap <<= 1;

    w->buf  = malloc(w->hi - w->lo);
    w->seen = calloc(w->seen_cap, sizeof(*w->seen));
    w->res.nodes = calloc(cfg->tw_limit, sizeof(*w->res.nodes));
    if (!w->buf || !w->seen || !w->res.nodes) {
        LOGE("tasks_walk: nedostatok pamate (%" PRIu64 " uzlov)", cfg->tw_limit);
        vmic_tw_destroy(w);
        return VMIC_FATAL;
    }
    *out = w;
    return VMIC_OK;
}

void vmic_tw_destroy(vmic_tw_walker_t *w)
{
    if (!w) return;
    free(w->buf);
    free(w->seen);
    free(w->res.nodes);
    free(w);
}

/* Vlozi odkaz do mnoziny; false = uz v nej bol. Nula sa nevyskytne
   (odkaz presiel kontrolou kanonickej VA jadra). */
static bool seen_add(vmic_tw_walker_t *w, uint64_t link)
{
    size_t mask = w->seen_cap - 1;
    size_t i = (size_t)(((link >> 3) * 0x9E3779B97F4A7C15ull) >> 20) & mask;
    while (w->seen[i]) {
        if (w->seen[i] == link) return false;
        i = (i + 1) & mask;
    }
    w->seen[i] = link;
    return true;
}

static bool rd(vmic_backend_t *b, vmic_tw_attempt_t *a, uint64_t pa, void *buf, size_t len)
{
    a->reads++;
    int64_t n = b->ops->read_pa(b, pa, buf, len);
    if (n != (int64_t)len) {
        snprintf(a->stop, sizeof(a->stop), "chyba citania pri 0x%" PRIx64, pa);
        return false;
    }
    return true;
}

/* Jeden pokus; true = zoznam sa uzavrel na hlave. Uzly zapisuje do
   w->res.nodes, ich pocet do a->nodes. */
static bool attempt(vmic_tw_walker_t *w, vmic_backend_t *b, uint64_t max_gpa,
                    vmic_tw_attempt_t *a)
{
    const vmic_config_t *cfg = w->cfg;
    uint8_t tmp[8];

    memset(w->seen, 0, w->seen_cap * sizeof(*w->seen));

    if (!rd(b, a, cfg->tw_page_offset_base_pa, tmp, sizeof(tmp))) return false;
    uint64_t pob = get_u64(tmp);
    w->res.page_offset_base = pob;
    w->res.has_pob = true;
    /* priame mapovanie zacina na kanonickej VA jadra zarovnanej aspon na
       1 GiB (pri KASLR je to krok PUD) */
    if (!kernel_va(pob) || (pob & 0x3fffffffull)) {
        snprintf(a->stop, sizeof(a->stop), "nerozumny page_offset_base 0x%" PRIx64, pob);
        return false;
    }

    const uint64_t head = cfg->tw_init_task_va + cfg->tw_off_tasks;
    if (!rd(b, a, cfg->tw_init_task_pa + cfg->tw_off_tasks, tmp, sizeof(tmp))) return false;
    uint64_t link = get_u64(tmp);
    const size_t span = (size_t)(w->hi - w->lo);

    for (;;) {
        if (link == head) return true;

        if (!kernel_va(link) || (link & 7u) || link < pob + cfg->tw_off_tasks ||
            (max_gpa && link - cfg->tw_off_tasks - pob + w->hi > max_gpa)) {
            snprintf(a->stop, sizeof(a->stop), "nerozumny ukazovatel 0x%" PRIx64, link);
            return false;
        }
        if (!seen_add(w, link)) {
            snprintf(a->stop, sizeof(a->stop), "cyklus v zozname");
            return false;
        }
        if (a->nodes >= cfg->tw_limit) {
            snprintf(a->stop, sizeof(a->stop), "strop %" PRIu64 " poloziek", cfg->tw_limit);
            return false;
        }

        uint64_t va = link - cfg->tw_off_tasks;
        uint64_t pa = va - pob;
        if (!rd(b, a, pa + w->lo, w->buf, span)) return false;

        /* buf[0] je bajt task_struct na offsete lo */
        const uint8_t *t = w->buf;
        const uint64_t lo = w->lo;
        int32_t pid = get_i32(t + (cfg->tw_off_pid - lo));
        if (pid < 0 || pid > VMIC_TW_PID_MAX) {
            snprintf(a->stop, sizeof(a->stop), "nerozumny pid %d", pid);
            return false;
        }
        if (!t[cfg->tw_off_comm - lo]) {
            snprintf(a->stop, sizeof(a->stop), "prazdne comm pri pid %d", pid);
            return false;
        }

        vmic_tw_node_t *n = &w->res.nodes[a->nodes++];
        n->task_va = va;
        n->pid  = pid;
        n->tgid = get_i32(t + (cfg->tw_off_tgid - lo));
        memcpy(n->comm, t + (cfg->tw_off_comm - lo), VMIC_TW_COMM);
        n->comm[VMIC_TW_COMM] = '\0';
        n->kernel_thread = get_u64(t + (cfg->tw_off_mm - lo)) == 0;

        link = get_u64(t + (cfg->tw_off_tasks - lo));
    }
}

const vmic_tasks_walk_t *vmic_tw_run(vmic_tw_walker_t *w, vmic_backend_t *b,
                                     uint64_t max_gpa)
{
    vmic_tasks_walk_t *r = &w->res;
    vmic_tw_node_t *nodes = r->nodes;
    memset(r, 0, sizeof(*r));
    r->nodes = nodes;

    if (!b->ops->random_access || !b->ops->read_pa) {
        snprintf(r->skipped, sizeof(r->skipped),
                 "backend '%s' nema nahodny pristup (read_pa)", b->ops->name);
        return r;
    }

    double t0 = vmic_now_mono();
    for (uint64_t i = 0; i < w->cfg->tw_max_attempts && i < VMIC_TW_MAX_ATTEMPTS; i++) {
        if (b->stop && *b->stop) break;
        vmic_tw_attempt_t *a = &r->attempts[r->attempt_count++];
        uint64_t u0 = mono_us();
        bool closed = attempt(w, b, max_gpa, a);
        a->duration_us = mono_us() - u0;
        if (closed) {
            r->consistent = true;
            r->node_count = (size_t)a->nodes;
            break;
        }
    }
    r->total_ms = (vmic_now_mono() - t0) * 1000.0;

    /* INFO, nie WARN: audit logov (scripts/collection_logs.py) zamieta session
       za kazde WARN mimo audit.warnings_allowed, a neuzavrete dociatanie nie je
       chyba zberu - riadok ide na pravidla nad snimkou a sidecar ho zapise
       cely (tasks_walk.consistent, attempts[].stop). */
    if (!r->consistent && r->attempt_count)
        LOGI("tasks_walk: zoznam procesov sa neuzavrel ani po %zu pokusoch "
             "(posledny: %s)", r->attempt_count,
             r->attempts[r->attempt_count - 1].stop);
    else if (r->attempt_count > 1)
        LOGD("tasks_walk: zoznam sa uzavrel az na %zu. pokus", r->attempt_count);
    return r;
}
