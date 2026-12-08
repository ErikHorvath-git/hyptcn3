/*
 * tasks_walk_test.c - regresny test prechodu init_task.tasks (tasks_walk.c).
 *
 * Bezi bez roota a bez VM: fake backend s nahodnym pristupom cita z
 * "RAM" hosta v pamati testu a pred kazdym read_pa vola hook, ktorym test
 * meni zoznam MEDZI citaniami - presne to, co robi fork/exit v zivej VM.
 *
 * Co sa overuje:
 *   1. UZAVRETY    zoznam par uzlov -> consistent na 1. pokus, poradie,
 *                  pid/tgid/comm, kernel_thread podla mm, pocet citani.
 *   2. OPRAVENY    cyklus v 1. pokuse, opraveny pred 2. -> consistent,
 *                  2 pokusy, stop 1. pokusu "cyklus v zozname".
 *   3. ROZTRHNUTY  uzol sa odpoji pocas 1. pokusu (LIST_POISON) ->
 *                  "nerozumny ukazovatel", 2. pokus bez neho.
 *   4. VZDY ZLE    stale zacykleny -> consistent false po presne
 *                  max_attempts pokusoch, ziadne uzly.
 *   5. ZASTAVENIA  nerozumny ukazovatel, chyba citania, strop, nerozumny
 *                  pid, prazdne comm, nerozumny page_offset_base.
 *   6. BACKEND     bez nahodneho pristupu -> nespusteny s dovodom.
 *   7. CONFIG      enabled bez kluca -> odmietnutie s menom kluca.
 *   8. SIDECAR     JSON konzistentneho aj nekonzistentneho vysledku sa da
 *                  nacitat (python3 json.load), task_va su hex retazce,
 *                  vypnuty prechod v sidecari nie je vobec. Aj end-to-end
 *                  cez zberac s backendom 'file' a writermi delta aj raw.
 *
 * Spustenie:  make test-tasks-walk
 */

#define _GNU_SOURCE
#include "vmic.h"
#include "log.h"
#include "tasks_walk.h"
#include "util.h"

#include <dirent.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MEM        (UINT64_C(8) << 20)
#define POB        UINT64_C(0xffff888000000000)     /* hodnota page_offset_base  */
#define POB_PA     UINT64_C(0x1000)                 /* kde je premenna ulozena   */
#define INIT_VA    UINT64_C(0xffffffff82a0c940)
#define INIT_PA    UINT64_C(0x2000)
#define OFF_TASKS  0x40u
#define OFF_MM     0x60u
#define OFF_PID    0x80u
#define OFF_TGID   0x84u
#define OFF_COMM   0x100u
#define SPAN_LO    OFF_TASKS                 /* najnizsi citany offset    */
#define HOLE_LO    UINT64_C(0x300000)               /* necitatelna diera         */
#define HOLE_HI    UINT64_C(0x310000)
#define HEAD       (INIT_VA + OFF_TASKS)
#define POISON1    UINT64_C(0xdead000000000100)     /* LIST_POISON1 jadra        */

static uint8_t *g_mem;
static int fail;

static void bad(const char *fmt, ...)
{
    va_list ap;
    fputs("ZLE: ", stdout);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fail = 1;
}

/* ------------------------------------------------------------------ */
/* RAM hosta a fake backend                                            */
/* ------------------------------------------------------------------ */

static uint64_t node_pa(int i) { return 0x10000ull + (uint64_t)i * 0x1000u; }
static uint64_t link_of(int i) { return POB + node_pa(i) + OFF_TASKS; }

static void put_u64(uint64_t pa, uint64_t v) { memcpy(g_mem + pa, &v, 8); }
static void put_i32(uint64_t pa, int32_t v)  { memcpy(g_mem + pa, &v, 4); }

static void set_next(int i, uint64_t link) { put_u64(node_pa(i) + OFF_TASKS, link); }

static void put_node(int i, int32_t pid, int32_t tgid, const char *comm, bool kthread)
{
    uint64_t pa = node_pa(i);
    memset(g_mem + pa, 0, 0x200);
    put_i32(pa + OFF_PID, pid);
    put_i32(pa + OFF_TGID, tgid);
    memcpy(g_mem + pa + OFF_COMM, comm, strnlen(comm, VMIC_TW_COMM));
    put_u64(pa + OFF_MM, kthread ? 0 : 0xffff888001234000ull);
}

/* Zoznam init -> 0 -> 1 -> ... -> n-1 -> init. */
static void build_list(int n)
{
    memset(g_mem, 0, MEM);
    put_u64(POB_PA, POB);
    static const char *const names[] = { "systemd", "kthreadd", "q\"\\\xe9", "bash", "sshd", "cron" };
    for (int i = 0; i < n; i++) {
        put_node(i, i == 0 ? 1 : 100 + i, i == 0 ? 1 : 100 + i, names[i % 6], i == 1);
        set_next(i, i + 1 < n ? link_of(i + 1) : HEAD);
    }
    put_u64(INIT_PA + OFF_TASKS, n ? link_of(0) : HEAD);
}

/* hook pred kazdym read_pa: test v nom meni zoznam medzi citaniami */
static void (*g_hook)(uint64_t pa);
static unsigned g_pob_reads;                 /* citania page_offset_base */

static int64_t fb_read(vmic_backend_t *b, uint64_t pa, void *buf, size_t len)
{
    (void)b;
    if (pa == POB_PA) g_pob_reads++;
    if (g_hook) g_hook(pa);
    if (pa > MEM || len > MEM - pa) return -1;
    memcpy(buf, g_mem + pa, len);
    /* diera: nuly a mensi pocet precitanych bajtov, ako read_pa backendu */
    uint64_t lo = pa > HOLE_LO ? pa : HOLE_LO;
    uint64_t hi = pa + len < HOLE_HI ? pa + len : HOLE_HI;
    if (lo < hi) {
        memset((uint8_t *)buf + (lo - pa), 0, hi - lo);
        return (int64_t)(len - (hi - lo));
    }
    return (int64_t)len;
}

static const vmic_backend_ops_t FAKE = {
    .name = "fake", .random_access = true, .ext = ".raw", .read_pa = fb_read };
static const vmic_backend_ops_t BULK = {
    .name = "bulk", .random_access = false, .ext = ".raw" };

static void tw_cfg(vmic_config_t *cfg, uint64_t limit, uint64_t attempts)
{
    vmic_config_defaults(cfg);
    cfg->tw_enable = true;
    cfg->tw_init_task_va = INIT_VA;
    cfg->tw_init_task_pa = INIT_PA;
    cfg->tw_page_offset_base_pa = POB_PA;
    cfg->tw_off_tasks = OFF_TASKS;
    cfg->tw_off_pid   = OFF_PID;
    cfg->tw_off_tgid  = OFF_TGID;
    cfg->tw_off_comm  = OFF_COMM;
    cfg->tw_off_mm    = OFF_MM;
    cfg->tw_limit = limit;
    cfg->tw_max_attempts = attempts;
}

/* Spusti prechod nad aktualnou RAM; walker sa drzi do dalsieho volania,
   aby vysledok zostal platny pre kontroly a sidecar. */
static vmic_config_t g_cfg;
static vmic_tw_walker_t *g_w;

static const vmic_tasks_walk_t *walk(uint64_t limit, uint64_t attempts,
                                     const vmic_backend_ops_t *ops)
{
    vmic_tw_destroy(g_w);
    g_w = NULL;
    tw_cfg(&g_cfg, limit, attempts);
    if (vmic_tw_create(&g_w, &g_cfg) != VMIC_OK) { bad("vmic_tw_create zlyhal"); exit(1); }
    vmic_backend_t b;
    memset(&b, 0, sizeof(b));
    b.ops = ops;
    b.cfg = &g_cfg;
    g_pob_reads = 0;
    return vmic_tw_run(g_w, &b, MEM);
}

/* jeden pokus, ktory sa zastavil s ocakavanym dovodom */
static void expect_stop(const char *what, const vmic_tasks_walk_t *r, const char *stop)
{
    if (r->consistent || r->attempt_count != 1 || r->node_count != 0)
        bad("%s: consistent %d, pokusov %zu, uzlov %zu (cakal som 0/1/0)",
            what, r->consistent, r->attempt_count, r->node_count);
    else if (strcmp(r->attempts[0].stop, stop) != 0)
        bad("%s: stop '%s', cakal som '%s'", what, r->attempts[0].stop, stop);
}

/* ------------------------------------------------------------------ */
/* Hooky pre zmeny medzi citaniami                                     */
/* ------------------------------------------------------------------ */

/* 2. pokus: cyklus 2 -> 1 sa opravi na 2 -> init */
static void hook_fix_cycle(uint64_t pa)
{
    if (pa == POB_PA && g_pob_reads == 2) set_next(2, HEAD);
}

/* 1. pokus: pri citani uzla 1 je uz odpojeny (exit) - jeho next je
   LIST_POISON1 a uzol 0 ukazuje rovno na 2 */
static void hook_unlink(uint64_t pa)
{
    if (g_pob_reads == 1 && pa == node_pa(1) + SPAN_LO) {
        set_next(1, POISON1);
        set_next(0, link_of(2));
    }
}

/* ------------------------------------------------------------------ */
/* Sidecar a jeho kontrola v pythone                                   */
/* ------------------------------------------------------------------ */

static const char PY_CHECK[] =
"import json, sys\n"
"d = json.load(open(sys.argv[1], encoding='utf-8'))\n"
"mode = sys.argv[2]\n"
"if mode == 'absent':\n"
"    assert 'tasks_walk' not in d, 'kluc tasks_walk pri vypnutom prechode'\n"
"    assert 'tasks_walk_ms' not in d['capture']\n"
"    sys.exit(0)\n"
"t = d['tasks_walk']\n"
"assert t['schema'] == 'vmicollect/tasks-walk/1'\n"
"assert isinstance(d['capture']['tasks_walk_ms'], float)\n"
"assert t['consistent'] is (mode == 'consistent')\n"
"assert t['page_offset_base'] == '0xffff888000000000', t['page_offset_base']\n"
"assert t['attempts']\n"
"for a in t['attempts']:\n"
"    assert sorted(a) == ['duration_us', 'nodes', 'reads', 'stop']\n"
"    assert type(a['duration_us']) is int and type(a['reads']) is int\n"
"if mode == 'consistent':\n"
"    assert t['attempts'][-1]['stop'] is None\n"
"    assert t['nodes'], 'prazdne uzly'\n"
"    for n in t['nodes']:\n"
"        assert len(n) == 5\n"
"        assert isinstance(n[0], str) and n[0].startswith('0x') and int(n[0], 16) >= 1 << 63\n"
"        assert type(n[1]) is int and type(n[2]) is int and isinstance(n[3], str)\n"
"        assert type(n[4]) is bool\n"
"    assert int(t['nodes'][0][0], 16) == int(sys.argv[3], 16)\n"
"    assert [n[3] for n in t['nodes']][:3] == ['systemd', 'kthreadd', 'q\"\\\\\\u00e9']\n"
"    assert [n[4] for n in t['nodes']][:3] == [False, True, False]\n"
"else:\n"
"    assert t['nodes'] == []\n"
"    assert all(a['stop'] for a in t['attempts'])\n";

static char g_py[VMIC_PATH_MAX];

static void py_check(const char *json, const char *mode)
{
    char cmd[3 * VMIC_PATH_MAX];
    snprintf(cmd, sizeof(cmd), "python3 -I '%s' '%s' %s 0x%" PRIx64,
             g_py, json, mode, POB + node_pa(0));
    int rc = system(cmd);
    if (rc != 0) bad("sidecar '%s' (%s) neprestal kontrolou v pythone (rc %d)", json, mode, rc);
}

static void sidecar_of(const char *dir, const char *id, const vmic_tasks_walk_t *r,
                       const char *mode)
{
    static vmic_vminfo_t vm;
    vmic_config_t cfg = g_cfg;
    snprintf(cfg.dir, sizeof(cfg.dir), "%s", dir);
    vmic_snapshot_t s;
    memset(&s, 0, sizeof(s));
    s.cfg = &cfg;
    s.vm  = &vm;
    snprintf(s.id, sizeof(s.id), "%s", id);
    s.tasks_walk = r;
    s.tasks_walk_ms = r ? r->total_ms : 0.0;
    char path[VMIC_PATH_MAX];
    if (vmic_meta_write(&s, path, sizeof(path)) != VMIC_OK) { bad("meta %s", id); return; }
    py_check(path, mode);
}

/* ------------------------------------------------------------------ */
/* Config                                                              */
/* ------------------------------------------------------------------ */

static const char *const TW_SET[] = {
    "tasks_walk.enabled=true",
    "tasks_walk.init_task_va=0xffffffff82a0c940",
    "tasks_walk.init_task_pa=0x2000",
    "tasks_walk.page_offset_base_pa=0x1000",
    "tasks_walk.off_tasks=0x40",
    "tasks_walk.off_pid=0x80",
    "tasks_walk.off_tgid=0x84",
    "tasks_walk.off_comm=0x100",
    "tasks_walk.off_mm=0x60",
    "tasks_walk.limit=64",
    "tasks_walk.max_attempts=3",
    NULL
};

/* Nastavi vsetko z TW_SET okrem `skip`; vrati vysledok validacie. Hlasky
   logu idu do `logf`, aby sa dalo overit meno chybajuceho kluca. */
static int cfg_try(vmic_config_t *cfg, const char *skip, const char *logf)
{
    vmic_config_defaults(cfg);
    for (int i = 0; TW_SET[i]; i++) {
        if (skip && strstr(TW_SET[i], skip)) continue;
        if (vmic_config_set(cfg, TW_SET[i]) != 0) bad("'%s' sa neda nastavit", TW_SET[i]);
    }
    unlink(logf);
    vmic_log_open(VMIC_LOG_ERROR, logf, false);
    int rc = vmic_config_validate(cfg, false);
    vmic_log_open(VMIC_LOG_ERROR, NULL, false);
    return rc;
}

static bool file_has(const char *path, const char *needle)
{
    char buf[8192] = "";
    FILE *f = fopen(path, "re");
    if (!f) return false;
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    buf[n] = '\0';
    fclose(f);
    return strstr(buf, needle) != NULL;
}

static void test_config(const char *dir)
{
    char logf[VMIC_PATH_MAX];
    vmic_join(logf, sizeof(logf), dir, "config.log");
    vmic_config_t cfg;

    if (cfg_try(&cfg, NULL, logf) != 0) bad("config: plna sekcia neprejde");
    if (cfg.tw_init_task_va != INIT_VA || cfg.tw_off_comm != OFF_COMM || cfg.tw_limit != 64)
        bad("config: hex hodnoty sa nenacitali");

    /* kazdy kluc okrem enabled je povinny a hlaska ho menuje */
    for (int i = 1; TW_SET[i]; i++) {
        char key[64];
        const char *eq = strchr(TW_SET[i], '=');
        snprintf(key, sizeof(key), "%.*s", (int)(eq - TW_SET[i]), TW_SET[i]);
        char skip[80];
        snprintf(skip, sizeof(skip), "%s=", key);
        if (cfg_try(&cfg, skip, logf) == 0)
            bad("config: bez %s presiel", key);
        else if (!file_has(logf, key))
            bad("config: hlaska nemenuje %s", key);
    }

    /* vypnuty prechod nic nevyzaduje */
    vmic_config_defaults(&cfg);
    if (vmic_config_validate(&cfg, false) != 0) bad("config: vychodzi neprejde");
    if (cfg.tw_enable) bad("config: tasks_walk je vychodzo zapnuty");

    /* hranice (hlasky idu do suboru, na terminali by vyzerali ako chyba) */
    const char *const out_of_range[] = { "tasks_walk.max_attempts=0", "tasks_walk.max_attempts=17",
                                         "tasks_walk.limit=0", "tasks_walk.off_comm=0xfff8", NULL };
    for (int i = 0; out_of_range[i]; i++) {
        cfg_try(&cfg, NULL, logf);
        vmic_config_set(&cfg, out_of_range[i]);
        vmic_log_open(VMIC_LOG_ERROR, logf, false);
        int rc = vmic_config_validate(&cfg, false);
        vmic_log_open(VMIC_LOG_ERROR, NULL, false);
        if (rc == 0) bad("config: %s presiel", out_of_range[i]);
    }
}

/* ------------------------------------------------------------------ */
/* End-to-end cez zberac (backend 'file')                              */
/* ------------------------------------------------------------------ */

/* Snimky z minuleho behu testu by zberac odmietol prepisat (rename bez
   prepisu) - adresar sa preto pred behom vyprazdni. Iba subory testu. */
static void empty_dir(const char *dir)
{
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *e;
    char p[VMIC_PATH_MAX];
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        vmic_join(p, sizeof(p), dir, e->d_name);
        unlink(p);
    }
    closedir(d);
}

static void e2e(const char *dir, const char *writer, bool enabled)
{
    static volatile sig_atomic_t stop = 0;
    char image[VMIC_PATH_MAX], snapdir[VMIC_PATH_MAX], sub[64], json[VMIC_PATH_MAX];

    snprintf(sub, sizeof(sub), "e2e_%s_%s", writer, enabled ? "on" : "off");
    vmic_join(snapdir, sizeof(snapdir), dir, sub);
    vmic_join(image, sizeof(image), dir, "memory.img");
    if (vmic_mkdir_p(snapdir) != 0) { bad("e2e: adresar"); return; }
    empty_dir(snapdir);

    build_list(4);
    int fd = open(image, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0 || vmic_write_all(fd, g_mem, MEM) != 0) { bad("e2e: obraz"); if (fd >= 0) close(fd); return; }
    close(fd);

    vmic_config_t cfg;
    char logf[VMIC_PATH_MAX];
    vmic_join(logf, sizeof(logf), dir, "e2e.log");
    if (enabled) {
        if (cfg_try(&cfg, NULL, logf) != 0) { bad("e2e: config"); return; }
    } else {
        vmic_config_defaults(&cfg);
    }
    snprintf(cfg.backend,    sizeof(cfg.backend),    "file");
    snprintf(cfg.image_path, sizeof(cfg.image_path), "%s", image);
    snprintf(cfg.domain,     sizeof(cfg.domain),     "tw");
    snprintf(cfg.dir,        sizeof(cfg.dir),        "%s", snapdir);
    snprintf(cfg.writer,     sizeof(cfg.writer),     "%s", writer);
    snprintf(cfg.name_template, sizeof(cfg.name_template), "tw_{seq:06d}");
    cfg.hash = VMIC_HASH_NONE;
    cfg.feat_bin_bytes = 1u << 20;
    if (vmic_config_validate(&cfg, true) != 0) { bad("e2e: validacia"); return; }

    vmic_collector_t col;
    if (vmic_collector_init(&col, &cfg, &stop) != VMIC_OK) { bad("e2e: init"); return; }
    vmic_snapshot_t snap;
    if (vmic_collector_cycle(&col, &snap) != VMIC_OK) bad("e2e %s: cyklus zlyhal", sub);
    else if (enabled && (!snap.tasks_walk || !snap.tasks_walk->consistent ||
                         snap.tasks_walk->node_count != 4))
        bad("e2e %s: prechod v snimke nesedi", sub);
    else if (!enabled && snap.tasks_walk)
        bad("e2e %s: vypnuty prechod je v snimke", sub);
    if (vmic_collector_flush(&col, 30.0, NULL) != 0) bad("e2e %s: flush", sub);
    vmic_collector_fini(&col);

    vmic_join(json, sizeof(json), snapdir, "tw_000000.json");
    py_check(json, enabled ? "consistent" : "absent");
}

/* ------------------------------------------------------------------ */

int main(int argc, char **argv)
{
    const char *dir = argc > 1 ? argv[1] : "build/twtest";
    vmic_log_open(VMIC_LOG_ERROR, NULL, false);
    if (vmic_mkdir_p(dir) != 0) { printf("ZLE: adresar '%s'\n", dir); return 1; }
    vmic_join(g_py, sizeof(g_py), dir, "check_sidecar_py.txt");  /* nie .py: collection.is_measurement by ho pocital do kodu merania */
    FILE *py = fopen(g_py, "we");
    if (!py || fputs(PY_CHECK, py) < 0) { printf("ZLE: '%s'\n", g_py); return 1; }
    fclose(py);

    g_mem = malloc(MEM);
    if (!g_mem) return 1;
    const vmic_tasks_walk_t *r;

    /* 1. uzavrety zoznam */
    build_list(4);
    r = walk(64, 3, &FAKE);
    if (!r->consistent || r->attempt_count != 1 || r->node_count != 4)
        bad("uzavrety: consistent %d, pokusov %zu, uzlov %zu",
            r->consistent, r->attempt_count, r->node_count);
    else {
        if (r->attempts[0].stop[0]) bad("uzavrety: stop '%s'", r->attempts[0].stop);
        /* page_offset_base + init_task + 4 uzly */
        if (r->attempts[0].reads != 6) bad("uzavrety: citani %" PRIu64, r->attempts[0].reads);
        if (r->attempts[0].nodes != 4) bad("uzavrety: attempts[0].nodes");
        if (!r->has_pob || r->page_offset_base != POB) bad("uzavrety: page_offset_base");
        const int32_t want_pid[4] = { 1, 101, 102, 103 };
        for (int i = 0; i < 4; i++) {
            const vmic_tw_node_t *n = &r->nodes[i];
            if (n->task_va != POB + node_pa(i)) bad("uzavrety: task_va[%d]", i);
            if (n->pid != want_pid[i] || n->tgid != want_pid[i]) bad("uzavrety: pid[%d] %d", i, n->pid);
            if (n->kernel_thread != (i == 1)) bad("uzavrety: kernel_thread[%d]", i);
        }
        if (strcmp(r->nodes[0].comm, "systemd") || strcmp(r->nodes[1].comm, "kthreadd"))
            bad("uzavrety: comm");
    }
    sidecar_of(dir, "uzavrety", r, "consistent");

    /* 2. cyklus v 1. pokuse, opraveny pred 2. */
    build_list(3);
    set_next(2, link_of(1));
    g_hook = hook_fix_cycle;
    r = walk(64, 3, &FAKE);
    g_hook = NULL;
    if (!r->consistent || r->attempt_count != 2 || r->node_count != 3)
        bad("opraveny: consistent %d, pokusov %zu, uzlov %zu",
            r->consistent, r->attempt_count, r->node_count);
    else {
        if (strcmp(r->attempts[0].stop, "cyklus v zozname"))
            bad("opraveny: stop 1. pokusu '%s'", r->attempts[0].stop);
        if (r->attempts[0].nodes != 3 || r->attempts[1].stop[0])
            bad("opraveny: pokusy nesedia");
    }

    /* 3. uzol sa odpoji pocas 1. pokusu */
    build_list(4);
    g_hook = hook_unlink;
    r = walk(64, 3, &FAKE);
    g_hook = NULL;
    {
        char want[64];
        snprintf(want, sizeof(want), "nerozumny ukazovatel 0x%" PRIx64, POISON1);
        if (!r->consistent || r->attempt_count != 2 || r->node_count != 3)
            bad("odpojeny: consistent %d, pokusov %zu, uzlov %zu",
                r->consistent, r->attempt_count, r->node_count);
        else if (strcmp(r->attempts[0].stop, want))
            bad("odpojeny: stop '%s', cakal som '%s'", r->attempts[0].stop, want);
        else if (r->nodes[1].task_va != POB + node_pa(2))
            bad("odpojeny: uzol 1 nie je povodny uzol 2");
    }

    /* 4. vzdy zacykleny */
    build_list(3);
    set_next(2, link_of(0));
    r = walk(64, 3, &FAKE);
    if (r->consistent || r->attempt_count != 3 || r->node_count != 0)
        bad("vzdy zle: consistent %d, pokusov %zu, uzlov %zu",
            r->consistent, r->attempt_count, r->node_count);
    for (size_t i = 0; i < r->attempt_count; i++)
        if (strcmp(r->attempts[i].stop, "cyklus v zozname"))
            bad("vzdy zle: stop %zu '%s'", i, r->attempts[i].stop);
    sidecar_of(dir, "vzdy_zle", r, "inconsistent");

    /* 5. zastavenia */
    build_list(3);
    set_next(1, 0x1234);
    expect_stop("ukazovatel", walk(64, 1, &FAKE), "nerozumny ukazovatel 0x1234");

    build_list(3);
    set_next(1, link_of(1) + 4);                   /* nezarovnany */
    {
        char want[64];
        snprintf(want, sizeof(want), "nerozumny ukazovatel 0x%" PRIx64, link_of(1) + 4);
        expect_stop("zarovnanie", walk(64, 1, &FAKE), want);
    }

    build_list(3);
    set_next(1, POB + MEM + OFF_TASKS);           /* za koncom pamate */
    {
        char want[64];
        snprintf(want, sizeof(want), "nerozumny ukazovatel 0x%" PRIx64, POB + MEM + OFF_TASKS);
        expect_stop("za pamatou", walk(64, 1, &FAKE), want);
    }

    build_list(3);
    set_next(1, POB + HOLE_LO + OFF_TASKS);        /* uzol v diere */
    {
        char want[64];
        snprintf(want, sizeof(want), "chyba citania pri 0x%" PRIx64, HOLE_LO + SPAN_LO);
        expect_stop("citanie", walk(64, 1, &FAKE), want);
    }

    build_list(4);
    expect_stop("strop", walk(2, 1, &FAKE), "strop 2 poloziek");

    build_list(3);
    put_i32(node_pa(2) + OFF_PID, 4194305);
    expect_stop("pid", walk(64, 1, &FAKE), "nerozumny pid 4194305");

    build_list(3);
    put_i32(node_pa(2) + OFF_PID, -1);
    expect_stop("zaporny pid", walk(64, 1, &FAKE), "nerozumny pid -1");

    build_list(3);
    memset(g_mem + node_pa(2) + OFF_COMM, 0, VMIC_TW_COMM);
    expect_stop("comm", walk(64, 1, &FAKE), "prazdne comm pri pid 102");

    build_list(3);
    put_u64(POB_PA, POB + 0x200000);               /* nezarovnany na 1 GiB */
    r = walk(64, 2, &FAKE);
    {
        char want[64];
        snprintf(want, sizeof(want), "nerozumny page_offset_base 0x%" PRIx64, POB + 0x200000);
        if (r->consistent || r->attempt_count != 2 || strcmp(r->attempts[1].stop, want) ||
            r->attempts[0].reads != 1)
            bad("page_offset_base: consistent %d, pokusov %zu, stop '%s'",
                r->consistent, r->attempt_count, r->attempts[0].stop);
    }
    build_list(3);
    put_u64(POB_PA, 0x0000888000000000ull);        /* nie je VA jadra */
    expect_stop("page_offset_base kanonicky", walk(64, 1, &FAKE),
                "nerozumny page_offset_base 0x888000000000");

    /* hodnota sa cita v KAZDOM pokuse: zmena medzi pokusmi sa prejavi */
    build_list(3);
    set_next(2, link_of(0));
    r = walk(64, 4, &FAKE);
    if (g_pob_reads != 4) bad("page_offset_base precitany %u-krat, cakal som 4", g_pob_reads);

    /* 6. backend bez nahodneho pristupu */
    r = walk(64, 3, &BULK);
    if (r->consistent || r->attempt_count || !r->skipped[0])
        bad("bulk: prechod nemal bezat");

    /* 7. config */
    test_config(dir);

    /* 8. sidecar bez prechodu a end-to-end */
    sidecar_of(dir, "vypnuty", NULL, "absent");
    e2e(dir, "delta", true);
    e2e(dir, "raw", true);
    e2e(dir, "delta", false);

    vmic_tw_destroy(g_w);
    free(g_mem);
    if (fail) { printf("tasks_walk_test: ZLYHAL\n"); return 1; }
    printf("tasks_walk_test: OK (uzavrety, opraveny, odpojeny, vzdy zle, zastavenia, "
           "bulk, config, sidecar, e2e delta/raw)\n");
    return 0;
}
