/*
 * tasks_walk.h - prechod zoznamu procesov hosta (init_task.tasks) mimo snimky.
 *
 * Backend 'ebpf' VM nezastavi: delta snimka cita 2 GiB 0.4-0.9 s, takze dve
 * stranky task_struct z tej istej snimky mozu byt zo stoviek ms vzdialenych
 * okamihov a pri fork/exit zataze offline parser najde zoznam roztrhnuty
 * alebo zacykleny. Zberac preto hned po hlavnom citani prejde zoznam sam,
 * uzol po uzle cez read_pa, co trva milisekundy; ked sa zoznam neuzavrie,
 * skusi to znova (najviac [tasks_walk].max_attempts). Vysledok ide do
 * sidecaru ako samostatna vrstva "tasks_walk".
 *
 * VM sa NIKDY nepozastavuje a zlyhanie prechodu nikdy nezhodi cyklus ani
 * snimku - iba sa zaznamena.
 */
#ifndef VMIC_TASKS_WALK_H
#define VMIC_TASKS_WALK_H

#include "vmic.h"

#define VMIC_TW_MAX_ATTEMPTS 16          /* horna hranica max_attempts      */
#define VMIC_TW_MAX_LIMIT    65536u      /* horna hranica limit             */
#define VMIC_TW_COMM         16          /* TASK_COMM_LEN jadra             */
#define VMIC_TW_PID_MAX      4194304     /* PID_MAX_LIMIT na 64 bitoch      */
/* offset + citana dlzka kazdeho pola musi byt pod touto hranicou */
#define VMIC_TW_SPAN_MAX     65536u

typedef struct {
    uint64_t task_va;                    /* VA task_struct v hostovi        */
    int32_t  pid;
    int32_t  tgid;
    char     comm[VMIC_TW_COMM + 1];     /* vzdy ukoncene nulou             */
    bool     kernel_thread;              /* mm == 0                         */
} vmic_tw_node_t;

typedef struct {
    uint64_t duration_us;                /* CLOCK_MONOTONIC                 */
    uint64_t reads;                      /* volania read_pa                 */
    uint64_t nodes;                      /* uzly pred koncom/zastavenim     */
    char     stop[64];                   /* prazdne = zoznam sa uzavrel     */
} vmic_tw_attempt_t;

struct vmic_tasks_walk {
    /* Prechod vobec nebezal (backend bez nahodneho pristupu): dovod je
       tu a attempts su prazdne. Prazdne = bezal. */
    char              skipped[96];
    bool              consistent;        /* niektory pokus sa uzavrel       */
    /* Hodnota page_offset_base precitana v poslednom pokuse (pri
       consistent v tom uspesnom); has_pob = false, ked sa ju nepodarilo
       precitat ani raz. */
    uint64_t          page_offset_base;
    bool              has_pob;
    size_t            attempt_count;
    vmic_tw_attempt_t attempts[VMIC_TW_MAX_ATTEMPTS];
    /* uzly uspesneho pokusu; pri !consistent node_count = 0 */
    size_t            node_count;
    vmic_tw_node_t   *nodes;             /* kapacita [tasks_walk].limit     */
    double            total_ms;          /* vsetky pokusy spolu             */
};
typedef struct vmic_tasks_walk vmic_tasks_walk_t;

typedef struct vmic_tw_walker vmic_tw_walker_t;

/* Alokuje vsetko raz (uzly na `limit`, buffer citania, mnozinu navstivenych);
   v cykle sa uz nic nealokuje. */
int  vmic_tw_create(vmic_tw_walker_t **out, const vmic_config_t *cfg);
void vmic_tw_destroy(vmic_tw_walker_t *w);

/* Jeden prechod so vsetkymi pokusmi. `max_gpa` = najvyssia fyzicka adresa
   + 1 (0 = nezname, bez kontroly). Vysledok zije vo walkeri do dalsieho
   volania. */
const vmic_tasks_walk_t *vmic_tw_run(vmic_tw_walker_t *w, vmic_backend_t *b,
                                     uint64_t max_gpa);

#endif /* VMIC_TASKS_WALK_H */
