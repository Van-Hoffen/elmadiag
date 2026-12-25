#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
elmadiag_analyze.py — анализ отчёта elmadiag.sh

Читает findings.tsv / metrics.tsv / entities.tsv (+ точечно raw/) и строит
ранжированные гипотезы о причине неисправности инстанса ELMA365.

Запуск:
    ./elmadiag_analyze.py --report-dir <каталог отчёта>
    ./elmadiag_analyze.py <каталог отчёта>

Пишет: hypotheses.tsv (перезаписывает) и analysis.md — короткий блок для отчёта.
Текст report.md рисует bash: у отчёта один владелец.
Требует только стандартную библиотеку. Python 3.6+.
"""

import argparse
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime

VERSION = "2.9.0"

# Порядок слоёв: чем ниже слой, тем важнее его отказ как причина.
LAYER_WEIGHT = {
    "correlation": 50,
    "host": 30,
    "docker": 28,
    "k8s-core": 26,
    "k8s-workloads": 24,
    "deps": 22,
    "elma": 20,
    "backup": 16,
    "logs": 14,
    "http": 12,
    "context": 4,
}

# Сервисы, отказ которых бьёт по всему инстансу.
CRITICAL_HINTS = (
    "postgres",
    "mongo",
    "rabbit",
    "minio",
    "valkey",
    "redis",
    "coredns",
    "kube-dns",
    "ingress",
    "balancer",
    "front",
    "main",
)


class Report(object):
    # пороги по умолчанию; перекрываются файлом thresholds.tsv из отчёта,
    # который пишет elmadiag.sh — чтобы bash и python судили одинаково
    TH_DEFAULTS = {
        "mem_avail_crit": 10,
        "mem_avail_warn": 15,
        "disk_warn": 80,
        "disk_crit": 90,
        "pg_conn_warn": 80,
        "pg_conn_crit": 95,
        "valkey_warn": 85,
        "valkey_crit": 95,
        "pvc_warn": 80,
        "pvc_crit": 90,
        "backup_hours": 72,
        "tls_warn_days": 30,
        "tls_crit_days": 7,
        "pki_warn_days": 30,
        "pki_crit_days": 7,
        "etcd_warn": 80,
        "etcd_crit": 90,
        "restart_fail": 50,
        "restart_warn": 5,
    }

    def __init__(self, path):
        self.path = path
        self.findings = []
        self.metrics = {}
        self.metric_src = {}
        self.entities = []
        self.raw_cache = {}
        self.th = dict(self.TH_DEFAULTS)
        self._load()

    def _load_thresholds(self):
        for row in self._read_tsv("thresholds.tsv"):
            if len(row) < 2:
                continue
            try:
                self.th[row[0]] = float(row[1]) if "." in row[1] else int(row[1])
            except ValueError:
                pass

    def thv(self, key):
        return self.th.get(key, self.TH_DEFAULTS.get(key, 0))

    # ---------- загрузка ----------

    def _read_tsv(self, name):
        p = os.path.join(self.path, name)
        if not os.path.exists(p):
            return []
        rows = []
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.rstrip("\n")
                if not line:
                    continue
                rows.append(line.split("\t"))
        return rows

    def _load(self):
        for row in self._read_tsv("findings.tsv"):
            row += [""] * (6 - len(row))
            self.findings.append(
                {
                    "level": row[0],
                    "section": row[1],
                    "check": row[2],
                    "message": row[3],
                    "evidence": row[4],
                    "hint": row[5],
                }
            )
        for row in self._read_tsv("metrics.tsv"):
            row += [""] * (3 - len(row))
            if not row[0]:
                continue
            self.metrics[row[0]] = row[1]
            self.metric_src[row[0]] = row[2]
        for row in self._read_tsv("entities.tsv"):
            row += [""] * (7 - len(row))
            self.entities.append(
                {
                    "kind": row[0],
                    "ns": row[1],
                    "name": row[2],
                    "status": row[3],
                    "restarts": row[4],
                    "age": row[5],
                    "extra": row[6],
                }
            )
        self._load_thresholds()

    # ---------- доступ ----------

    def num(self, key, default=None):
        v = self.metrics.get(key, "")
        try:
            return float(v)
        except (TypeError, ValueError):
            return default

    def text(self, key, default=""):
        return self.metrics.get(key, default) or default

    def raw(self, name, limit=400000):
        if name in self.raw_cache:
            return self.raw_cache[name]
        p = os.path.join(self.path, "raw", name + ".txt")
        data = ""
        if os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    data = fh.read(limit)
            except OSError:
                data = ""
        self.raw_cache[name] = data
        return data

    def raw_grep(self, name, pattern, limit=3):
        rx = re.compile(pattern, re.IGNORECASE)
        out = []
        for line in self.raw(name).splitlines():
            if rx.search(line):
                out.append(line.strip()[:200])
                if len(out) >= limit:
                    break
        return out

    def by_level(self, level):
        return [f for f in self.findings if f["level"] == level]

    def find(self, check):
        for f in self.findings:
            if f["check"] == check:
                return f
        return None

    def level(self, check):
        f = self.find(check)
        return f["level"] if f else ""

    def counts(self):
        c = Counter(f["level"] for f in self.findings)
        return c


class Hypothesis(object):
    def __init__(
        self, title, evidence, next_step, confidence, score, check=None, supersedes=None
    ):
        self.title = title
        self.evidence = evidence
        self.next_step = next_step
        self.confidence = confidence
        self.score = score
        self.check = check
        self.supersedes = set(supersedes or ())

    def key(self):
        return re.sub(r"\W+", "", self.title.lower())[:60]


def add(
    hyp_list,
    title,
    evidence,
    next_step,
    confidence="medium",
    score=0,
    check=None,
    supersedes=None,
):
    hyp_list.append(
        Hypothesis(title, evidence, next_step, confidence, score, check, supersedes)
    )


# =============================================================================
# Правила
# =============================================================================


def from_findings(rep, hyps):
    for f in rep.findings:
        if f["level"] not in ("FAIL", "WARN"):
            continue
        # diff_* — это не причина отказа, а сводка изменений; в гипотезы не идёт.
        if f["check"].startswith("diff_"):
            continue
        base = 60 if f["level"] == "FAIL" else 25
        layer = LAYER_WEIGHT.get(f["section"], 8)
        score = base + layer
        low = (f["message"] + " " + f["check"]).lower()
        if any(h in low for h in CRITICAL_HINTS):
            score += 12
        conf = "high" if f["level"] == "FAIL" else "medium"
        add(
            hyps,
            f["message"],
            f["evidence"],
            f["hint"] or "см. findings.tsv",
            conf,
            score,
            check=f["check"],
        )


def rule_memory(rep, hyps):
    avail = rep.num("host.mem_available_pct")
    if avail is None:
        return
    oom_pods = [
        e
        for e in rep.entities
        if e["kind"] == "pod" and "OOMKilled" in (e.get("extra", "") or "")
    ]
    oom_kernel = rep.num("host.oom_events", 0) or 0
    psi = rep.num("host.psi_memory_avg10", 0) or 0
    ev = []
    if avail is not None:
        ev.append("MemAvailable %.0f%%" % avail)
    if oom_pods:
        ev.append("подов с OOMKilled: %d" % len(oom_pods))
    if oom_kernel:
        ev.append("записей OOM в dmesg: %d" % int(oom_kernel))
    if psi:
        ev.append("PSI memory avg10=%.1f" % psi)
    if avail < rep.thv("mem_avail_crit") and (oom_pods or oom_kernel):
        add(
            hyps,
            "Нехватка оперативной памяти — вероятная корневая причина",
            "; ".join(ev),
            "free -h; ps aux --sort=-rss | head; kubectl top nodes; "
            "проверить limits подов и утечки в elma365",
            "high",
            210,
            supersedes=("memory", "oom"),
        )
    elif avail < rep.thv("mem_avail_warn"):
        add(
            hyps,
            "Память близка к исчерпанию: возможны OOM и вытеснение подов",
            "; ".join(ev) or "MemAvailable %.0f%%" % avail,
            "free -h; kubectl top nodes; проверить лимиты",
            "medium",
            120,
            supersedes=("memory",),
        )


def rule_nodes(rep, hyps):
    notready = rep.num("k8s.nodes_not_ready", 0) or 0
    if notready <= 0:
        return
    ev = [
        "узлов не Ready: %d из %s" % (int(notready), rep.text("k8s.nodes_total", "?"))
    ]
    for line in rep.raw_grep("k8s_nodes_json", r"=False", 3):
        ev.append(line)
    pressure = rep.raw_grep(
        "k8s_describe_nodes", r"MemoryPressure|DiskPressure|PIDPressure", 3
    )
    ev.extend(pressure)
    add(
        hyps,
        "Узел кластера не в состоянии Ready — остальные отказы могут быть следствием",
        "; ".join(ev),
        "kubectl describe node <node>; journalctl -u kubelet -n 200; "
        "проверить диск, память, состояние containerd",
        "high",
        260,
    )


def rule_restart_episode(rep, hyps):
    """Если много подов перезапускались в одну и ту же минуту — это общий эпизод."""
    data = rep.raw("k8s_pod_laststate")
    if not data.strip():
        return
    stamps = []
    for line in data.splitlines():
        parts = line.split("|")
        if len(parts) < 3:
            continue
        ns, name, finished = parts[0], parts[1], parts[2]
        m = re.search(r"(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})", finished)
        if m:
            stamps.append((m.group(1) + " " + m.group(2), ns + "/" + name))
    if len(stamps) < 3:
        return
    buckets = defaultdict(list)
    for ts, obj in stamps:
        buckets[ts].append(obj)
    top = sorted(buckets.items(), key=lambda kv: -len(kv[1]))[0]
    if len(top[1]) >= 3:
        per_pod = ["pod_restarts_" + x.replace("/", ".") for x in top[1]]
        # если эпизод совпал с перезагрузкой хоста — это уже не гипотеза о причине,
        # а установленный факт, и разбирать надо перезагрузку
        reboot = [
            f for f in rep.findings if f.get("check") == "correlation_reboot_episode"
        ]
        if reboot:
            add(
                hyps,
                "Перезапуски %s — следствие перезагрузки хоста, а не отказ сервисов"
                % top[0],
                "одновременно перезапускались: "
                + ", ".join(top[1][:6])
                + "; "
                + (reboot[0].get("evidence") or "совпадение с last -x reboot"),
                "найти причину перезагрузки: last -x reboot, journalctl -b -1 -p err; "
                "каждый под разбирать не нужно",
                "high",
                235,
                supersedes=tuple(per_pod) + ("correlation_reboot_episode",),
            )
            return
        add(
            hyps,
            "Массовые перезапуски в одну минуту (%s): общий эпизод, а не независимые отказы"
            % top[0],
            "одновременно перезапускались: " + ", ".join(top[1][:6]),
            "проверить uptime, last reboot, OOM в dmesg, рестарт Docker/узла; "
            "разбирать один корневой сбой, а не каждый под отдельно",
            "high",
            200,
            supersedes=tuple(per_pod),
        )


def rule_disk(rep, hyps):
    disk = rep.num("host.disk_root_used_pct")
    pvc = rep.num("k8s.pvc_pending", 0) or 0
    if disk is None:
        return
    if disk >= rep.thv("disk_warn") and pvc == 0:
        add(
            hyps,
            "Заполнен корневой раздел, но PVC в порядке — данные лежат на другом разделе",
            "df / = %.0f%%, PVC не в Pending" % disk,
            "df -hT; du -xhd1 / | sort -h | tail; docker system df",
            "high" if disk >= 92 else "medium",
            150,
            supersedes=("disk_root",),
        )
    elif disk >= rep.thv("disk_warn") and pvc > 0:
        add(
            hyps,
            "Мало места на диске и не поднимаются PVC — возможен отказ хранилища",
            "df / = %.0f%%, PVC не Bound: %d" % (disk, int(pvc)),
            "df -hT; kubectl get pvc -A; kubectl describe pvc <name>",
            "high",
            190,
        )


def rule_pg(rep, hyps):
    pct = rep.num("pg.connections_pct")
    dead = rep.num("pg.dead_tuples_total", 0) or 0
    if pct is not None and pct >= rep.thv("pg_conn_warn"):
        add(
            hyps,
            "Почти исчерпан лимит соединений PostgreSQL",
            "занято %.0f%% (max_connections=%s)"
            % (pct, rep.text("pg.max_connections")),
            "select state,count(*) from pg_stat_activity group by 1; "
            "проверить пул приложения и утечки соединений",
            "high",
            205,
            supersedes=("pg_connections",),
        )
    elif pct is not None and pct >= 80:
        add(
            hyps,
            "Соединения PostgreSQL близки к лимиту",
            "занято %.0f%%" % pct,
            "select state,count(*) from pg_stat_activity group by 1",
            "medium",
            110,
        )
    if dead > 500000:
        add(
            hyps,
            "Высокий bloat в PostgreSQL: autovacuum не успевает",
            "мёртвых строк: %d" % int(dead),
            "проверить autovacuum_* и долгие транзакции; VACUUM — отдельным решением",
            "medium",
            100,
        )


def rule_valkey(rep, hyps):
    pct = rep.num("valkey.memory_pct")
    evicted = rep.num("valkey.evicted_keys", 0) or 0
    if pct is not None and pct >= rep.thv("valkey_warn"):
        add(
            hyps,
            "Память Valkey/Redis на пределе",
            "заполнено %.0f%% maxmemory" % pct,
            "увеличить maxmemory или проверить TTL ключей; INFO memory",
            "high" if pct >= 95 else "medium",
            140,
            supersedes=("valkey_memory",),
        )
    if evicted > 0:
        add(
            hyps,
            "Valkey вытесняет ключи — кэш работает неэффективно",
            "evicted_keys=%d" % int(evicted),
            "INFO stats; оценить maxmemory и характер ключей",
            "medium",
            90,
            supersedes=("valkey_evicted",),
        )


def rule_http(rep, hyps):
    code = rep.num("http.code")
    if code is None:
        return
    if code >= 500:
        dep_fail = [
            f for f in rep.findings if f["section"] == "deps" and f["level"] == "FAIL"
        ]
        if dep_fail:
            add(
                hyps,
                "HTTP 5xx при неисправных зависимостях: причина, скорее всего, в них",
                "http=%d; FAIL в deps: %s"
                % (code, ", ".join(f["check"] for f in dep_fail[:3])),
                "начать с зависимостей: PostgreSQL, MongoDB, RabbitMQ, MinIO",
                "high",
                185,
            )
        else:
            add(
                hyps,
                "Приложение отвечает ошибкой %d" % code,
                "curl к приложению",
                "kubectl -n ingress-nginx logs; kubectl -n <app-ns> logs <pod>",
                "high",
                130,
            )


def rule_namespace(rep, hyps):
    app_ns = rep.text("elma.app_namespace", "")
    if app_ns and app_ns != "unknown":
        return
    bad = [f for f in rep.findings if f["check"] == "app_namespace"]
    if not bad:
        return
    add(
        hyps,
        "Приложение ELMA365 не развёрнуто: namespace приложения не найден",
        "helm list не содержит релиз elma365; нет namespace elma365-*",
        "проверить установку: helm list -A, kubectl get ns, "
        "docker ps -a, логи контейнера elma365",
        "high",
        280,
        supersedes=("app_namespace",),
    )


def rule_backup(rep, hyps):
    age = rep.num("backup.age_hours")
    if age is not None and age > rep.thv("backup_hours"):
        add(
            hyps,
            "Бэкапы не делаются: последний старше %d ч" % int(age),
            "возраст последнего .zip в каталоге бэкапов",
            "проверить планировщик бэкапов ELMA365 и свободное место",
            "medium",
            95,
            "freshness",
            supersedes={"freshness", "minio_maintenance"},
        )


def rule_coredns(rep, hyps):
    txt = rep.raw("k8s_coredns_logs")
    bad = re.findall(
        r"(SERVFAIL|plugin/loop|i/o timeout|REFUSED|no servers could be reached)", txt
    )
    if bad:
        add(
            hyps,
            "Проблемы с DNS внутри кластера (CoreDNS)",
            "в журнале CoreDNS: " + ", ".join(sorted(set(bad))[:4]),
            "kubectl -n kube-system logs -l k8s-app=kube-dns --tail=200; "
            "kubectl -n kube-system get cm coredns -o yaml",
            "high",
            170,
        )


def rule_certs(rep, hyps):
    txt = rep.raw("k8s_certs")
    if "RESIDUAL TIME" not in txt and "CERTIFICATE" not in txt:
        return
    if re.search(r"\b(EXPIRED|invalid)\b", txt, re.IGNORECASE):
        add(
            hyps,
            "Истёк сертификат Kubernetes — API/узлы могут отказывать",
            "kubeadm certs check-expiration",
            "kubeadm certs renew all; перезапуск control-plane — вне диагностики",
            "high",
            240,
        )


def rule_deploy(rep, hyps):
    total = rep.num("elma.deployments_total", 0) or 0
    ready = rep.num("elma.deployments_ready", 0) or 0
    if total and ready < total and 0 < total - ready <= 2:
        add(
            hyps,
            "Часть сервисов ELMA365 не готова",
            "%d из %d деплойментов не Ready" % (int(total - ready), int(total)),
            "kubectl -n <app-ns> get deploy; kubectl describe deploy <name>; "
            "kubectl logs <pod> --previous",
            "medium",
            105,
            supersedes=("root",),
        )


def rule_crashloop(rep, hyps):
    cl = [
        e
        for e in rep.entities
        if "CrashLoop" in (e["status"] or "") or "CrashLoop" in (e.get("extra") or "")
    ]
    if not cl:
        return
    worst = sorted(cl, key=lambda e: -int(e["restarts"] or 0))[0]
    if any(
        f["check"] == "pod_wait_%s.%s" % (worst["ns"], worst["name"])
        for f in rep.findings
    ):
        return
    add(
        hyps,
        "Под в CrashLoopBackOff: %s/%s" % (worst["ns"], worst["name"]),
        "рестартов: %s" % worst["restarts"],
        "kubectl -n %s logs %s --previous --tail=200; kubectl describe pod"
        % (worst["ns"], worst["name"]),
        "high",
        175,
    )


def rule_applet_secrets(rep, hyps):
    """Переносимый сервис ELMA не стартует, потому что ему не передали секреты."""
    pods = [
        e for e in rep.entities if e["kind"] == "pod" and e["ns"] == "elma365-applets"
    ]
    if not pods:
        return
    mappings = rep.num("applets.secret_mappings", 0) or 0
    if mappings > 0:
        return
    cl = [
        p
        for p in pods
        if "CrashLoop" in (p.get("extra") or "") or "CrashLoop" in (p["status"] or "")
    ]
    if not cl:
        return
    noenv = rep.num("applets.without_env", 0) or 0
    worst = sorted(cl, key=lambda e: -int(e["restarts"] or 0))[0]
    log = rep.raw("podlog_elma365-applets_" + worst["name"])
    hit = re.search(
        r"(fail connect to db[^\n]*|dial tcp [^\s]*:(?:5432|27017|5672|6379)[^\n]*connection refused)",
        log,
        re.IGNORECASE,
    )
    short = worst["name"]
    if len(short) > 34:
        short = short.split("-")[0] + "-…"
    ev = [
        "под: %s" % worst["name"],
        "подов в CrashLoop в elma365-applets: %d" % len(cl),
        "без env: %d" % int(noenv),
        "secretMappings в elma365-babysitter-config: 0",
        "рестартов: %s" % worst["restarts"],
    ]
    if hit:
        ev.append(hit.group(1)[:140])
    super_list = [
        "applet_secret_mappings",
        "applet_missing_secrets",
        "applet_db_unreachable",
        "pods_not_running",
    ]
    for p in cl[:4]:
        super_list.append("pod_wait_elma365-applets.%s" % p["name"])
        super_list.append("applet_no_env_%s" % p["name"])
    add(
        hyps,
        "Переносимому сервису не переданы секреты: %s" % short,
        "; ".join(ev),
        "создать Secret в elma365-applets и прописать secretMappings в "
        "cm/elma365-babysitter-config; подробно: "
        "elma365.com/ru/help/platform/configmap-secrets.html",
        "high" if hit else "medium",
        170 if hit else 120,
        supersedes=tuple(super_list),
    )


def rule_etcd(rep, hyps):
    pct = rep.num("k8s.etcd_db_pct")
    lat = rep.num("k8s.etcd_request_avg_s")
    hot_pct = pct is not None and pct >= rep.thv("etcd_warn")
    hot_lat = lat is not None and lat >= rep.thv("etcd_fsync_warn")
    if not (hot_pct or hot_lat):
        return
    parts = []
    if pct is not None:
        parts.append(
            "БД %s МБ — %d%% лимита" % (rep.text("k8s.etcd_db_size_mb", "?"), pct)
        )
    if lat is not None:
        parts.append("средний запрос %.3f с" % lat)
    add(
        hyps,
        "etcd на пределе: кластер может уйти в read-only",
        "; ".join(parts)
        + " (порог %d%% и %.2f с)" % (rep.thv("etcd_warn"), rep.thv("etcd_fsync_warn")),
        "проверить рост числа объектов, выполнить compact/defrag по регламенту вендора; "
        "свободное место на узле",
        "high",
        250,
        check="etcd_db_size",
        supersedes=("etcd_db_size", "etcd_latency"),
    )


def rule_tls(rep, hyps):
    f = rep.find("http_tls")
    if not f:
        return
    days = rep.num("http.tls_days_left")
    if f["level"] == "FAIL" and days is not None:
        add(
            hyps,
            "TLS-сертификат истекает через %d дн или уже истёк" % int(days),
            "openssl s_client: %s" % f["evidence"],
            "обновить сертификат на балансировщике/ingress; проверить цепочку",
            "high",
            232,
            check="http_tls",
            supersedes=("http_tls",),
        )
    elif days is not None and 0 <= days < rep.thv("tls_warn_days"):
        add(
            hyps,
            "TLS-сертификат истекает через %d дн" % int(days),
            "openssl s_client: %s" % f["evidence"],
            "запланировать замену сертификата заранее",
            "medium",
            120,
            check="http_tls",
            supersedes=("http_tls",),
        )


def rule_jwt(rep, hyps):
    f = rep.find("jwt_certs")
    if not f:
        return
    days = rep.num("k8s.jwt_days_left")
    if f["level"] == "FAIL" or (
        days is not None and 0 <= days < rep.thv("pki_crit_days")
    ):
        add(
            hyps,
            "JWT-сертификаты истекают через %d дн — пользователей начнёт разлогинивать"
            % int(days or 0),
            f["evidence"],
            "перевыпустить auth-jwt/vahter-jwt до истечения: после истечения потребуется повторный вход",
            "high",
            228,
            check="jwt_certs",
            supersedes=("jwt_certs",),
        )
    elif days is not None and days < rep.thv("pki_warn_days"):
        add(
            hyps,
            "JWT-сертификаты истекают через %d дн" % int(days),
            f["evidence"],
            "запланировать перевыпуск заранее",
            "medium",
            110,
            check="jwt_certs",
            supersedes=("jwt_certs",),
        )


def rule_api(rep, hyps):
    if rep.level("http_api") != "FAIL":
        return
    f = rep.find("http_api")
    add(
        hyps,
        "API ELMA365 не отвечает (%s)" % rep.text("http.api_code", "?"),
        "запрос к /pub/v1: %s" % (f["evidence"] if f else ""),
        "проверить поды front/balancer и ingress; затем журналы deploy",
        "high",
        215,
        check="http_api",
        supersedes=("http_api",),
    )


def rule_host_network(rep, hyps):
    host = rep.text("env.elma_host", "")
    if rep.level("elma_host_resolve") == "FAIL":
        add(
            hyps,
            "Имя %s не резолвится с самого хоста" % (host or "ELMA365_HOST"),
            "getent hosts не вернул IPv4",
            "добавить запись в /etc/hosts или DNS; без этого падает diskjockey "
            "и зависает установка",
            "high",
            240,
            check="elma_host_resolve",
            supersedes=("elma_host_resolve",),
        )
    if rep.level("resolv_search") == "WARN":
        add(
            hyps,
            "В resolv.conf несколько search-доменов: возможны медленные запросы",
            rep.find("resolv_search")["evidence"],
            "оставить один search-домен — лишние уходят в сеть Kubernetes",
            "low",
            60,
            check="resolv_search",
            supersedes=("resolv_search",),
        )


def rule_deploy_health(rep, hyps):
    involved = ("k8s_deploy_conditions", "k8s_events_by_reason", "k8s_evicted")
    bad = [
        f
        for f in rep.findings
        if f["check"] in involved and f["level"] in ("WARN", "FAIL")
    ]
    if not bad:
        return
    # если уже есть точный диагноз по конкретному поду — не перебивать его
    if any(h.check and h.check.startswith("pod_wait_") for h in hyps):
        return
    add(
        hyps,
        "Развёртывание не в норме: %s" % ", ".join(f["check"] for f in bad),
        "; ".join((f["message"] or "")[:120] for f in bad),
        "kubectl describe deploy <name>; kubectl get events -A --sort-by=.lastTimestamp",
        "medium",
        150,
        supersedes=involved,
    )


def rule_pvc(rep, hyps):
    if rep.level("k8s_pvc_usage") not in ("WARN", "FAIL"):
        return
    f = rep.find("k8s_pvc_usage")
    add(
        hyps,
        "Том заполнен",
        f["evidence"] or f["message"],
        "освободить место или расширить PVC; на local-path это раздел узла, "
        "а не квота тома",
        "high" if f["level"] == "FAIL" else "medium",
        165,
        check="k8s_pvc_usage",
        supersedes=("k8s_pvc_usage",),
    )


def rule_all_good(rep, hyps):
    if hyps:
        return
    add(
        hyps,
        "Критичных отклонений не найдено",
        "сбор завершён, FAIL/WARN отсутствуют",
        "если проблема воспроизводится: повторить с --since 24h и "
        "--journal-since '7 days ago'; проверить бизнес-логику и журналы процессов",
        "low",
        1,
    )


def analyze(rep):
    hyps = []
    from_findings(rep, hyps)
    rule_namespace(rep, hyps)
    rule_nodes(rep, hyps)
    rule_memory(rep, hyps)
    rule_certs(rep, hyps)
    rule_restart_episode(rep, hyps)
    rule_crashloop(rep, hyps)
    rule_applet_secrets(rep, hyps)
    rule_disk(rep, hyps)
    rule_pg(rep, hyps)
    rule_valkey(rep, hyps)
    rule_coredns(rep, hyps)
    rule_http(rep, hyps)
    rule_backup(rep, hyps)
    rule_deploy(rep, hyps)
    rule_etcd(rep, hyps)
    rule_tls(rep, hyps)
    rule_jwt(rep, hyps)
    rule_api(rep, hyps)
    rule_host_network(rep, hyps)
    rule_deploy_health(rep, hyps)
    rule_pvc(rep, hyps)
    rule_all_good(rep, hyps)

    # гипотезы-корреляции перекрывают одиночные находки
    covered = set()
    for h in hyps:
        covered |= h.supersedes
    # симптом «много рестартов» перекрыт более точным диагнозом
    for f in rep.findings:
        for prefix in ("pod_wait_", "pod_err_"):
            if f["check"].startswith(prefix):
                suffix = f["check"][len(prefix) :]
                covered.add("pod_restarts_" + suffix)
                if prefix == "pod_wait_":
                    covered.add("pod_err_" + suffix)
    hyps = [
        h for h in hyps if h.check is None or h.check not in covered or h.supersedes
    ]

    # производные симптомы (события, условия деплоймента, evicted) не отдельные
    # гипотезы, если уже есть точный диагноз по тому же поду
    failed_pods = [
        f["check"].split("_", 2)[2]
        for f in rep.findings
        if f["check"].startswith(("pod_wait_", "pod_oom_"))
    ]
    if failed_pods:
        variants = set()
        for p in failed_pods:
            variants.add(p)
            variants.add(p.replace(".", "/"))
            # имя пода = <deployment>-<replicaset>-<pod>: контроллер ищем по префиксу
            ns, _, pod = p.partition(".")
            parts = pod.split("-")
            if len(parts) > 2:
                base = "-".join(parts[:-2])
                variants.add(ns + "/" + base)
                variants.add(ns + "." + base)
        hyps = [
            h
            for h in hyps
            if h.check not in ("k8s_events_by_reason", "k8s_evicted")
            and not (
                h.check in ("k8s_deploy_conditions", "k8s_kubelet_log")
                and any(v in (h.evidence or "") for v in variants)
            )
        ]

    # дедупликация по близкому заголовку, оставляем более весомую
    seen = {}
    for h in hyps:
        k = h.key()
        if k not in seen or seen[k].score < h.score:
            seen[k] = h
    result = sorted(seen.values(), key=lambda h: -h.score)

    # не больше 10, но не режем до одной
    return result[:10]


# =============================================================================
# Вывод
# =============================================================================


def esc(s):
    return (s or "").replace("\t", " ").replace("\n", " ").strip()


def write_hypotheses(path, hyps):
    with open(path, "w", encoding="utf-8") as fh:
        for i, h in enumerate(hyps, 1):
            fh.write(
                "\t".join(
                    [
                        str(i),
                        h.confidence,
                        esc(h.title),
                        esc(h.evidence),
                        esc(h.next_step),
                    ]
                )
                + "\n"
            )


def render(rep, hyps, path):
    c = rep.counts()
    nf, nw, ns, ni = (
        c.get("FAIL", 0),
        c.get("WARN", 0),
        c.get("SKIP", 0),
        c.get("OK", 0),
    )
    lines = []
    a = lines.append

    a("# Диагностика ELMA365 — %s" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    a("")
    a("| Параметр | Значение |")
    a("|----------|----------|")
    a("| Хост | `%s` |" % (rep.text("host.hostname") or "неизвестен"))
    a("| elmadiag | %s |" % rep.text("elmadiag.version", VERSION))
    a(
        "| Kubernetes | %s |"
        % ("доступен" if rep.text("env.kube_ok") == "1" else "недоступен")
    )
    a(
        "| Namespace приложения | `%s` |"
        % (rep.text("elma.app_namespace") or "не определён")
    )
    a(
        "| Версия ELMA | `%s` |"
        % (rep.text("elma.helm_chart") or rep.text("elma.image") or "неизвестна")
    )
    a("| Анализ | python-корреляции |")
    a("")
    a("## Итог")
    a("")
    a("| FAIL | WARN | SKIP | INFO | OK |")
    a("|------|------|------|------|----|")
    a("| %d | %d | %d | %d | %d |" % (nf, nw, ns, rep.counts().get("INFO", 0), ni))
    a("")
    if nf:
        a(
            "**Провалено проверок (FAIL): %d.** Гипотезы ниже сводят их к вероятным "
            "причинам; число причин может быть меньше числа проверок." % nf
        )
    elif nw:
        a("**Критичных отклонений нет, есть предупреждения: %d.**" % nw)
    else:
        a("**Критичных отклонений не обнаружено.**")
    a("")

    a("## Гипотезы")
    a("")
    conf_ru = {"high": "высокая", "medium": "средняя", "low": "низкая"}
    for i, h in enumerate(hyps, 1):
        a("### %d. %s" % (i, h.title))
        a("")
        a("- **Уверенность:** %s" % conf_ru.get(h.confidence, h.confidence))
        if h.evidence:
            a("- **Доказательство:** %s" % h.evidence)
        if h.next_step:
            a("- **Что делать:** `%s`" % h.next_step)
        a("")

    a("## Изменения с прошлого прогона")
    a("")
    diff_path = os.path.join(rep.path, "diff.tsv")
    diff_rows = []
    if os.path.exists(diff_path):
        with open(diff_path, "r", encoding="utf-8", errors="replace") as _dh:
            lines_d = _dh.read().splitlines()
        for line in lines_d:
            parts = line.split("\t")
            if len(parts) >= 4:
                diff_rows.append(parts)
    if diff_rows:
        base = rep.text("diff.base", "")
        worse = [r for r in diff_rows if r[0] in ("!", "+")]
        better = [r for r in diff_rows if r[0] in ("~", "-")]
        if base:
            a("База: `%s`" % base)
            a("")
        a("- стало хуже или новое: **%d**" % len(worse))
        a("- стало лучше или ушло: **%d**" % len(better))
        a("")
        marks = {"+": "новое", "!": "хуже", "~": "лучше", "-": "больше не проверяется"}
        for r in worse + better:
            a("- %s: `%s` (%s → %s)" % (marks.get(r[0], r[0]), r[3], r[1], r[2]))
        a("")
    else:
        a("Сравнения нет: это первый прогон в этом каталоге отчётов.")
        a("")

    a("## Отклонения по слоям")
    a("")
    order = [
        "correlation",
        "host",
        "docker",
        "k8s-core",
        "k8s-workloads",
        "deps",
        "elma",
        "backup",
        "http",
        "logs",
        "context",
    ]
    by_sec = defaultdict(list)
    for f in rep.findings:
        if f["level"] in ("FAIL", "WARN", "SKIP"):
            by_sec[f["section"]].append(f)
    for sec in order:
        rows = by_sec.get(sec)
        if not rows:
            continue
        a("### %s" % sec)
        a("")
        for f in rows:
            mark = {"FAIL": "**FAIL**", "WARN": "**WARN**", "SKIP": "SKIP"}.get(
                f["level"], f["level"]
            )
            a("- %s `%s` — %s" % (mark, f["check"], f["message"]))
            if f["evidence"]:
                a("  - evidence: %s" % f["evidence"])
        a("")

    a("## Что проверено и в норме")
    a("")
    oks = [f["message"] for f in rep.findings if f["level"] == "OK"]
    if oks:
        for m in oks:
            a("- %s" % m)
    else:
        a("- проверок с явным OK нет")
    a("")

    a("## Пропущенные проверки")
    a("")
    skips = [f for f in rep.findings if f["level"] == "SKIP"]
    if not skips:
        a("Нет.")
    else:
        a(
            "Эти проверки **не выполнялись** — отсутствие результата здесь не означает норму."
        )
        a("")
        for f in skips:
            a(
                "- `%s` — %s%s"
                % (
                    f["check"],
                    f["message"],
                    (" (" + f["evidence"] + ")") if f["evidence"] else "",
                )
            )
    a("")

    a("## Метрики")
    a("")
    keys = sorted(rep.metrics.keys())
    if keys:
        a("| Ключ | Значение | Источник |")
        a("|-------|----------|----------|")
        for k in keys:
            a(
                "| `%s` | %s | %s |"
                % (k, esc(rep.metrics[k]), esc(rep.metric_src.get(k, "")))
            )
    else:
        a("Метрики не собраны.")
    a("")

    a("---")
    a("")
    if os.environ.get("ELMADIAG_NO_RAW") == "1":
        a(
            "Отчёт сформирован `elmadiag_analyze.py` %s. Сырые данные удалены "
            "по `--no-raw`: в каталоге нет `raw/`." % VERSION
        )
    else:
        a(
            "Отчёт сформирован `elmadiag_analyze.py` %s. Сырые данные — в каталоге "
            "`raw/`, они могут содержать чувствительную информацию и не "
            "предназначены для передачи наружу без просмотра." % VERSION
        )

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def render_analysis(rep, hyps, path):
    """Короткий блок «Анализ» для вставки в отчёт bash.

    Полный markdown рисует bash — здесь только то, чего он посчитать не может:
    сколько находок сведено в одну причину и во что именно.
    """
    lines = []
    a = lines.append
    counts = rep.counts()
    total = sum(counts.values()) if counts else 0
    a("## Анализ (python)")
    a("")
    if not hyps:
        a("Гипотез нет: отклонений, требующих объяснения, не найдено.")
        open(os.path.join(path, "analysis.md"), "w").write("\n".join(lines) + "\n")
        return
    a("Находок: %d, из них FAIL: %d, WARN: %d, SKIP: %d. Сведено в %d гипотез(ы)."
      % (total, counts.get("FAIL", 0), counts.get("WARN", 0), counts.get("SKIP", 0), len(hyps)))
    a("")
    for i, h in enumerate(hyps[:5], 1):
        a("%d. %s — %s" % (i, h.confidence, h.title))
        if h.next_step:
            a("   → %s" % h.next_step)
    if len(hyps) > 5:
        a("Остальные %d — в hypotheses.tsv." % (len(hyps) - 5))
    open(os.path.join(path, "analysis.md"), "w").write("\n".join(lines) + "\n")


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Анализ отчёта elmadiag: ранжированные гипотезы о неисправности"
    )
    ap.add_argument("dir", nargs="?", help="каталог отчёта (позиционно)")
    ap.add_argument("--report-dir", default=None, help="каталог отчёта")
    ap.add_argument(
        "--version", action="version", version="elmadiag_analyze " + VERSION
    )
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    path = args.report_dir or args.dir
    if not path:
        ap.error("укажите каталог отчёта: --report-dir DIR")
    if not os.path.isdir(path):
        sys.stderr.write("нет каталога: %s\n" % path)
        return 2
    if not os.path.exists(os.path.join(path, "findings.tsv")):
        sys.stderr.write("в каталоге нет findings.tsv: %s\n" % path)
        return 2

    rep = Report(path)
    hyps = analyze(rep)
    write_hypotheses(os.path.join(path, "hypotheses.tsv"), hyps)
    render_analysis(rep, hyps, path)

    if not args.quiet:
        c = rep.counts()
        print(
            "Гипотез: %d; FAIL=%d WARN=%d SKIP=%d"
            % (len(hyps), c.get("FAIL", 0), c.get("WARN", 0), c.get("SKIP", 0))
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
