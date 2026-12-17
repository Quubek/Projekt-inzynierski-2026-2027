import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from log_analyzer.contracts import Finding
from log_analyzer.detection.finding_order import FINDING_SORT_FIELDS, FindingSortField, finding_sort_value
from log_analyzer.reporting.metadata import event_group_index, finding_groups, priority_summary
from log_analyzer.detection.rule_metadata import finding_categories, CATEGORIES


KATALOG_PROJEKTU = Path(__file__).resolve().parents[3]
SCIEZKA_BAZY = KATALOG_PROJEKTU / "runtime" / "raporty.sqlite3"


def inicjalizuj_baze() -> None:
    SCIEZKA_BAZY.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(SCIEZKA_BAZY)) as polaczenie:
        polaczenie.execute(
            """
            CREATE TABLE IF NOT EXISTS raporty (
                report_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                host TEXT,
                raport_json TEXT NOT NULL
            )
            """
        )
        polaczenie.execute(
            """
            CREATE TABLE IF NOT EXISTS analizy (
                analysis_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL,
                analiza_json TEXT NOT NULL
            )
            """
        )
        polaczenie.execute(
            """CREATE TABLE IF NOT EXISTS wykrycia (
                finding_id TEXT PRIMARY KEY, analysis_id TEXT NOT NULL, created_at TEXT NOT NULL,
                priority TEXT NOT NULL, rule_ids TEXT NOT NULL, node TEXT, title TEXT NOT NULL,
                finding_json TEXT NOT NULL
            )"""
        )
        polaczenie.execute("CREATE INDEX IF NOT EXISTS wykrycia_analysis ON wykrycia(analysis_id)")
        polaczenie.commit()


def zapisz_analize(analiza_json: str) -> None:
    dane = json.loads(analiza_json)
    inicjalizuj_baze()
    with closing(sqlite3.connect(SCIEZKA_BAZY)) as polaczenie:
        polaczenie.execute(
            "INSERT INTO analizy (analysis_id, created_at, analiza_json) VALUES (?, ?, ?)",
            (dane["analysis_id"], datetime.now(timezone.utc).isoformat(), analiza_json),
        )
        created_at = datetime.now(timezone.utc).isoformat()
        polaczenie.executemany(
            "INSERT INTO wykrycia (finding_id, analysis_id, created_at, priority, rule_ids, node, title, finding_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            [(item["finding_id"], dane["analysis_id"], created_at, item["priority"],
              "|" + "|".join(item["rule_ids"]) + "|", item.get("node"), item["title"],
              json.dumps(item, ensure_ascii=False)) for item in dane.get("findings", [])],
        )
        polaczenie.commit()


def aktualizuj_analize(analysis_id: str, analiza_json: str) -> None:
    inicjalizuj_baze()
    with closing(sqlite3.connect(SCIEZKA_BAZY)) as polaczenie:
        polaczenie.execute(
            "UPDATE analizy SET analiza_json = ? WHERE analysis_id = ?",
            (analiza_json, analysis_id),
        )
        polaczenie.commit()


def pobierz_analize(analysis_id: str) -> str | None:
    if not SCIEZKA_BAZY.is_file():
        return None
    with closing(sqlite3.connect(SCIEZKA_BAZY.resolve().as_uri() + "?mode=ro", uri=True)) as polaczenie:
        # Starsza baza może zawierać wyłącznie raporty.
        if not polaczenie.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'analizy'"
        ).fetchone():
            return None
        wynik = polaczenie.execute(
            "SELECT analiza_json FROM analizy WHERE analysis_id = ?", (analysis_id,),
        ).fetchone()
    return wynik[0] if wynik else None


def pobierz_wykrycia(*, limit=25, offset=0, analysis_id=None, priority=None, rule_id=None, query=None,
                     sort_by: FindingSortField | Literal["analysis"] | None = None, sort_order: str = "asc",
                     analysis_date_from: str | None = None, analysis_date_to: str | None = None,
                     grouped: bool = False, source=None, category=None) -> dict:
    if sort_by is not None and sort_by not in FINDING_SORT_FIELDS and not (grouped and sort_by == "analysis"):
        raise ValueError("Nieznana kolumna sortowania.")
    if sort_order not in {"asc", "desc"}:
        raise ValueError("Nieznany kierunek sortowania.")
    if category is not None and category not in CATEGORIES:
        raise ValueError("Nieznana kategoria reguły.")
    result = {"groups" if grouped else "findings": [], "total": 0, "limit": limit, "offset": offset}
    if not grouped:
        result["origins"] = {}
    if not SCIEZKA_BAZY.is_file():
        return result
    conditions, params = [], []
    for field, value in (("analysis_id", analysis_id), ("priority", priority)):
        if value is not None:
            conditions.append(f"{field} = ?")
            params.append(value)
    if source:
        conditions.append("coalesce(json_extract(finding_json, '$.source'), 'rules') IN (?, 'both')")
        params.append(source)
    if rule_id:
        conditions.append("instr(rule_ids, ?) > 0")
        params.append(f"|{rule_id}|")
    if query:
        conditions.append("(instr(lower(title), lower(?)) > 0 OR instr(lower(coalesce(node, '')), lower(?)) > 0)")
        params.extend([query, query])
    with closing(sqlite3.connect(SCIEZKA_BAZY.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        if not connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='wykrycia'").fetchone():
            return result
        connection.execute("BEGIN")
        if category:
            connection.create_function("has_rule_category", 2,
                lambda raw, selected: int(selected in finding_categories(Finding.model_validate_json(raw))), deterministic=True)
            conditions.append("has_rule_category(finding_json, ?) = 1")
            params.append(category)
        has_analyses = None
        if grouped or analysis_date_from or analysis_date_to:
            has_analyses = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='analizy'"
            ).fetchone()
        if analysis_date_from or analysis_date_to:
            if not has_analyses:
                return result
            # Czas analizy jest zapisywany jako ISO 8601 w UTC.
            date_conditions = ["a.analysis_id = wykrycia.analysis_id"]
            if analysis_date_from:
                date_conditions.append("substr(a.created_at, 1, 10) >= ?")
                params.append(analysis_date_from)
            if analysis_date_to:
                date_conditions.append("substr(a.created_at, 1, 10) <= ?")
                params.append(analysis_date_to)
            conditions.append("EXISTS (SELECT 1 FROM analizy a WHERE " + " AND ".join(date_conditions) + ")")
        where = " WHERE " + " AND ".join(conditions) if conditions else ""
        result["total"] = connection.execute("SELECT COUNT(*) FROM wykrycia" + where, params).fetchone()[0]
        if sort_by is None or sort_by == "analysis":
            order = ("CASE priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
                     "WHEN 'low' THEN 3 ELSE 4 END, created_at DESC, finding_id")
            select = "finding_json"
            select_params = []
        else:
            connection.create_function(
                "finding_sort_key", 2,
                lambda raw, field: finding_sort_value(Finding.model_validate_json(raw), field),
                deterministic=True,
            )
            select = "finding_json, finding_sort_key(finding_json, ?) AS sort_key"
            select_params = [sort_by]
            order = f"sort_key IS NULL, sort_key {sort_order.upper()}, created_at DESC, finding_id"
        if grouped:
            created = "(SELECT created_at FROM analizy WHERE analysis_id = wykrycia.analysis_id)" if has_analyses else "NULL"
            select += f", analysis_id, {created} AS analysis_created_at"
            direction = sort_order.upper() if sort_by == "analysis" else "DESC"
            order = f"analysis_created_at IS NULL, analysis_created_at {direction}, analysis_id, " + order
            start = max(0, offset - 1)
            preceding = offset - start
            rows = connection.execute(
                "SELECT " + select + " FROM wykrycia" + where + " ORDER BY " + order + " LIMIT ? OFFSET ?",
                [*select_params, *params, limit + preceding + 1, start],
            ).fetchall()
            selected = rows[preceding:preceding + limit]
            for row in selected:
                item_id, created_at = row[-2:]
                if not result["groups"] or result["groups"][-1]["analysis_id"] != item_id:
                    result["groups"].append({
                        "analysis_id": item_id, "created_at": created_at, "findings": [],
                        "continued_from_previous": False, "continues_on_next": False,
                    })
                result["groups"][-1]["findings"].append(json.loads(row[0]))
            if selected:
                result["groups"][0]["continued_from_previous"] = preceding > 0 and rows[0][-2] == selected[0][-2]
                following = preceding + len(selected)
                result["groups"][-1]["continues_on_next"] = following < len(rows) and rows[following][-2] == selected[-1][-2]
            return result
        rows = connection.execute(
            "SELECT " + select + " FROM wykrycia" + where + " ORDER BY " + order + " LIMIT ? OFFSET ?",
            [*select_params, *params, limit, offset],
        ).fetchall()
        result["findings"] = [json.loads(row[0]) for row in rows]
        analysis_ids = list(dict.fromkeys(item["analysis_id"] for item in result["findings"]))
        analyses, indexes = {}, {}
        if analysis_ids and connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='analizy'").fetchone():
            records = connection.execute(
                "SELECT analysis_id, created_at, json_extract(analiza_json, '$.log_format'), "
                "json_extract(analiza_json, '$.groups') FROM analizy WHERE analysis_id IN ("
                + ",".join("?" for _ in analysis_ids) + ")", analysis_ids,
            ).fetchall()
            for record in records:
                analyses[record[0]] = {"analysis_id": record[0], "created_at": record[1], "log_format": record[2]}
                indexes[record[0]] = event_group_index(json.loads(record[3] or "[]") or [])
        for finding in result["findings"]:
            result["origins"][finding["finding_id"]] = {
                "analysis": analyses.get(finding["analysis_id"]),
                "group_ids": finding_groups(finding, indexes.get(finding["analysis_id"], {})),
            }
    return result


def pobierz_liste_analiz(*, limit=100, offset=0, query=None):
    result = {"analyses": [], "total": 0, "limit": limit, "offset": offset}
    if not SCIEZKA_BAZY.is_file():
        return result
    with closing(sqlite3.connect(SCIEZKA_BAZY.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        if not connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='analizy'").fetchone():
            return result
        where, params = "", []
        if query:
            where = " WHERE instr(lower(analysis_id), lower(?)) > 0 OR instr(lower(coalesce(json_extract(analiza_json, '$.log_format'), '')), lower(?)) > 0"
            params = [query, query]
        connection.execute("BEGIN")
        result["total"] = connection.execute("SELECT COUNT(*) FROM analizy" + where, params).fetchone()[0]
        rows = connection.execute(
            "SELECT analysis_id, created_at, json_extract(analiza_json, '$.log_format') FROM analizy"
            + where + " ORDER BY julianday(created_at) DESC, analysis_id DESC LIMIT ? OFFSET ?",
            [*params, limit, offset],
        ).fetchall()
        result["analyses"] = [{"analysis_id": row[0], "created_at": row[1], "log_format": row[2]} for row in rows]
    return result


def pobierz_wykrycie(finding_id: str) -> str | None:
    if not SCIEZKA_BAZY.is_file():
        return None
    with closing(sqlite3.connect(SCIEZKA_BAZY.resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        if not connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='wykrycia'").fetchone():
            return None
        row = connection.execute("SELECT finding_json FROM wykrycia WHERE finding_id=?", (finding_id,)).fetchone()
    return row[0] if row else None


def zapisz_raport(raport_json: str) -> None:
    dane = json.loads(raport_json)

    with closing(sqlite3.connect(SCIEZKA_BAZY)) as polaczenie:
        polaczenie.execute(
            """
            INSERT INTO raporty (
                report_id, created_at, host, raport_json
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                dane["report_id"],
                dane["created_at"],
                dane["host"],
                raport_json,
            ),
        )
        polaczenie.commit()


def pobierz_raport(report_id: str) -> str | None:
    with closing(sqlite3.connect(SCIEZKA_BAZY)) as polaczenie:
        wynik = polaczenie.execute(
            "SELECT raport_json FROM raporty WHERE report_id = ?",
            (report_id,),
        ).fetchone()

    if wynik is None:
        return None

    return wynik[0]


def _report_hosts_query(where=""):
    return ("SELECT host AS name FROM raporty" + where +
            " UNION SELECT listed_host.value AS name FROM raporty, "
            "json_each(raport_json, '$.hosts') AS listed_host" + where)


_REPORT_KIND_SQL = """CASE
    WHEN json_extract(raport_json, '$.report_kind') IN ('groups', 'findings', 'events')
        THEN json_extract(raport_json, '$.report_kind')
    WHEN coalesce(json_array_length(raport_json, '$.findings'), 0) > 0
        OR json_type(raport_json, '$.finding') = 'object' THEN 'findings'
    WHEN coalesce(json_array_length(raport_json, '$.group_ids'), 0) > 0
        OR nullif(json_extract(raport_json, '$.group_id'), '') IS NOT NULL THEN 'groups'
    ELSE 'legacy' END"""

_REPORT_GROUPS_SQL = """SELECT value AS group_id FROM json_each(raport_json, '$.source_group_ids')
    UNION SELECT value FROM json_each(raport_json, '$.group_ids')
    UNION SELECT json_extract(raport_json, '$.group_id')
    UNION SELECT json_extract(raport_json, '$.finding.details.group_id')
    UNION SELECT json_extract(value, '$.details.group_id') FROM json_each(raport_json, '$.findings')"""


def _report_group_ids(report):
    findings = [*report.get("findings", [])]
    if report.get("finding"):
        findings.append(report["finding"])
    ids = [*report.get("source_group_ids", []), *report.get("group_ids", []), report.get("group_id")]
    ids.extend(item.get("details", {}).get("group_id") for item in findings)
    return list(dict.fromkeys(value for value in ids if isinstance(value, str) and value))


def pobierz_historie_raportow(
    *,
    limit: int = 25,
    offset: int = 0,
    host: str | None = None,
    unknown_host: bool = False,
    report_id_query: str | None = None,
    query: str | None = None,
    report_kind: str | None = None,
    finding_id: str | None = None,
    created_from: str | None = None,
    created_before: str | None = None,
) -> dict:
    """Odczyt historii bez tworzenia bazy i bez ładowania wszystkich raportów."""
    history = {
        "reports": [], "total": 0, "known_hosts": [], "known_host_count": 0,
        "latest_created_at": None, "limit": limit, "offset": offset,
    }
    if not SCIEZKA_BAZY.is_file():
        return history

    conditions = []
    parameters = []
    if host is not None:
        conditions.append("(host = ? OR EXISTS (SELECT 1 FROM json_each(raport_json, '$.hosts') AS selected_host WHERE selected_host.value = ?))")
        parameters.extend([host, host])
    if unknown_host:
        conditions.append("(host IS NULL AND (coalesce(json_array_length(raport_json, '$.hosts'), 0) = 0 "
                          "OR coalesce(json_extract(raport_json, '$.liczba_zdarzen_bez_hosta'), 0) > 0))")
    if report_id_query:
        conditions.append("instr(lower(report_id), lower(?)) > 0")
        parameters.append(report_id_query)
    if query:
        conditions.append("(instr(lower(report_id), lower(?)) > 0 OR EXISTS (SELECT 1 FROM ("
                          + _REPORT_GROUPS_SQL + ") WHERE instr(lower(group_id), lower(?)) > 0))")
        parameters.extend([query, query])
    if report_kind:
        conditions.append("(" + _REPORT_KIND_SQL + ") = ?")
        parameters.append(report_kind)
    if finding_id:
        conditions.append("(json_extract(raport_json, '$.finding.finding_id') = ? OR EXISTS "
                          "(SELECT 1 FROM json_each(raport_json, '$.findings') AS attached "
                          "WHERE json_extract(attached.value, '$.finding_id') = ?))")
        parameters.extend([finding_id, finding_id])
    if created_from:
        conditions.append("julianday(created_at) >= julianday(?)")
        parameters.append(created_from)
    if created_before:
        conditions.append("julianday(created_at) < julianday(?)")
        parameters.append(created_before)

    where = " WHERE " + " AND ".join(conditions) if conditions else ""
    order = " ORDER BY julianday(created_at) DESC, created_at DESC, report_id DESC"
    uri = SCIEZKA_BAZY.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as connection:
        connection.row_factory = sqlite3.Row
        connection.execute("BEGIN")
        totals = connection.execute(
            "SELECT COUNT(*) AS total FROM raporty" + where,
            parameters,
        ).fetchone()
        history["total"] = totals["total"]
        history["known_host_count"] = connection.execute(
            "SELECT COUNT(*) FROM (" + _report_hosts_query(where) + ") WHERE name IS NOT NULL",
            [*parameters, *parameters],
        ).fetchone()[0]
        history["known_hosts"] = [
            row[0] for row in connection.execute(
                "SELECT name FROM (" + _report_hosts_query() + ") WHERE name IS NOT NULL ORDER BY name"
            )
        ]
        latest = connection.execute(
            "SELECT created_at FROM raporty" + where + order + " LIMIT 1", parameters
        ).fetchone()
        history["latest_created_at"] = latest[0] if latest else None
        rows = connection.execute(
            "SELECT report_id, created_at, host, raport_json, " + _REPORT_KIND_SQL + " AS report_kind FROM raporty"
            + where + order + " LIMIT ? OFFSET ?",
            [*parameters, limit, offset],
        ).fetchall()

    for row in rows:
        report = json.loads(row["raport_json"])
        if not isinstance(report, dict) or not isinstance(report.get("tresc", {}), dict):
            raise ValueError("Niepoprawna struktura zapisanego raportu.")
        history["reports"].append({
            "report_id": row["report_id"],
            "created_at": row["created_at"],
            "host": row["host"],
            "hosts": report.get("hosts", []),
            "liczba_zdarzen_bez_hosta": report.get("liczba_zdarzen_bez_hosta", 0),
            "liczba_zdarzen": report.get("liczba_zdarzen"),
            "podsumowanie": report.get("tresc", {}).get("obserwacja") or report.get("tresc", {}).get("podsumowanie", ""),
            "report_kind": row["report_kind"],
            "group_ids": _report_group_ids(report),
            **priority_summary(report),
        })
    return history
