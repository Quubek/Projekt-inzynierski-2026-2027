"""Fakty w obserwacji pochodzą ze źródeł; LLM dopisuje krótki komentarz."""

from log_analyzer.reporting.facts import event_details, report_facts


def _top(items):
    return ", ".join(f"{item['value']} ({item['entries']} wpisów)" for item in items[:3])


def compose_observation(events: list[dict], commentary: str) -> str:
    facts = report_facts(events)
    hosts = sorted({event["host"] for event in events if event.get("host")})
    host_text = ("Wyodrębnione hosty: " + ", ".join(hosts[:5]) + (" (podgląd)" if len(hosts) > 5 else "")
                 if hosts else "Do metadanych nie wyodrębniono nazwy hosta")
    scope = f"Wybrany zakres obejmuje {len(events)} wpisów. {host_text}. "
    if facts["source_local_range"]:
        value = facts["source_local_range"]
        scope += f"Zakres czasu źródłowego: {value['from']} — {value['to']}. "
    else:
        times = [event.get("timestamp_raw") or event.get("timestamp_local") or event.get("timestamp")
                 for event in events]
        times = [value for value in times if value]
        if times:
            scope += f"Czas pierwszego i ostatniego wpisu z dostępnym czasem: {times[0]} — {times[-1]}. "
    utc = sum(bool(event.get("timestamp")) for event in events)
    scope += f"Czas UTC ustalono dla {utc} z {len(events)} wpisów."
    if facts["entries_missing_year"]:
        scope += f" W {facts['entries_missing_year']} wpisach brakuje roku źródłowego."

    if "ssh" in facts:
        ssh = facts["ssh"]
        patterns = (f"Liczby wpisów SSH: Failed password — {ssh['failed_password_entries']}, "
                    f"authentication failure — {ssh['authentication_failure_entries']}, "
                    f"Invalid user — {ssh['invalid_user_entries']}, "
                    f"Accepted — {ssh['accepted_authentication_entries']}, "
                    f"session opened — {ssh['session_opened_entries']}. "
                    "To liczby wpisów, nie niezależnych prób; jedna próba może mieć kilka komunikatów. ")
        if facts["users_top_5"]:
            patterns += "Najczęstsze wyodrębnione konta: " + _top(facts["users_top_5"]) + ". "
        if facts["source_ips_top_5"]:
            patterns += "Najczęstsze wyodrębnione adresy źródłowe: " + _top(facts["source_ips_top_5"]) + "."
        examples = []
        for item in ssh["accepted_examples"]:
            line = f"linia {item['source_line']}" if item["source_line"] else f"zdarzenie {item['event_id']}"
            examples.append(f"Udane uwierzytelnienie: konto {item['user'] or 'nieustalone'}, "
                            f"adres źródłowy {item['source_ip'] or 'niewyodrębniony'}, {line}, "
                            f"czas źródłowy {item['source_time'] or 'nieustalony'}.")
        sessions = [event for event in events if event_details(event)["session_opened"]]
        if sessions:
            event = sessions[0]
            line = f"w linii {event['source_line']}" if event.get("source_line") else f"w zdarzeniu {event['event_id']}"
            examples.append(f"Komunikat o otwarciu sesji występuje {line}.")
        exceptions = " ".join(examples) or "W wybranym zakresie nie rozpoznano komunikatu Accepted ani otwarcia sesji SSH."
    else:
        patterns = "Wyodrębnione komponenty: " + _top(facts["components_top_5"]) + ". "
        levels = ", ".join(f"{name} — {count}" for name, count in facts["levels"].items() if name != "unknown")
        if levels:
            patterns += f"Poziomy odczytane z komunikatów lub metadanych: {levels}. "
        if facts["entries_with_failed_word"] or facts["entries_with_nonzero_hresult"]:
            patterns += (f"Słowo Failed występuje w {facts['entries_with_failed_word']} wpisach, "
                         f"a niezerowy HRESULT w {facts['entries_with_nonzero_hresult']}. "
                         "Te kategorie mogą się pokrywać; nie oznaczają liczby niezależnych incydentów.")
        else:
            patterns += "Liczby dotyczą wpisów, nie potwierdzonych incydentów."
        if facts["hresults_top_5"]:
            examples = []
            for item in facts["hresults_top_5"][:3]:
                event = next(event for event in events if item["value"] in event_details(event)["hresults"])
                line = f"linia {event['source_line']}" if event.get("source_line") else f"zdarzenie {event['event_id']}"
                examples.append(f"{item['value']} — {item['entries']} wpisów, przykład: {line}")
            exceptions = "Najczęstsze niezerowe kody HRESULT (podgląd): " + "; ".join(examples) + "."
        else:
            types = {}
            for event in events:
                kind = event.get("event_type") or "other"
                types[kind] = types.get(kind, 0) + 1
            exceptions = "Rozpoznane typy zdarzeń: " + ", ".join(f"{kind} — {count}" for kind, count in sorted(types.items())[:5]) + "."
    patterns = patterns.rstrip() + " " + " ".join(commentary.split())
    return "\n\n".join([scope.strip(), patterns.strip(), exceptions.strip()])
