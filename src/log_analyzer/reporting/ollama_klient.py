import json
import sqlite3
import os
import re
from datetime import datetime, timezone
from uuid import uuid4

from httpx import TimeoutException
from ollama import Client, ResponseError
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from log_analyzer.contracts import ReportPreparation, ReportText, RaportZdarzen, UstrukturyzowanaTrescRaportu
from log_analyzer.reporting.input import prepare_report_input
from log_analyzer.reporting.prompt import (
    PROMPT_VERSION, REPORT_MODEL, REPORT_SYSTEM_PROMPT, SSH_REPORT_INSTRUCTIONS, WINDOWS_REPORT_INSTRUCTIONS,
)
from log_analyzer.reporting.validation import observation_conflict
from log_analyzer.reporting.observation import compose_observation
from log_analyzer.storage.sqlite_repo import (
    inicjalizuj_baze,
    pobierz_raport,
    zapisz_raport,
)

class OpisModelu(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    obserwacja: ReportText = Field(description="Fakty, wzorce i istotne wyjątki. Dla dużego zakresu trzy akapity oddzielone pustą linią.")
    ograniczenia_oceny: list[ReportText] = Field(max_length=5)
    zalecenia: list[ReportText] = Field(min_length=2, max_length=3)


class RozwinietyOpisModelu(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    komentarz_do_obserwacji: ReportText = Field(description="Dwa lub trzy krótkie zdania o charakterze komunikatów. Bez powtarzania liczb, czasu, kont, adresów i identyfikatorów; aplikacja wstawi te fakty.")
    ograniczenia_oceny: list[ReportText] = Field(max_length=3)
    zalecenia: list[ReportText] = Field(min_length=2, max_length=3)


class EmptyModelOutputError(ValueError):
    """Pusta odpowiedź jest błędem generatora, nie danych użytkownika."""


class ContradictoryModelOutputError(ValueError):
    """Odpowiedź LLM przeczy wyodrębnionym metadanym."""


# Sprawdzamy bezpośrednie stwierdzenie braku pola, nie dowolne „brak”
# w pobliżu jego nazwy. Brak strefy lub kontekstu czasu nie jest brakiem czasu.
_ABSENCE = r"\b(?:brak(?:uje)?|bez|nie (?:ma|zawiera\w*|podano|przekazano|wyodrębniono|ustalono|zapisano))"
_INFORMATION = r"(?:\s+(?:informacji|danych)(?:\s+(?:o|dotyczących))?)?"
_TIME = r"czas(?:u|ie|em)?\s+(?:źródłow|lokaln)\w*"
_UTC_QUALIFIER = r"\s+(?:w\s+(?:strefie\s+|formacie\s+)?UTC|przeliczon\w*\s+na\s+UTC)\b"
_MISSING_TIME = re.compile(
    _ABSENCE + _INFORMATION + r"\s+" + _TIME + r"\b(?!" + _UTC_QUALIFIER + r")"
    + r"|\bczas(?:y)?\s+(?:źródłow|lokaln)\w*\s+(?:nie (?:jest|są) dostępn\w*|(?:jest |są )?nieznan\w*)\b",
    re.I,
)
_MISSING_HOST = re.compile(_ABSENCE + _INFORMATION + r"\s+ho(?:st\w*|ście)\b", re.I)
_SOURCE_TIME_IS_UTC = re.compile(
    r"\bczas(?:y)? źródłow(?:y|e) (?:jest |są )?(?:(?:podan\w*|zapisan\w*) )?(?:w formacie |w strefie |w |to )UTC\b",
    re.I,
)


def _metadata_instructions(events: list[dict]) -> str:
    source_times = sum(bool(event.get("timestamp_local") or event.get("timestamp_raw") or event.get("timestamp")) for event in events)
    utc_times = sum(bool(event.get("timestamp")) for event in events)
    hosts = sum(bool(event.get("host")) for event in events)
    facts = (
        f"\nFAKTY WYLICZONE PRZEZ APLIKACJĘ DLA TEGO RAPORTU\n"
        f"Liczba zdarzeń: {len(events)}. Czas źródłowy wyodrębniono dla {source_times}. "
        f"Czas UTC ustalono dla {utc_times}. Host źródłowy wyodrębniono dla {hosts}.\n"
    )
    if source_times == len(events):
        facts += "Każdy wpis ma dostępny czas. Nie wymieniaj braku czasu źródłowego jako ograniczenia.\n"
    if source_times and utc_times == 0:
        facts += (
            "Dostępny jest czas źródłowy, ale nie ustalono czasu UTC. "
            "Możesz opisać brak ustalonej strefy, ale nie brak daty i godziny.\n"
        )
    if utc_times == len(events):
        facts += "Każdy wpis ma ustalony czas UTC; nie twierdź, że brakuje możliwości ustalenia czasu UTC.\n"
    return facts


def _metadata_conflict(content: OpisModelu, events: list[dict]) -> str | None:
    text = "\n".join([content.obserwacja, *content.ograniczenia_oceny, *content.zalecenia])
    if all(event.get("timestamp_local") or event.get("timestamp_raw") or event.get("timestamp") for event in events):
        if _MISSING_TIME.search(text):
            return "Każde zdarzenie ma czas wyodrębniony do metadanych; nie twierdź, że brakuje czasu źródłowego."
    if all(event.get("host") for event in events) and _MISSING_HOST.search(text):
        return "Każde zdarzenie ma wyodrębnionego hosta; nie twierdź, że brakuje hosta."
    if not any(event.get("timestamp") for event in events) and _SOURCE_TIME_IS_UTC.search(text):
        return "Nie ustalono czasu UTC; nie przypisuj czasu źródłowego do UTC."
    return observation_conflict(content.obserwacja, content.ograniczenia_oceny, events)


def generuj_opis_zdarzen(zdarzenia: list[dict], *, context: dict | None = None) -> UstrukturyzowanaTrescRaportu:
    if not zdarzenia:
        raise ValueError("Lista zdarzeń jest pusta.")

    prepared = prepare_report_input(zdarzenia, context)
    dane_zdarzen = json.dumps(prepared.payload, ensure_ascii=False, separators=(",", ":"))

    expanded = len(zdarzenia) > 20
    response_model = RozwinietyOpisModelu if expanded else OpisModelu
    schemat = response_model.model_json_schema()
    instructions = REPORT_SYSTEM_PROMPT
    if prepared.payload["facts"].get("ssh"):
        instructions += SSH_REPORT_INSTRUCTIONS
    if prepared.payload["facts"].get("source_family"):
        instructions += WINDOWS_REPORT_INSTRUCTIONS
    prompt = (
        instructions + _metadata_instructions(zdarzenia) + "\nSchemat JSON odpowiedzi:\n"
        + json.dumps(schemat, ensure_ascii=False)
        )
    if expanded:
        prompt += ("\nDLA TEGO DUŻEGO ZAKRESU: nie pisz całej obserwacji. Aplikacja wstawi do niej zakres, "
                   "dokładne liczniki, konta, adresy i ważne wyjątki ze źródłami w trzech akapitach. "
                   "Zwróć tylko komentarz_do_obserwacji: dwa lub trzy krótkie zdania o rodzajach komunikatów, "
                   "bez liczb, identyfikatorów, kont, czasu i IP. Nie powtarzaj statystyk. "
                   "Nie uogólniaj na wszystkie wpisy i nie potwierdzaj ataku. "
                   "Ograniczenia: najwyżej trzy istotne kwestie. Zalecenia: dwie lub trzy konkretne czynności.")

    client = Client(
        host=os.getenv("OLLAMA_URL", "http://localhost:11434"),
        timeout=240.0,
    )

    correction = None
    previous_output = None
    for _ in range(2):
        messages = [
            {"role": "system", "content": prompt + (f"\nPoprzednia odpowiedź była sprzeczna z metadanymi: {correction}" if correction else "")},
            {"role": "user", "content": dane_zdarzen},
        ]
        if previous_output is not None:
            messages.extend([
                {"role": "assistant", "content": previous_output},
                {"role": "user", "content": f"Popraw poprzednią odpowiedź: {correction} Zwróć cały poprawiony JSON zgodny ze schematem, bez dopisywania nowych faktów."},
            ])
        response = client.chat(
            model=REPORT_MODEL,
            messages=messages,
            format=schemat,
            stream=False,
            options={"num_ctx": 8192, "num_predict": 2048, "temperature": 0.1},
        )
        opis = response.message.content
        if not opis or not opis.strip():
            raise EmptyModelOutputError("Model zwrócił pustą odpowiedź.")
        parsed = response_model.model_validate_json(opis)
        content = (OpisModelu(obserwacja=compose_observation(zdarzenia, parsed.komentarz_do_obserwacji),
                             ograniczenia_oceny=parsed.ograniczenia_oceny, zalecenia=parsed.zalecenia)
                   if expanded else parsed)
        correction = _metadata_conflict(content, zdarzenia)
        if expanded and not correction:
            if re.search(r"\d|\b(?:wszystkie|każdy|każda|wyłącznie)\b", parsed.komentarz_do_obserwacji, re.I):
                correction = ("Pole komentarz_do_obserwacji ma zawierać tylko dwa lub trzy zdania o rodzajach komunikatów. "
                              "Usuń z tego pola cyfry, kody i uogólnienia 'wszystkie/każdy/wyłącznie'. "
                              "Dokładne fakty wstawi aplikacja. Nie zmieniaj poprawnych zaleceń i ograniczeń.")
        if correction is None:
            break
        previous_output = opis
    if correction:
        raise ContradictoryModelOutputError(correction)
    finding = (context or {}).get("finding")
    if finding:
        reason = finding["reason"]
    elif (context or {}).get("findings"):
        reason = "\n\n".join(f"{item['title']}: {item['reason']}" for item in context["findings"])
    elif (context or {}).get("manual_selection", {}).get("event_count"):
        reason = "Wpisy wybrano ręcznie; do raportu nie przekazano wyniku detekcji. Sam wybór nie oznacza obecności ani braku anomalii."
    elif (context or {}).get("manual_selection"):
        reason = "Grupy wybrano ręcznie; do raportu nie przekazano wyniku detekcji. Sam wybór nie oznacza obecności ani braku anomalii."
    else:
        reason = "Do raportu nie przekazano wyniku detekcji."
    return UstrukturyzowanaTrescRaportu(
        **content.model_dump(),
        powod_wskazania=reason,
        kluczowe_zdarzenia=[f"{event['event_id']}: {event['raw']}" for event in zdarzenia],
    )

def generuj_raport(zdarzenia: list[dict], *, context: dict | None = None) -> RaportZdarzen:
    if not zdarzenia:
        raise ValueError("Lista zdarzeń jest pusta.")

    event_ids = [zdarzenie["event_id"] for zdarzenie in zdarzenia]

    if len(set(event_ids)) != len(event_ids):
        raise ValueError("Identyfikatory zdarzeń nie mogą się powtarzać.")

    hosty = {zdarzenie.get("host") for zdarzenie in zdarzenia}

    host = next(iter(hosty)) if len(hosty) == 1 else None

    czasy = [
        datetime.fromisoformat(zdarzenie["timestamp"])
        for zdarzenie in zdarzenia
        if zdarzenie.get("timestamp") is not None
    ]

    if any(czas.tzinfo is None for czas in czasy):
        raise ValueError("Czas zdarzenia musi zawierać strefę czasową.")

    czasy = [czas.astimezone(timezone.utc) for czas in czasy]

    prepared = prepare_report_input(zdarzenia, context)
    tresc = generuj_opis_zdarzen(zdarzenia, context=context)
    source_times = sum(bool(event.get("timestamp_local") or event.get("timestamp_raw") or event.get("timestamp")) for event in zdarzenia)
    uwagi = [
        "Treść LLM nie została w pełni sprawdzona pod kątem zgodności z logami; sprawdź ją ze źródłami.",
        "Automatycznie sprawdzono tylko wybrane sprzeczności dotyczące czasu, hosta, udanych uwierzytelnień SSH i niepowodzeń CBS/CSI; nie jest to pełna weryfikacja treści.",
        f"Czas źródłowy wyodrębniono do metadanych dla {source_times} z {len(zdarzenia)} zdarzeń; czas UTC ustalono dla {len(czasy)}. Brak wyodrębnienia czasu lub hosta nie oznacza ich braku w surowym logu.",
        "Powód wskazania pochodzi z danych analizy lub ręcznego wyboru, nie z odpowiedzi LLM.",
    ]
    if context and context.get("manual_selection") and not context.get("finding"):
        uwagi.append("Ręczny wybór danych nie przekazuje wyniku detekcji do raportu i nie oznacza braku anomalii.")
    if context and (context.get("finding", {}).get("source") in ("ml", "both")
                    or any(item.get("source") in ("ml", "both") for item in context.get("findings", []))):
        uwagi.append("Score modelu nie ma potwierdzonej kalibracji i nie określa potwierdzonego ryzyka incydentu.")
    if context and context.get("data_scope") in ("sample", "unknown"):
        uwagi.append("Kompletność danych źródłowych nie jest potwierdzona.")

    return RaportZdarzen(
        report_id=uuid4(),
        report_kind=("findings" if context and (context.get("finding") or context.get("findings")) else
                     "groups" if context and context.get("manual_selection", {}).get("group_count") else "events"),
        created_at=datetime.now(timezone.utc),
        event_ids=event_ids,
        host=host,
        hosts=sorted(value for value in hosty if value),
        liczba_zdarzen_bez_hosta=sum(not event.get("host") for event in zdarzenia),
        liczba_zdarzen=len(zdarzenia),
        liczba_zdarzen_bez_czasu=len(zdarzenia) - len(czasy),
        czas_od=min(czasy) if czasy else None,
        czas_do=max(czasy) if czasy else None,
        tresc=tresc,
        czas_zrodlowy_od=min((event["timestamp_local"] for event in zdarzenia if event.get("timestamp_local")), default=None),
        czas_zrodlowy_do=max((event["timestamp_local"] for event in zdarzenia if event.get("timestamp_local")), default=None),
        llm_input_mode=prepared.mode, llm_event_ids=prepared.event_ids,
        llm_omitted_events=len(zdarzenia) - len(prepared.event_ids),
        prompt_version=PROMPT_VERSION, llm_model=REPORT_MODEL,
        uwagi_weryfikacji=uwagi,
        preparation=ReportPreparation(
            validation_scope="selected_fact_checks",
            events_with_source_time=source_times, events_with_utc=len(czasy),
            events_with_host=sum(bool(event.get("host")) for event in zdarzenia),
            events_without_timezone=sum(
                bool(event.get("timestamp_local") or event.get("timestamp_raw"))
                and not event.get("timestamp") and event.get("timezone_source", "unknown") == "unknown"
                for event in zdarzenia
            ),
            data_scope=(context or {}).get("data_scope", "unknown"),
        ),
    )


def main() -> None:
    # Przykladowe zdarzenia do sprawdzenia generatora.
    zdarzenia = [
        {
            "event_id": "test-001",
            "timestamp": None,
            "host": "server01",
            "raw": "Failed password for admin from 192.0.2.10 port 51234 ssh2",
        },
        {
            "event_id": "test-002",
            "timestamp": None,
            "host": "server01",
            "raw": "Failed password for admin from 192.0.2.10 port 51235 ssh2",
        },
    ]
    
    inicjalizuj_baze()

    raport = generuj_raport(zdarzenia)
    zapisz_raport(raport.model_dump_json())

    print(f"\nZapisano raport: {raport.report_id}")

    zapisany_json = pobierz_raport(str(raport.report_id))

    if zapisany_json is None:
        raise RuntimeError("Nie znaleziono zapisanego raportu.")

    odczytany_raport = RaportZdarzen.model_validate_json(zapisany_json)

    if odczytany_raport != raport:
        raise RuntimeError("Odczytany raport różni się od zapisanego.")

    print("\nRaport odczytany z SQLite:")
    print(odczytany_raport.model_dump_json(indent=2))
    print("\nZapis i odczyt poprawne — raporty są identyczne.")


if __name__ == "__main__":
    try:
        main()
    except ConnectionError:
        raise SystemExit(
            "Nie można połączyć się z Ollamą. Uruchom ją i spróbuj ponownie."
        )
    except TimeoutException:
        raise SystemExit(
            "Przekroczono czas oczekiwania na odpowiedź Ollamy."
        )
    except ResponseError as blad:
        raise SystemExit(f"Ollama zwróciła błąd: {blad}")
    except ValidationError as blad:
        raise SystemExit(
            f"Dane nie są zgodne ze strukturą raportu:\n{blad}"
        )
    except ValueError as blad:
        raise SystemExit(f"Błąd danych: {blad}")
    except sqlite3.Error as blad:
        raise SystemExit(f"Błąd bazy SQLite: {blad}")
