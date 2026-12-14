"""Kategorie i wymagania katalogu, niezależne od parserów i modeli ML."""

from log_analyzer.detection.signature_rules import SIGNATURES
from log_analyzer.detection.soc_rules import SOC_RULES
from log_analyzer.detection.sigma_rules import SIGMA_RULES


CATEGORIES = {"security": "Bezpieczeństwo", "infrastructure": "Infrastruktura", "diagnostic": "Diagnostyka"}
AVAILABILITY = {"active": "Aktywna dla obsługiwanego źródła", "requires_source": "Wymaga obsługi źródła"}
_SECURITY_SIGNATURES = {"SIG-05-10", "SIG-05-11", "SIG-06-07", "SIG-07-11", "SIG-10-10", "SIG-11-08", "SIG-12-06"}


def rule_category(rule_id):
    if rule_id in SOC_RULES or rule_id.startswith("SSH-") or rule_id in _SECURITY_SIGNATURES:
        return "security"
    if rule_id.startswith("SIGMA-") and rule_id not in {"SIGMA-APACHE-001", "SIGMA-LNX-003"}:
        return "security"
    if rule_id == "LOG-001":
        return "diagnostic"
    if rule_id in SIGNATURES or rule_id in SIGMA_RULES or rule_id in {
        "HDFS-001", "HDFS-002", "HDFS-003", "HDFS-006", "HDFS-007", "HDFS-008",
        "LOG-002", "APACHE-001", "APACHE-002", "WIN-001", "WIN-002", "ANDROID-001",
    }:
        return "infrastructure"
    return None


def rule_metadata(rule_id):
    if rule_id in SOC_RULES:
        rule = SOC_RULES[rule_id]
        return dict(category="security", log_sources=rule["sources"],
                    availability="active" if rule["active"] else "requires_source",
                    required_fields=rule["required"], false_positives=rule["false_positives"], origin=rule["origin"])
    prefix = rule_id.split("-", 1)[0]
    if rule_id in SIGNATURES:
        sources = list(SIGNATURES[rule_id][2])
    elif rule_id.startswith("SIGMA-LNX-"):
        sources = ["Linux"]
    elif rule_id == "SIGMA-SSH-001":
        sources = ["SSH", "Linux"]
    else:
        sources = {"HDFS": ["HDFS"], "SSH": ["SSH"], "APACHE": ["Apache"],
                   "SIGMA": ["Apache"], "WIN": ["Windows Loghub"], "ANDROID": ["Android v1", "Android v2"]}.get(prefix, ["Źródła tekstowe"])
    labels = {"windows": "Windows Loghub", "hdfs": "HDFS", "hdfs_v1": "HDFS", "hdfs v2": "HDFS",
              "bgl": "BGL", "hpc": "HPC", "ssh": "SSH"}
    sources = list(dict.fromkeys(labels.get(source.casefold(), source[:1].upper() + source[1:]) for source in sources))
    return dict(category=rule_category(rule_id), log_sources=sources, availability="active",
                required_fields=(["host", "IP źródłowe", "czas", "wynik uwierzytelnienia"] if prefix == "SSH" and rule_id != "SSH-006" else ["komunikat zgodny ze źródłem i opisem reguły"]),
                false_positives="Legalna administracja lub problem działania systemu; sprawdź warunek reguły i kontekst zdarzenia.",
                origin="Adaptacja SigmaHQ — autorzy, UUID i licencja w opisie." if prefix == "SIGMA" else "Reguła własna projektu.")


def finding_categories(finding):
    saved = {rule.rule_id: rule.category for rule in finding.rule_definitions}
    return sorted({category for rule_id in finding.rule_ids if (category := saved.get(rule_id) or rule_category(rule_id))})


def category_label(finding):
    return ", ".join(CATEGORIES[key] for key in finding_categories(finding)) or (
        "Model ML — bez kategorii reguły" if finding.source == "ml" and not finding.rule_ids else "Nie ustalono kategorii")


def blocks_model(rule_ids):
    return any(rule_id != "LOG-001" and rule_metadata(rule_id)["availability"] == "active" for rule_id in rule_ids)
