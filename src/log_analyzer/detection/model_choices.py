"""Wspólne nazwy źródeł i formatów dla formularzy tekstu oraz plików."""

PREFERRED_MODELS = {"hdfs_v1_count_logreg", "hdfs_v3_tracebench_linearsvc", "thunderbird_outlier"}

SOURCE_TITLES = {
    "hdfs": "HDFS", "ssh": "SSH", "windows": "Windows", "linux": "Linux",
    "android": "Android", "mac": "macOS", "apache": "Apache", "hpc": "HPC",
    "healthapp": "HealthApp", "proxifier": "Proxifier", "spark": "Spark",
    "zookeeper": "ZooKeeper", "thunderbird": "Thunderbird", "hadoop": "Hadoop",
    "bgl": "BGL", "openstack": "OpenStack",
}
SOURCE_DESCRIPTIONS = {
    "hdfs": "Wybierz wariant danych HDFS. Logi tekstowe i tabela cech TraceBench wymagają różnych modeli.",
    "ssh": "Tekstowe logi uwierzytelniania sshd, analizowane regułami i modelem.",
    "windows": "Tekstowe logi w formacie Loghub Windows. Ten formularz nie obsługuje plików EVTX ani surowego XML.",
    "apache": "Dziennik błędów Apache w formacie Loghub (error log).",
    "thunderbird": "Logi superkomputera Thunderbird w formacie Loghub.",
    "hadoop": "Logi jednej aplikacji lub zadania Hadoop w jednej paczce.",
}


def choice_metadata(model: dict) -> dict:
    dataset = model["dataset"]
    lower = dataset.casefold().replace("_", " ")
    source_id = "hdfs" if lower.startswith("hdfs") else "android" if lower.startswith("android") else lower.replace(" ", "_")
    source_title = SOURCE_TITLES.get(source_id, dataset)
    if model["input_type"] == "trace_features":
        format_id = "hdfs_tracebench_csv"
        format_title = "Tabela cech HDFS_v3 TraceBench (CSV)"
        description = "CSV UTF-8 z kolumną TaskID i licznikami zdarzeń w kolejności treningowej; do 10 MB i 100 wierszy danych."
    elif source_id in ("hdfs", "android"):
        version = "v2" if "v2" in lower else "v1"
        format_id = f"{source_id}_{version}_logs"
        format_title = f"Logi tekstowe {source_title}_{version}"
        description = ("Logi HDFS_v1 z identyfikatorami BlockID; aplikacja tworzy sekwencje zdarzeń E1–E29."
                       if format_id == "hdfs_v1_logs" else f"Tekstowe logi zgodne ze zbiorem Loghub {source_title}_{version}.")
    else:
        format_id = source_id + "_logs"
        format_title = "Logi tekstowe " + source_title
        description = SOURCE_DESCRIPTIONS.get(source_id, f"Tekstowe logi zgodne ze zbiorem Loghub {dataset}.")
    return {
        "source_id": source_id, "source_title": source_title,
        "source_description": SOURCE_DESCRIPTIONS.get(source_id, f"Modele dla zbioru Loghub {dataset}."),
        "input_format": format_id, "input_format_title": format_title,
        "input_description": description, "preferred": model["model_id"] in PREFERRED_MODELS,
    }


def source_order(source_id: str):
    first = ("hdfs", "ssh", "windows", "linux")
    return (first.index(source_id), "") if source_id in first else (len(first), SOURCE_TITLES.get(source_id, source_id))


def preferred_model(models: list[dict]) -> dict:
    return next((model for model in models if model.get("preferred")), models[0])
