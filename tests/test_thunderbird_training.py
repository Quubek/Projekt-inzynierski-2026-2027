import io
import json
import os
import subprocess
import sys
import tarfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_thunderbird_training_uses_disjoint_time_ranges_and_reports_skips(tmp_path, monkeypatch):
    # Proces treningowy również musi widzieć pakiet w układzie src/.
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join(filter(None, [str(ROOT / "src"), os.environ.get("PYTHONPATH")])))
    def line(label, epoch, message):
        return f"{label} {epoch} 2005.11.10 node Nov 10 01:02:03 node/node {message}\n"

    data = (
        line("-", 1131600000, "ordinary message") * 20
        + line("VAPI", 1131600001, "fatal hardware failure") * 10
        + line("-", 1131700000, "ordinary message") * 10
        + line("ECC", 1131700001, "memory failure") * 2
        + "invalid entry\n"
    ).encode()
    archive_path = tmp_path / "input.tar.gz"
    with tarfile.open(archive_path, "w:gz") as archive:
        member = tarfile.TarInfo("Thunderbird.log")
        member.size = len(data)
        archive.addfile(member, io.BytesIO(data))
    model, metrics = tmp_path / "model.joblib", tmp_path / "metrics.json"
    command = [
        sys.executable, str(ROOT / "trening-modelu/train_thunderbird_alert.py"),
        str(archive_path), "--max-lines", "43", "--cutoff-epoch", "1131696000",
        "--model", str(model), "--metrics", str(metrics),
    ]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    result_metrics = json.loads(metrics.read_text())
    assert result_metrics["train_categories"] == {"-": 20, "VAPI": 10}
    assert result_metrics["test_categories"] == {"-": 10, "ECC": 2}
    assert result_metrics["skipped"] == {"invalid_format": 1}
    assert result_metrics["train_epoch_min_max"][1] < 1131696000
    assert result_metrics["test_epoch_min_max"][0] >= 1131696000
    assert sum(map(sum, result_metrics["confusion_matrix_labels_no_alert_alert"])) == 12
    rerun = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    assert rerun.returncode != 0 and "Nie nadpisuję" in rerun.stderr
