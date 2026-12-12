"""Route unmatched lines to a model while preserving original line numbers."""

import re
from collections.abc import Callable

from log_analyzer.contracts import ModelPredictionRequest, ModelPredictionResponse


def predict_selected_lines(
    request: ModelPredictionRequest,
    indices: list[int],
    predictor: Callable[[ModelPredictionRequest], ModelPredictionResponse],
) -> ModelPredictionResponse:
    if request.logs is None or not indices:
        raise ValueError("Predykcja wymaga niepustej listy wybranych linii.")
    if any(index < 0 or index >= len(request.logs) for index in indices) or len(set(indices)) != len(indices):
        raise ValueError("Niepoprawne numery linii przekazanych do modelu.")
    response = predictor(request.model_copy(update={"logs": [request.logs[index] for index in indices]}))

    def original_line(number: int) -> int:
        if number < 1 or number > len(indices):
            raise ValueError(f"Model zwrócił niepoprawny numer linii: {number}.")
        return indices[number - 1] + 1

    def item_id(value: str) -> str:
        match = re.fullmatch(r"linia (\d+)", value)
        if not match:
            raise ValueError(f"Nieoczekiwany identyfikator predykcji linii: {value}.")
        return f"linia {original_line(int(match.group(1)))}"

    predictions = [
        item.model_copy(update={
            "item_id": item_id(item.item_id),
            "source_lines": [original_line(line) for line in item.source_lines] if item.source_lines is not None else None,
        }) for item in response.predictions
    ]
    unscored = [
        item.model_copy(update={
            "item_id": item_id(item.item_id),
            "source_lines": [original_line(line) for line in item.source_lines],
        }) for item in response.unscored_items
    ]
    warnings = [
        re.sub(r"(?<=linię )\d+(?=:)", lambda match: str(original_line(int(match.group()))), warning)
        for warning in response.warnings
    ]
    return response.model_copy(update={"predictions": predictions, "unscored_items": unscored, "warnings": warnings})
