"""Kaskadowy wybór źródła, formatu wejścia i zgodnego modelu."""

import streamlit as st

from log_analyzer.detection.model_choices import choice_metadata, preferred_model, source_order


def _remember(key):
    st.session_state["saved_" + key] = st.session_state[key]
    st.session_state.pop("pending_analysis", None)


def _reset_model():
    _remember("analysis_input_format")
    st.session_state["analysis_model_id"] = "auto"
    st.session_state["saved_analysis_model_id"] = "auto"


def _reset_source():
    _remember("analysis_source_id")
    st.session_state["analysis_input_format"] = ""
    st.session_state["saved_analysis_input_format"] = ""
    st.session_state["analysis_model_id"] = "auto"
    st.session_state["saved_analysis_model_id"] = "auto"


def render_model_picker(models):
    models = [{**model, **choice_metadata(model)} for model in models]
    sources = {model["source_id"]: model for model in models}
    # Po opuszczeniu widoku Streamlit usuwa widget nadrzędny; zależne klucze
    # mogły pozostać jako zwykłe wartości po wcześniejszym resecie źródła.
    restore_selection = "analysis_source_id" not in st.session_state
    for key, default in (("analysis_source_id", "auto"), ("analysis_input_format", ""), ("analysis_model_id", "auto")):
        if restore_selection or key not in st.session_state:
            st.session_state[key] = st.session_state.get("saved_" + key, default)
    if st.session_state["analysis_source_id"] not in {"auto", *sources}:
        st.session_state["analysis_source_id"] = "auto"
        st.session_state["analysis_input_format"] = ""
        st.session_state["analysis_model_id"] = "auto"
    source_id = st.selectbox(
        "Źródło danych", ["auto", *sorted(sources, key=source_order)], key="analysis_source_id",
        format_func=lambda value: "Rozpoznaj automatycznie" if value == "auto" else sources[value]["source_title"],
        on_change=_reset_source,
    )
    st.session_state["saved_analysis_source_id"] = source_id
    if source_id == "auto":
        st.session_state["analysis_model_id"] = "auto"
        st.session_state["saved_analysis_model_id"] = "auto"
        st.caption("Po dodaniu danych aplikacja zaproponuje źródło, format wejścia i model. Przed analizą potwierdzisz wybór.")
        return "auto", None, source_id, "auto"
    source_models = [model for model in models if model["source_id"] == source_id]
    formats = {model["input_format"]: model for model in source_models}
    st.caption(sources[source_id]["source_description"])
    if st.session_state["analysis_input_format"] not in formats:
        st.session_state["analysis_input_format"] = source_models[0]["input_format"]
    if len(formats) > 1:
        input_format = st.selectbox(
            "Format wejścia", list(formats), key="analysis_input_format",
            format_func=lambda value: formats[value]["input_format_title"], on_change=_reset_model,
        )
    else:
        input_format = next(iter(formats))
        st.session_state["analysis_input_format"] = input_format
        st.caption("Format wejścia: " + formats[input_format]["input_format_title"])
    st.session_state["saved_analysis_input_format"] = input_format
    compatible = {model["model_id"]: model for model in source_models if model["input_format"] == input_format}
    if st.session_state["analysis_model_id"] not in compatible:
        st.session_state["analysis_model_id"] = preferred_model(list(compatible.values()))["model_id"]
    model_id = st.selectbox(
        "Model", list(compatible), key="analysis_model_id", disabled=len(compatible) == 1,
        format_func=lambda value: compatible[value]["title"] + (" (proponowany)" if compatible[value]["preferred"] else ""),
        on_change=_remember, args=("analysis_model_id",),
    )
    st.session_state["saved_analysis_model_id"] = model_id
    model = compatible[model_id]
    st.caption("Wejście: " + model["input_description"])
    with st.expander("Szczegóły modelu"):
        st.text(f"Model: {model['title']}\nZbiór treningowy: {model['dataset']}\nZadanie: {model['task']}")
        st.text("Uczenie: " + ("nienadzorowane" if model["training_type"] == "unsupervised" else "nadzorowane"))
        st.text(model["note"])
        if model["training_type"] == "unsupervised":
            st.caption("Score wskazuje odstępstwo od danych treningowych; nie jest prawdopodobieństwem anomalii.")
        elif "linearsvc" in model_id:
            st.caption("Przekształcony margines modelu nie jest skalibrowanym prawdopodobieństwem.")
        else:
            st.caption("Score klasy dodatniej nie musi być skalibrowany i nie potwierdza incydentu.")
        st.caption("Metryki i porównania są dostępne w zakładce Ocena modeli.")
    return model_id, model, source_id, input_format
