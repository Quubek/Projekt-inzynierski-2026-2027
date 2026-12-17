"""Wspólna nawigacja, także dla raportów otwieranych z przyszłej analizy."""

import streamlit as st


VIEWS = {
    "home": "Start",
    "analysis": "Analiza logów",
    "findings": "Historia analiz",
    "history": "Historia raportów",
    "evaluation": "Ocena modeli",
    "rules": "Katalog reguł",
}


def _change_page(state_key: str, delta: int) -> None:
    st.session_state[state_key] += delta


def render_pagination(page: int, pages: int, total: int, total_label: str,
                      state_key: str, key_prefix: str, suffix: str = "") -> None:
    st.caption(f"{total_label}: {total} · Strona {page} z {pages}")
    previous, following = st.columns(2)
    previous.button("← Poprzednia", key=f"{key_prefix}_prev{suffix}", disabled=page == 1,
                    on_click=_change_page, args=(state_key, -1), width="stretch")
    following.button("Następna →", key=f"{key_prefix}_next{suffix}", disabled=page == pages,
                     on_click=_change_page, args=(state_key, 1), width="stretch")


def navigate(
    view: str, report_id: str | None = None, back: str = "history", *,
    finding_id: str | None = None, analysis_id: str | None = None,
) -> None:
    params = {"view": view}
    if analysis_id and view in ("analysis", "report_preview", "report", "finding", "findings"):
        params["analysis_id"] = analysis_id
    if view == "report" and report_id:
        params.update(report_id=report_id, back=back)
        if finding_id:
            params["finding_id"] = finding_id
        if analysis_id:
            params["analysis_id"] = analysis_id
    if view == "finding" and finding_id:
        params["finding_id"] = finding_id
    if view == "findings" and analysis_id:
        params["analysis_id"] = analysis_id
    st.query_params.from_dict(params)


def render_navigation(view: str) -> None:
    if view == "home":
        return

    if view in ("report", "finding"):
        home, previous, _ = st.columns([1, 1, 3])
    else:
        home = st.container()

    home.button(
        "← Powrót do startu", key="back_to_home",
        on_click=navigate, args=("home",),
    )
    if view == "report":
        back = st.query_params.get("back", "history")
        if back not in ("history", "analysis", "finding", "findings"):
            back = "history"
        previous.button(
            {"history": "← Wróć do historii", "analysis": "← Wróć do analizy",
             "finding": "← Wróć do wykrycia", "findings": "← Wróć do historii analiz"}[back],
            key="back_from_report", on_click=navigate, args=(back,),
            kwargs={"finding_id": st.query_params.get("finding_id"), "analysis_id": st.query_params.get("analysis_id")},
        )
    elif view == "finding":
        previous.button("← Wróć do historii analiz", key="back_to_findings", on_click=navigate, args=("findings",),
                        kwargs={"analysis_id": st.query_params.get("analysis_id")})
