"""Niezależne strony tabel, resetowane po zmianie filtrów lub rozmiaru strony."""

import json
import math

import streamlit as st


def _set_page(key, value):
    st.session_state[key] = value


def page_controls(total, key, fingerprint=""):
    saved = st.session_state.get(key + "_saved", {})
    size_key, page_key = key + "_size", key + "_page"
    if size_key not in st.session_state:
        st.session_state[size_key] = saved.get("size", 50)
    size_col, previous, number, following = st.columns([2, 1, 2, 1], vertical_alignment="bottom")
    size = size_col.selectbox("Liczba wierszy", [25, 50, 100], key=size_key)
    identity = json.dumps([fingerprint, size], default=str)
    if saved.get("identity") != identity:
        st.session_state[page_key] = 1
    elif page_key not in st.session_state:
        st.session_state[page_key] = saved.get("page", 1)
    pages = max(1, math.ceil(total / size))
    page = max(1, min(pages, st.session_state.get(page_key, 1)))
    st.session_state[page_key] = page
    previous.button("Poprzednia", key=key + "_previous", disabled=page <= 1,
                    on_click=_set_page, args=(page_key, page - 1))
    page = number.number_input("Strona", min_value=1, max_value=pages, step=1, key=page_key, disabled=total == 0)
    following.button("Następna", key=key + "_next", disabled=page >= pages,
                     on_click=_set_page, args=(page_key, page + 1))
    st.session_state[key + "_saved"] = {"size": size, "page": page, "identity": identity}
    start = (page - 1) * size
    st.caption(f"Pasuje do filtrów: {total}. Wyświetlono {start + 1 if total else 0}–{min(start + size, total)} "
               f"z {total} wyników. Strona {page} z {pages}.")
    return start, size, page
