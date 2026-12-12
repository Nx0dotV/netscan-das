import csv
import io
import re
from datetime import datetime

import streamlit as st

from scanner import SERVICES, resolve_target, run_scan

st.set_page_config(page_title="NetScan Pro", page_icon="🛡️", layout="wide")

# `use_container_width` was deprecated in newer Streamlit in favour of `width="stretch"`.
_VER = tuple(int(p) for p in re.findall(r"\d+", st.__version__)[:2])
STRETCH = {"width": "stretch"} if _VER >= (1, 50) else {"use_container_width": True}

st.title("🛡️ NetScan Pro")
st.caption("Interactive TCP service availability scanner")
st.info(
    "Checks TCP connection availability only. It does not identify vulnerabilities "
    "or determine whether a service is secure. Scan only systems you own or have "
    "explicit permission to test."
)

with st.sidebar:
    st.header("Scan configuration")
    target = st.text_input("Target IP or hostname", value="127.0.0.1")
    selected_services = st.multiselect(
        "Services", options=list(SERVICES), default=list(SERVICES)
    )
    timeout = st.slider("Connection timeout (seconds)", 0.5, 10.0, 3.0, step=0.5)
    authorized = st.checkbox("I own this target or have permission to scan it.")
    scan_button = st.button("▶ Start scan", type="primary", **STRETCH)


def scan_with_progress(address: str) -> list[dict]:
    progress = st.progress(0, text="Starting checks…")

    def on_progress(done: int, total: int, name: str) -> None:
        progress.progress(done / total, text=f"Checked {done} of {total} — last: {name}")

    try:
        return run_scan(address, selected_services, timeout, on_progress)
    finally:
        progress.empty()


def to_csv(rows: list[dict]) -> bytes:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8")


if scan_button:
    if not authorized:
        st.error("Please confirm that you are authorized to scan this target.")
    elif not selected_services:
        st.error("Select at least one service.")
    else:
        try:
            resolved = resolve_target(target)
        except ValueError as exc:
            st.error(str(exc))
        else:
            results = scan_with_progress(resolved)
            st.session_state.update(
                results=results,
                target=target.strip(),
                resolved=resolved,
                scan_time=datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z"),
            )

if "results" in st.session_state:
    results = st.session_state["results"]
    st.subheader(f"Results — {st.session_state['target']}")
    st.caption(
        f"Resolved address: `{st.session_state['resolved']}` · "
        f"Last scan: {st.session_state['scan_time']}"
    )

    counts = {s: 0 for s in ("OPEN", "CLOSED")}
    for row in results:
        if row["Status"] in counts:
            counts[row["Status"]] += 1

    c1, c2, c3 = st.columns(3)
    c1.metric("Open", counts["OPEN"])
    c2.metric("Closed", counts["CLOSED"])
    c3.metric("No response / errors", len(results) - counts["OPEN"] - counts["CLOSED"])

    st.dataframe(results, hide_index=True, **STRETCH)

    safe_target = re.sub(r"[^A-Za-z0-9._-]", "_", st.session_state["target"])[:60] or "target"
    st.download_button(
        "⬇ Download CSV report",
        data=to_csv(results),
        file_name=f"netscan_{safe_target}.csv",
        mime="text/csv",
    )

st.divider()
st.caption(
    "Status notes: OPEN means the TCP handshake succeeded. CLOSED usually means "
    "the host actively refused the connection. NO RESPONSE is inconclusive; a "
    "firewall, packet loss, or an unresponsive host may cause it."
)
