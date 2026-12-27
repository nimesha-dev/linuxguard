"""LinuxGuard dashboard entry point: six pages, one navigation.

    streamlit run server/dashboard/app.py

All data arrives through the FastAPI endpoints (server/dashboard/client.py);
the dashboard never touches the database directly.
"""

from __future__ import annotations

import streamlit as st
from views import (
    alerts,
    file_activity,
    investigation,
    network_activity,
    overview,
    process_activity,
)

st.set_page_config(page_title="LinuxGuard", layout="wide")

navigation = st.navigation(
    [
        st.Page(overview, title="Overview"),
        st.Page(process_activity, title="Process activity"),
        st.Page(file_activity, title="File activity"),
        st.Page(network_activity, title="Network activity"),
        st.Page(alerts, title="Alerts"),
        st.Page(investigation, title="Investigation"),
    ]
)
navigation.run()
