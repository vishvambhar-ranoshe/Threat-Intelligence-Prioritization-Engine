import streamlit as st

from enrich import enrich
from score import score

st.title("Threat Intelligence Prioritization Engine")
text = st.text_area("Paste IPs, domains or hashes, one per line")

if st.button("Analyze") and text.strip():
    values = list(dict.fromkeys(text.replace("[.]", ".").lower().split()))
    rows = []

    with st.spinner("Checking... new lookups take about 15 seconds each"):
        for value in values:
            result = enrich(value)
            if "skipped" in result:
                st.warning(f"Skipped {value}: {result['skipped']}")
                continue
            verdict = score(result)
            rows.append({"indicator": value, "type": result["type"],
                         "priority": verdict["priority"], "score": verdict["score"],
                         "confidence": verdict["confidence"],
                         "reasons": "; ".join(verdict["reasons"])})

    rows.sort(key=lambda r: 50 if r["score"] is None else r["score"], reverse=True)

    if rows:
        st.dataframe(rows)
        for row in rows:
            with st.expander(f"{row['priority']}: {row['indicator']}"):
                for reason in row["reasons"].split("; "):
                    st.write("-", reason)
