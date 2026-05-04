import streamlit as st
import hashlib
import difflib
import pandas as pd
from docx import Document
from io import BytesIO
import tempfile
from collections import Counter

st.set_page_config(page_title="HashScan", page_icon="🔎", layout="wide")

st.title("HashScan")
st.subheader("File Integrity & Tamper Detection")

st.markdown("""
**What HashScan does:**
1. Compares two files using SHA-256 hashing
2. Shows if a file was changed or tampered with
3. Shows text differences for TXT, SQL, logs, JSON, code, and DOCX
4. Shows CSV row/column differences
5. Shows PCAP packet summaries
""")

st.info("Privacy: Files are processed in-session only. Nothing is stored permanently.")


def calculate_hash(data):
    return hashlib.sha256(data).hexdigest()


def extract_docx_text(file_bytes):
    try:
        doc = Document(BytesIO(file_bytes))
        return "\n".join([p.text for p in doc.paragraphs])
    except Exception:
        return None


def show_text_diff(original_bytes, modified_bytes, filename):
    try:
        if filename.lower().endswith(".docx"):
            original_text = extract_docx_text(original_bytes)
            modified_text = extract_docx_text(modified_bytes)

            if not original_text or not modified_text:
                st.warning("Could not extract readable text from DOCX file.")
                return

            original_lines = original_text.splitlines()
            modified_lines = modified_text.splitlines()
        else:
            original_lines = original_bytes.decode("utf-8", errors="ignore").splitlines()
            modified_lines = modified_bytes.decode("utf-8", errors="ignore").splitlines()

        diff = difflib.unified_diff(
            original_lines,
            modified_lines,
            fromfile="Original",
            tofile="Modified",
            lineterm=""
        )

        diff_output = "\n".join(diff)

        if diff_output:
            st.subheader("What Changed")
            st.code(diff_output, language="diff")
        else:
            st.info("No visible text differences found.")

    except Exception:
        st.warning("Detailed text diff is not available for this file type.")


def show_csv_diff(original_bytes, modified_bytes):
    try:
        df1 = pd.read_csv(BytesIO(original_bytes))
        df2 = pd.read_csv(BytesIO(modified_bytes))

        st.subheader("CSV Comparison")

        col1, col2, col3 = st.columns(3)
        col1.metric("Original Rows", len(df1))
        col2.metric("Modified Rows", len(df2))
        col3.metric("Column Match", "Yes" if list(df1.columns) == list(df2.columns) else "No")

        if list(df1.columns) != list(df2.columns):
            st.warning("CSV columns are different.")
            st.write("Original columns:", list(df1.columns))
            st.write("Modified columns:", list(df2.columns))
            return

        min_rows = min(len(df1), len(df2))
        differences = []

        for row in range(min_rows):
            for col in df1.columns:
                val1 = str(df1.iloc[row][col])
                val2 = str(df2.iloc[row][col])
                if val1 != val2:
                    differences.append({
                        "Row": row + 1,
                        "Column": col,
                        "Original": val1,
                        "Modified": val2
                    })

        if len(df1) != len(df2):
            st.warning("CSV row count changed.")

        if differences:
            st.write("Changed cells:")
            st.dataframe(pd.DataFrame(differences), use_container_width=True)
        else:
            st.info("No changed CSV cells found.")

    except Exception:
        st.warning("CSV table comparison failed. Showing text diff instead.")
        show_text_diff(original_bytes, modified_bytes, "file.csv")


def analyze_pcap(file_bytes):
    try:
        from scapy.all import rdpcap, IP, TCP, UDP, ICMP

        with tempfile.NamedTemporaryFile(delete=False, suffix=".pcap") as tmp:
            tmp.write(file_bytes)
            tmp_path = tmp.name

        packets = rdpcap(tmp_path)

        protocols = Counter()
        src_ips = Counter()
        dst_ips = Counter()

        packet_rows = []

        for i, pkt in enumerate(packets[:25], start=1):
            proto = "Other"

            if pkt.haslayer(TCP):
                proto = "TCP"
            elif pkt.haslayer(UDP):
                proto = "UDP"
            elif pkt.haslayer(ICMP):
                proto = "ICMP"

            protocols[proto] += 1

            src = ""
            dst = ""

            if pkt.haslayer(IP):
                src = pkt[IP].src
                dst = pkt[IP].dst
                src_ips[src] += 1
                dst_ips[dst] += 1

            packet_rows.append({
                "Packet": i,
                "Protocol": proto,
                "Source IP": src,
                "Destination IP": dst,
                "Length": len(pkt)
            })

        return {
            "packet_count": len(packets),
            "protocols": dict(protocols),
            "top_sources": dict(src_ips.most_common(5)),
            "top_destinations": dict(dst_ips.most_common(5)),
            "sample_packets": packet_rows
        }

    except Exception as e:
        return {"error": str(e)}


def show_pcap_summary(original_bytes, modified_bytes):
    st.subheader("PCAP Packet Summary")

    original = analyze_pcap(original_bytes)
    modified = analyze_pcap(modified_bytes)

    if "error" in original or "error" in modified:
        st.warning("Could not analyze PCAP file. Hash comparison still works.")
        return

    col1, col2 = st.columns(2)

    with col1:
        st.markdown("**Original PCAP**")
        st.metric("Packet Count", original["packet_count"])
        st.write("Protocols:", original["protocols"])
        st.write("Top Source IPs:", original["top_sources"])
        st.write("Top Destination IPs:", original["top_destinations"])
        st.dataframe(pd.DataFrame(original["sample_packets"]), use_container_width=True)

    with col2:
        st.markdown("**Modified PCAP**")
        st.metric("Packet Count", modified["packet_count"])
        st.write("Protocols:", modified["protocols"])
        st.write("Top Source IPs:", modified["top_sources"])
        st.write("Top Destination IPs:", modified["top_destinations"])
        st.dataframe(pd.DataFrame(modified["sample_packets"]), use_container_width=True)


def show_result(name1, name2, bytes1, bytes2):
    hash1 = calculate_hash(bytes1)
    hash2 = calculate_hash(bytes2)

    st.divider()
    st.subheader("Result")

    if hash1 == hash2:
        st.success("MATCH: File is unchanged")
    else:
        st.error("MISMATCH: File was changed or tampered")

    col1, col2 = st.columns(2)

    with col1:
        st.markdown("**Original File**")
        st.write(name1)
        st.code(hash1)

    with col2:
        st.markdown("**Comparison File**")
        st.write(name2)
        st.code(hash2)

    ext = name1.lower().split(".")[-1]

    if hash1 != hash2:
        if ext == "csv":
            show_csv_diff(bytes1, bytes2)
        elif ext in ["pcap", "pcapng"]:
            show_pcap_summary(bytes1, bytes2)
        else:
            show_text_diff(bytes1, bytes2, name1)

    st.caption("SHA-256 detects even a tiny file change.")


st.divider()
st.header("Demo Mode")

demo_col1, demo_col2, demo_col3 = st.columns(3)

with demo_col1:
    if st.button("Run Demo: Tampered Text"):
        original = b"Invoice total: $250.00"
        tampered = b"Invoice total: $2500.00"
        show_result("original.txt", "tampered.txt", original, tampered)

with demo_col2:
    if st.button("Run Demo: Unchanged Text"):
        original = b"Invoice total: $250.00"
        same = b"Invoice total: $250.00"
        show_result("original.txt", "same.txt", original, same)

with demo_col3:
    if st.button("Run Demo: CSV Change"):
        original = b"id,name,amount\n1,Waiel,250\n2,Test,100"
        changed = b"id,name,amount\n1,Waiel,2500\n2,Test,100"
        show_result("original.csv", "changed.csv", original, changed)


st.divider()
st.header("Manual Upload Mode")

file1 = st.file_uploader("Upload Original File")
file2 = st.file_uploader("Upload File to Compare")

if file1 and file2:
    bytes1 = file1.read()
    file1.seek(0)

    bytes2 = file2.read()
    file2.seek(0)

    show_result(file1.name, file2.name, bytes1, bytes2)


st.divider()

if st.button("Reset Session"):
    st.session_state.clear()
    st.rerun()