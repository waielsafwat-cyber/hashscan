\# HashScan



HashScan is a file integrity and tamper detection tool built using Python and Streamlit.



\## What it does



\- Detects file changes using SHA-256 hashing

\- Compares two files to verify integrity

\- Shows exact differences for text-based files

\- Supports:

&#x20; - TXT, SQL, logs, JSON, code files

&#x20; - CSV (table-level comparison)

&#x20; - DOCX (text extraction)

&#x20; - PCAP (packet summary + tamper detection)



\## Key Features



\- Real-time hash comparison

\- Readable "what changed" output

\- CSV structured diff (row/column level)

\- PCAP packet summary (protocols, IPs)

\- Demo mode (no upload required)

\- Privacy-first: no files are stored



\## How to run locally



```bash

pip install -r requirements.txt

streamlit run app.py

