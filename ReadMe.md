# SpectraMap 🌐

**SpectraMap** is a high-performance, threaded reconnaissance tool designed for System Administrators, Developers, and Security Researchers. It performs passive subdomain enumeration (no wordlists required), deep DNS analysis, and port scanning, consolidating findings into a modern, interactive HTML report.

## 🚀 Features

  * **⚡ Passive Subdomain Discovery:** Uses Certificate Transparency logs (via `crt.sh`) to find subdomains instantly without the risk of rate-limiting or the slowness of brute-forcing.
  * **🔍 Deep DNS Inspection:** Enumerates A, AAAA, CNAME, MX, NS, TXT, SOA, and SPF records. Includes Reverse DNS (PTR) lookups for discovered IPs.
  * **🛡️ Security Analysis:** Automatically analyzes Mail Security configurations (SPF, DMARC) and highlights dangerous misconfigurations (e.g., SPF Soft Fails).
  * **scanners Port Discovery:** Integrated threaded port scanner. Checks top 20 critical services by default, with an option for full 65535 port sweeps.
  * **📊 Modern Reporting:** Generates a clean, searchable, and responsive HTML5 dashboard with DataTables support.

## 📦 Installation

1.  **Clone the repository:**

    ```bash
    git clone https://github.com/saurav-z/spectramap.git
    cd spectramap
    ```



2.  **Setup virtual environment:**

    ```bash
    python -m venv spectra

    [Linux]
    source ./spectra/bin/activate

    [Windows]
    .\spectra\Scripts\activate

    pip install -r requirements.txt
    ```

3.  **Install dependencies:**

    ```bash
    pip install -r requirements.txt
    ```

## 🛠️ Usage

**Basic Scan (Subdomains + DNS + Recommendations):**

```bash
python spectramap.py example.com
```

**Scan with Port Discovery (Top 20 common ports):**

```bash
python spectramap.py example.com --ports
```

**Aggressive Scan (More threads + Full Port Range):**

```bash
python spectramap.py example.com --ports --full-ports --threads 50
```

### Arguments

| Argument | Description |
| :--- | :--- |
| `domain` | The target domain (e.g., https://www.google.com/search?q=google.com) |
| `--ports` | Enables active port scanning on discovered IPs |
| `--full-ports` | Scans all 65,535 ports (Warning: Slow) |
| `--threads` | Set thread count (Default: 20) |
| `--output` | Directory to save the HTML report |

## 📊 Sample Report

The tool outputs a file named `spectramap_report_<domain>.html`.
The report includes:

  * **Executive Summary:** Counts of assets and security issues.
  * **Recommendations Table:** High/Medium severity misconfigurations (SPF/DMARC).
  * **Asset Map:** Searchable table of all subdomains, resolved IPs, open ports, and raw DNS records.

## ⚠️ Disclaimer

This tool is designed for **legal security auditing** and **systems administration**. The author is not responsible for any misuse of this tool. Always obtain permission before scanning networks you do not own.