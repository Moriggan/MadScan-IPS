# ⚡ MadScan

A local Flask dashboard for reviewing network activity, saved captures and unusual traffic patterns.

## Dashboard

- **Scan** records traffic on the selected interface for the chosen duration. Web scans do not support capture filters. If a request specifies a filter, MadScan rejects it before starting the scan. You can filter the packet table afterward in Results.
- **Overview** and **Results** open the most recently modified PCAP, including tray captures. Overview shows its timeline and protocol shares. The recent scans table and lifetime totals cover web scans only.
- **Results** shows capture-wide alerts and a packet table with protocol filters. Follow a protocol from Overview or use the selector in Results. Filters apply before pagination. CSV, JSON and PCAP exports cover the whole capture.
- **Learning** manages an optional local baseline and a review queue. No pretrained model, API key or cloud service is required.
- **Config** manages alert thresholds and stored firewall preferences. Saving preferences or labeling traffic does not apply firewall rules.

## Local setup

```bash
git clone https://github.com/Moriggan/MadScan-IPS.git
cd MadScan-IPS
python -m pip install -r requirements.txt
python app.py
```

Open [MadScan on localhost](http://127.0.0.1:5000). The built-in launcher listens on the local computer. Keep the application running for hourly analysis. The optional tray agent and the Flask CLI do not start the hourly worker.

👤 Default Login
Username: admin

Password: admin

⚠️ Change the default credentials immediately after first login!

## How to use local learning

1. As an administrator, open **Learning → Enable learning**. It starts paused on a fresh installation. The first counter snapshot is taken within a minute.
2. **Hourly** observations use changes in OS byte and packet counters for each interface. They do not require a running web scan. The worker skips idle interfaces, counter resets and gaps longer than 65 minutes. A restart resumes the saved interval when possible.
3. **Capture** observations use the completed web scan's totals and configured duration. The default adapter is grouped under `default`. Viewing or exporting a capture never trains the learner. Pre-existing files and tray captures are not automatically imported into memory.
4. Review unusual examples in **Learning → Review**. **Mark normal** includes the example in future baselines. **Mark suspicious** excludes it and flags similar future activity. **Undo** removes that label. Reviews affect later decisions. The original score and capture rules remain visible.

### What it learns

Each interface and observation type has a separate history. For each nonempty sample, MadScan compares packets per second, KiB per second and average packet size. It starts with eight accepted examples, then uses the latest 60 accepted examples to calculate a moving median and median absolute deviation for each measurement. A deviation of four robust scale units triggers review. Minimum tolerances prevent tiny changes on quiet interfaces from dominating the comparison.

A close match requires all three measurements to fall within the configured similarity tolerance in `core/baseline.py`. The most recent matching review takes priority, even if you reviewed an older observation last. Undoing that review restores the next applicable match. Earlier versions did not store review order, so existing labels keep their original observation order until reviewed again.

Unconfirmed repeats remain unconfirmed. Rule hits and unusual examples stay out of automatic training unless an administrator accepts them. A normal match never suppresses a new rule alert.

These are **traffic volume signals**. Similar rates can occur for unrelated reasons. The learner cannot establish malicious intent or identify individual connections from hourly counters. It never blocks traffic. During warm-up, unflagged examples may still include abnormal activity, so review the initial samples.

### Storage and retention

- `.madscan/learning.sqlite3` keeps aggregate counters, interface names, rates, decision reasons, timestamps, review labels and capture filenames. It contains no payloads. Up to 720 observations per interface per stream are retained, including reviews. Pausing keeps the database intact.
- PCAPs, exports, configuration, account data and scan history remain separate. Removing captures does not erase the learning database. Keep runtime data out of commits. Ignore rules do not affect files already tracked by Git.

## Capture rules

Overview and Results use `core/traffic.py`. The default rate limits are 20 packets per UTC second and 100 packets per UTC minute, per source. Limits are inclusive. Each source and time bucket counts once per rule, and the size rule counts individual packets. A packet may participate in multiple rules. These are fixed windows, so bursts straddling a boundary may split across two windows.

The UI shows up to 30 alert details and counts all hits. Results shows 100 packets per page. New web captures retain their thresholds in the latest 200 history entries. Older captures use current limits. IP addresses take precedence over Ethernet addresses when an IP layer is present.

## Offline tests

```bash
python -m unittest discover -s tests -v
```

Tests use synthetic packets, temporary databases and simulated hourly counter readings. They do not require live capture privileges.

## Contributing

Contributions are welcome. Open an issue or a pull request.

## License

MIT License © 2025 — MadScan Project
