# Risks to check

- Scheduled scans can trigger the threshold. Check the source against the scanner inventory and maintenance window.
- Slow scans can fall below the threshold or span multiple captures. Try different capture lengths and thresholds.
- Missing response traffic can hide whether connections succeeded. Check where the capture was taken and compare it with host and firewall logs.
