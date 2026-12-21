# cve-bin-tool 3.4 baseline for presence2: the same frozen environment as the external pilot.
# Built once with network; run with --network none --pull=never.
FROM python@sha256:6ff506466f8b1e981719b468cc0023b8ef000b983cdec0eafe119d01f379e31d
COPY requirements.frozen.txt /req.txt
RUN pip install --no-cache-dir --timeout 120 --retries 5 -r /req.txt
COPY scan_cbt.py /scan_cbt.py
# cve-bin-tool's sqlite checker reads a version map it would refresh from sqlite.org;
# the frozen copy from the external pilot is used instead (no network at run time).
COPY cbt_version_map.db /opt/version_map.db
ENV HOME=/tmp/home
USER 65534:65534
ENTRYPOINT ["python", "-I", "/scan_cbt.py"]
