# Reproduction guide · OpenWrt release inventories

**When an unchanged version hides a package revision — Evidence reconciliation for OpenWrt release inventories**

This is a research draft for author review. The outcome is a recorded package version change. No CVE outcome, user study or predictive validation across distributions is claimed.

## Offline check on Windows

Extract the entire archive to a writable directory. Run **一键复现.cmd** or use Python 3.12 from this directory.

~~~powershell
py -3.12 -B replay.py
~~~

Tested with Windows x64, CPython 3.12.13, standard library only. Keep assertions enabled. The launcher tries the local F-drive interpreter first. The Python entry point does not require that installation path. Hashes refer to Windows file bytes, including newlines. Other operating systems have not been tested.

1. The original 04_code/reproduce.py recomputes 20 derived files from 02_evidence in a temporary directory within 06_audit. It compares SHA-256 values with 03_results. The scripts use the archived checksum lists for the document pairs. This does not authenticate a publisher signature.
2. The replay compares 13,434 explained decisions with 03_results/decision_support/decisions.csv. The observation table includes retrospective labels and must not serve as a live deployment input.
3. For Debian, the replay reads four installed-package databases and eight archived CycloneDX files directly. Each scanner must match all 88 names and full versions at each snapshot. Each architecture has 26 changes. Both tools used the same status data.
4. An exception or a nonzero exit indicates failure. Running the offline check does not overwrite the baseline. The check does not fetch files, invoke scanners, reconstruct figures, compile TeX or collect participant responses.

## Inspect or regenerate

- The primary data index is 02_evidence/index.csv and the additional targets are in extension.csv. The raw folder retains the six missing-SBOM cases. See generator.csv for the tagged source audit. Running collect.py, collect_extension.py or generator.py would access the network. Only use these in a separate copy.
- See 03_results/metrics.csv for method comparisons and extension_metrics.csv for the three additional targets. 03_results/bootstrap_draws contains five gzip CSVs of ordered transition IDs sampled with replacement. Each row represents one replicate shared by the four methods. To export them again, copy 03_results to a scratch location and run the following from the package root.

~~~powershell
Copy-Item -LiteralPath 03_results -Destination scratch_results -Recurse
py -3.12 -B 04_code/cluster_uncertainty.py scratch_results scratch_draws
~~~

The seed is 20261221. There are 20,000 replicates per panel. Compare decompressed records, since gzip headers may contain a timestamp. The optional second argument enables export without changing the estimator.

- For the paper, run latexmk -pdf -interaction=nonstopmode -halt-on-error manuscript.tex from 01_paper with pdfLaTeX. The two PDF figures sit alongside the source. Regenerating figures or the spreadsheet is optional. Run 04_code/figures.py and 04_code/workbook.py only in a scratch copy. Tested versions are matplotlib 3.11.2 and openpyxl 3.1.5. Online OpenWrt collection uses requests 2.34.2.
- For optional Debian regeneration see 09_external_validation/REBUILD.md. No raw image layer, scanner executable or Python environment is required for replay.py.

## Distribution

The local collection also holds private background files. The smaller replication ZIP omits those materials, recruitment forms and answers, executable distributions, image layers and publication administration. Keep its numbered directory names unchanged. Review source redistribution terms and choose a license for the original contributions before any public deposit. No repository release or DOI is claimed.
