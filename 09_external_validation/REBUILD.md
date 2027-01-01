# Debian · optional clean rebuild on Windows x64

The basic offline replay uses the archived package fields. The following separate procedure regenerates the scanner outputs. Work in a fresh directory, since scanning a pre-populated directory can include unrelated files. The original databases and reports stay untouched.

The full local collection includes the pinned Syft archive. For the compact replication ZIP, obtain [Syft 1.58.0 for Windows amd64](https://github.com/anchore/syft/releases/download/v1.58.0/syft_1.58.0_windows_amd64.zip) and save it under tools/syft_windows_amd64.zip. Verify the SHA-256 below before extraction. Python dependencies require an available uv cache or PyPI access. The tested host used CPython 3.12.13 and the local uv cache.

Run in PowerShell from 09_external_validation. Use a new directory for each run.

~~~powershell
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath 'clean_run') {throw 'Use a fresh scratch directory.'}
if ((Get-FileHash 'tools\syft_windows_amd64.zip').Hash -ne 'ded1dc54ffa38b527ec49d075ae3725ed1b772582c0388a848cfdaebbae73d5f') {throw 'Unexpected Syft archive'}
New-Item -ItemType Directory -Path 'clean_run\oci_cache','clean_run\tools' | Out-Null
Copy-Item -LiteralPath 'oci_cache\20240904','oci_cache\20250721' -Destination 'clean_run\oci_cache' -Recurse
Copy-Item -LiteralPath 'build_debian_pilot.py','run_syft_transfer.py','audit_syft_transfer.py','debian_oci_inventory_sources.json','requirements-windows.txt' -Destination 'clean_run'
Expand-Archive -LiteralPath 'tools\syft_windows_amd64.zip' -DestinationPath 'clean_run\tools\syft-1.58.0'
Set-Location 'clean_run'
$env:SYFT_CHECK_FOR_APP_UPDATE='false'
$env:PYTHONUTF8='1'
$env:UV_CACHE_DIR="$PWD\uv-cache"
$env:TEMP="$PWD"
$env:TMP="$PWD"
uv venv --python 3.12 .venv
if ($LASTEXITCODE) {throw 'venv failed'}
uv pip install --python .venv\Scripts\python.exe -r requirements-windows.txt
if ($LASTEXITCODE) {throw 'dependency installation failed'}
foreach ($file in 'build_debian_pilot.py','run_syft_transfer.py','audit_syft_transfer.py') {
  & .\.venv\Scripts\python.exe -B $file
  if ($LASTEXITCODE) {throw $file}
}
Get-FileHash 'debian_pilot\package_transition_rows.csv','..\debian_pilot\package_transition_rows.csv'
Get-Content 'debian_pilot\syft_independent\syft_transfer_results.json'
~~~

Compare the transition CSV and name/version counts. SBOM serial numbers, timestamps and absolute input paths vary between runs. The clean scan returned 89 component entries per snapshot, including 88 matched packages. The first historical amd64 snapshot had two extra file entries in the scanner input. The matched package versions and the change sets stayed identical.

The full local collection also holds four compressed image layers under oci_cache. The source index lists hashes for each layer, image configuration and dpkg status file. fetch_debian.py is an optional network collection script using dated tags. Registry access and tag availability may change. The archived status files suffice for this test. The pilot measures field preservation by two tools using the same inputs.
