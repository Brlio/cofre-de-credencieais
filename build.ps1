# Gera dist\Cofre.exe (arquivo único, roda sem Python instalado)
#   powershell -ExecutionPolicy Bypass -File build.ps1
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$work = Join-Path $root 'build'
New-Item -ItemType Directory -Force $work | Out-Null

py -m pip install --quiet -r "$root\requirements.txt" pyinstaller

$py = (py -c "import sys, os; print(os.path.dirname(sys.executable))").Trim()
# As wheels abi3t do cryptography importam python3t.dll; no CPython padrão ela equivale à python3.dll.
Copy-Item "$py\python3.dll" "$work\python3t.dll" -Force

py -m PyInstaller --noconfirm --clean --log-level WARN --onefile --windowed --name Cofre `
  --icon "$root\assets\cofre.ico" --add-data "$root\assets\cofre.ico;." `
  --add-binary "$py\python3.dll;." --add-binary "$work\python3t.dll;." `
  --collect-data customtkinter --collect-submodules winrt `
  --distpath "$root\dist" --workpath "$work" --specpath $work "$root\cofre.py"

Write-Host "Gerado: $root\dist\Cofre.exe"
