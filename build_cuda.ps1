$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$vcvars = "C:\Program Files (x86)\Microsoft Visual Studio\18\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
$cu = Join-Path $root "src\miner\cuda_miner_kernel.cu"
$outDir = Join-Path $root "build"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$dll = Join-Path $outDir "quickpay_cuda_miner.dll"

cmd /c "`"$vcvars`" >nul 2>&1 && nvcc -O3 --shared `"$cu`" -o `"$dll`""
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Output "Built CUDA miner DLL: $dll"
