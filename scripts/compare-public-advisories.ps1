# Compares read-only package inventory results with published Black Duck examples.
[CmdletBinding()]
param(
    [string]$Reddog = 'reddog',
    [string]$OutDir = (Join-Path ([IO.Path]::GetTempPath()) ('reddog-benchmark-' + [guid]::NewGuid()))
)

$ErrorActionPreference = 'Stop'
$log4jSource = 'https://www.blackduck.com/blog/zero-day-exploit-log4j-analysis.html'
$jettySource = 'https://www.blackduck.com/blog/comparing-bdsa-with-nvd-version-accuracy.html'
$fileUploadSource = 'https://commons.apache.org/proper/commons-fileupload/security.html'
$log4jCves = @('CVE-2021-44228', 'CVE-2021-45046', 'CVE-2021-45105', 'CVE-2021-44832')
$jettyCve = 'CVE-2022-2047'
$fileUploadCve = 'CVE-2014-0050'
$cases = @(
    @{ Name = 'org.apache.logging.log4j:log4j-core'; Version = '2.14.1'; Checked = $log4jCves; Expected = $log4jCves; Source = $log4jSource; Hash = 'ade7402a70667a727635d5c4c29495f4ff96f061f12539763f6f123973b465b0' }
    @{ Name = 'org.apache.logging.log4j:log4j-core'; Version = '2.17.1'; Checked = $log4jCves; Expected = @(); Source = $log4jSource; Hash = 'c967f223487980b9364e94a7c7f9a8a01fd3ee7c19bdbf0b0f9f8cb8511f3d41' }
    @{ Name = 'org.apache.logging.log4j:log4j-api'; Version = '2.14.1'; Checked = $log4jCves; Expected = @(); Source = $log4jSource; Hash = '8caf58db006c609949a0068110395a33067a2bad707c3da35e959c0473f9a916' }
    @{ Name = 'org.eclipse.jetty:jetty-http'; Version = '10.0.9'; Checked = @($jettyCve); Expected = @($jettyCve); Source = $jettySource; Hash = '2d7d11c94c445434598d99166b7ef61e8269a62acf676e27712495c82cb8ba05' }
    @{ Name = 'org.eclipse.jetty:jetty-http'; Version = '10.0.10'; Checked = @($jettyCve); Expected = @(); Source = $jettySource; Hash = '53247baaafe58fddbde9063828e664d8b7bc1a2764559b0f7507d8645d599ad4' }
    @{ Name = 'org.eclipse.jetty:jetty-http'; Version = '11.0.9'; Checked = @($jettyCve); Expected = @($jettyCve); Source = $jettySource; Hash = '142aeb63ab7a9b0ae29c95dc1c31d63d068b367278faca3be629561daa472fae' }
    @{ Name = 'org.eclipse.jetty:jetty-http'; Version = '11.0.10'; Checked = @($jettyCve); Expected = @(); Source = $jettySource; Hash = '2e476dafd2428cf0a3d80c2f03402720bdac0f8c667275a8165bab82ad18e12c' }
    @{ Name = 'commons-fileupload:commons-fileupload'; Version = '1.2.2'; Checked = @($fileUploadCve); Expected = @($fileUploadCve); Source = $fileUploadSource; Hash = '939e5d9a239407f57237b2fb2ad02cefca782905b2ac32f83826a7c4ad083667' }
    @{ Name = 'commons-fileupload:commons-fileupload'; Version = '1.3.1'; Checked = @($fileUploadCve); Expected = @(); Source = $fileUploadSource; Hash = 'f4ae31866d62f91054fb3dfd0696efd08705e5e8ccd657b01b460a80044be532' }
)

$run = New-Item -ItemType Directory -Path $OutDir
$jars = New-Item -ItemType Directory -Path (Join-Path $run.FullName 'jars')
$config = Join-Path $run.FullName 'benchmark.toml'
[IO.File]::WriteAllText($config, '# Explicit empty benchmark policy')

$results = foreach ($case in $cases) {
    $group, $artifact = $case.Name.Split(':')
    $version = $case.Version
    $filename = "$artifact-$version.jar"
    $directory = New-Item -ItemType Directory -Path (Join-Path $jars.FullName "$artifact-$version")
    $file = Join-Path $directory.FullName $filename
    $groupPath = $group.Replace('.', '/')
    $url = "https://repo.maven.apache.org/maven2/$groupPath/$artifact/$version/$filename"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $file -TimeoutSec 25
    if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $case.Hash) {
        throw "Unexpected SHA-256 for $filename"
    }

    $output = Join-Path $run.FullName "$artifact-$version"
    $summary = & $Reddog scan -m code -p $directory.FullName --config $config --only binaries --strict -f json -o $output --json --quiet
    if ($LASTEXITCODE -ne 0) { throw "reddog failed for $filename with exit code $LASTEXITCODE" }
    $reportPath = ($summary | ConvertFrom-Json).reports[0]
    $report = Get-Content -LiteralPath $reportPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $scanner = $report.runs | Where-Object scanner -eq 'binaries'
    if ($scanner.status.state -ne 'completed' -or $scanner.engine -notmatch '\(1 packages?\)$') {
        throw "No completed package inventory for $filename"
    }
    $observed = @($report.findings | Where-Object {
        $_.location.name -eq $case.Name -and $_.location.version -eq $version
    } | ForEach-Object { $_.cve } | Where-Object { $_ -in $case.Checked } | Sort-Object -Unique)
    $expected = @($case.Expected | Sort-Object)
    [pscustomobject]@{
        package = $case.Name
        version = $version
        source = $case.Source
        artifact_sha256 = $case.Hash
        checked_cves = $case.Checked
        expected = $expected
        observed = $observed
        agrees = (($expected -join ',') -eq ($observed -join ','))
        report = $reportPath
    }
}

$failures = @($results | Where-Object { !$_.agrees }).Count
$comparison = Join-Path $run.FullName 'comparison.json'
$result = [ordered]@{ matched = $results.Count - $failures; total = $results.Count; cases = @($results) }
$result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $comparison -Encoding UTF8
Write-Output $comparison
if ($failures -gt 0) { exit 1 }
