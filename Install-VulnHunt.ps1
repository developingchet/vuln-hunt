[CmdletBinding(DefaultParameterSetName='Install')]
param(
  [switch]$DryRun,
  [Parameter(ParameterSetName='Status')][switch]$Json,
  [Parameter(ParameterSetName='Status',Mandatory)][switch]$Status,
  [Parameter(ParameterSetName='Rollback',Mandatory)][switch]$Rollback,
  [Parameter(ParameterSetName='Uninstall',Mandatory)][switch]$Uninstall,
  [Parameter(ParameterSetName='Install')][switch]$Install
)
$ErrorActionPreference='Stop'
# Executables are resolved before Git can name the top level, so every ancestor holding a .git entry bounds repository-controlled content, as does the main checkout named by a linked worktree's .git file.
function Get-LinkedMainRoot([string]$GitFile){
  try{
    $m=[regex]::Match([IO.File]::ReadAllText($GitFile),'(?m)^gitdir:\s*(.+?)\s*$');if(-not $m.Success){return $null}
    $gitdir=[IO.Path]::GetFullPath([IO.Path]::Combine([IO.Path]::GetDirectoryName($GitFile),$m.Groups[1].Value));$common=$gitdir
    $cd=Join-Path $gitdir 'commondir';if(Test-Path -LiteralPath $cd -PathType Leaf){$common=[IO.Path]::GetFullPath([IO.Path]::Combine($gitdir,[IO.File]::ReadAllText($cd).Trim()))}
    $common=$common.TrimEnd('\','/');if([IO.Path]::GetFileName($common) -eq '.git'){return [IO.Path]::GetDirectoryName($common)}
  }catch{}
  return $null
}
function Get-RepositoryBoundaries{
  $start=[IO.Path]::GetFullPath((Get-Location).ProviderPath);$roots=@()
  for($d=$start;$d;$d=[IO.Path]::GetDirectoryName($d)){
    $g=Join-Path $d '.git'
    if(Test-Path -LiteralPath $g){$roots+=$d;if(Test-Path -LiteralPath $g -PathType Leaf){$main=Get-LinkedMainRoot $g;if($main){$roots+=$main}}}
  }
  if(-not $roots.Count){$roots=@($start)}
  return $roots
}
function Get-TrustedApplication([string]$Name){
  $sep=[IO.Path]::DirectorySeparatorChar.ToString();$prefixes=@(Get-RepositoryBoundaries|ForEach-Object{if($_.EndsWith($sep)){$_}else{$_+$sep}})
  foreach($cmd in @(Get-Command $Name -All -CommandType Application -ErrorAction SilentlyContinue)){
    $p=[IO.Path]::GetFullPath($cmd.Source);if(-not @($prefixes|Where-Object{$p.StartsWith($_,[StringComparison]::OrdinalIgnoreCase)}).Count){return $cmd}
  }
  return $null
}
$workflowSrc=Join-Path $PSScriptRoot 'vuln-hunt.js'
$attestSrc=Join-Path $PSScriptRoot 'vuln-hunt-attest.js'
$wrapperSrc=Join-Path $PSScriptRoot 'Get-VulnHuntAttestation.ps1'
$prereqSrc=Join-Path $PSScriptRoot 'Test-VulnHuntPrereqs.ps1'
$postflightSrc=Join-Path $PSScriptRoot 'Compare-VulnHuntPostflight.ps1'
$agentsSrc=Join-Path $PSScriptRoot 'vuln-hunt-agents.json'
$launchSrc=Join-Path $PSScriptRoot 'vuln-hunt-launch.js'
$optionsSrc=Join-Path $PSScriptRoot 'vuln-hunt-options.js'
foreach($p in @($workflowSrc,$attestSrc,$wrapperSrc,$prereqSrc,$postflightSrc,$agentsSrc,$launchSrc,$optionsSrc)){if(-not(Test-Path -LiteralPath $p)){throw "Missing package file: $p"}}
if (!$Status -and !$Rollback -and !$Uninstall -and !$DryRun) {
$nodeCmd=Get-TrustedApplication 'node'
if(-not $nodeCmd){throw 'Node.js was not found on PATH. Strict provenance requires the bundled Node attestation helper.'}
try{
  $nodeCaps=& $nodeCmd.Source -e "const c=require('crypto'),f=require('fs');if(typeof TextDecoder!=='function'||typeof c.randomUUID!=='function'||typeof f.lstatSync!=='function')process.exit(2);process.stdout.write(process.version)"
  if($LASTEXITCODE -ne 0){throw "Node runtime lacks required standard-library APIs"}
  Write-Host "Node prerequisite OK: $nodeCaps"
}catch{throw "Node prerequisite failed: $($_.Exception.Message)"}
$gitCmd=Get-TrustedApplication 'git'
if(-not $gitCmd){throw 'Git was not found on PATH. /vuln-hunt requires Git-backed provenance.'}
$tmp=Join-Path ([IO.Path]::GetTempPath()) ('vuln-hunt-selftest-'+[guid]::NewGuid().ToString('N'))
try{
  New-Item -ItemType Directory -Force $tmp|Out-Null
  & $gitCmd.Source -C $tmp init -q
  if($LASTEXITCODE -ne 0){throw 'git init failed during capability self-test'}
  Push-Location $tmp
  try{$selfJson=& $nodeCmd.Source $attestSrc --self-test;if($LASTEXITCODE -ne 0){throw 'attestation helper self-test failed'};$self=$selfJson|ConvertFrom-Json;if(-not $self.ok){throw 'attestation helper reported a failed capability'}}finally{Pop-Location}
  Write-Host "Git/helper prerequisite OK: $($self.checks.gitVersion)"
}finally{if(Test-Path -LiteralPath $tmp){Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue}}
$claudeCmd=Get-TrustedApplication 'claude'
if($claudeCmd){
  try{
    $verText=(& $claudeCmd.Source --version 2>$null | Out-String)
    if($verText -match '(\d+\.\d+\.\d+)'){
      $ver=[version]$Matches[1]
      if($ver -lt [version]'2.1.305'){Write-Warning "Claude Code $ver detected. Update to v2.1.305+ before running vuln-hunt; older workflow runtimes could unexpectedly rerun completed agents on replay."}
    }
  }catch{Write-Warning "Could not verify Claude Code version: $($_.Exception.Message)"}
}else{Write-Warning 'Claude Code CLI was not found on PATH; install/update it before running the workflow.'}
}
$claude=Join-Path $HOME '.claude'
$workflowDir=Join-Path $claude 'workflows'
$workflowDst=Join-Path $workflowDir 'vuln-hunt.js'
$toolDir=Join-Path $claude 'vuln-hunt'
$nonce=(Get-Date -Format 'yyyyMMdd-HHmmss-fff')+'-'+([guid]::NewGuid().ToString('N').Substring(0,8))
$utf8 = [Text.UTF8Encoding]::new($false)
$payload = [ordered]@{}
$payload['workflows/vuln-hunt.js'] = [IO.File]::ReadAllBytes($workflowSrc)
foreach ($file in @($attestSrc,$wrapperSrc,$prereqSrc,$postflightSrc,$agentsSrc,$launchSrc,$optionsSrc)) {
  $payload["vuln-hunt/$([IO.Path]::GetFileName($file))"] = [IO.File]::ReadAllBytes($file)
}
# Finish parsing and rendering every agent before changing an installed file.
$defs = [IO.File]::ReadAllText($agentsSrc) | ConvertFrom-Json
$names = @('vuln-hunt-researcher','vuln-hunt-mechanic','vuln-hunt-reporter')
if (@($defs.PSObject.Properties).Count -ne $names.Count) { throw 'Unexpected worker inventory' }
foreach ($p in $defs.PSObject.Properties) {
  if ($names -cnotcontains $p.Name -or !$p.Value.prompt -or !$p.Value.tools) { throw 'Invalid worker definition' }
  $d = $p.Value
  $description = ([string]$d.description).Replace('\','\\').Replace('"','\"')
  $text = (@('---',"name: $($p.Name)","description: `"$description`"","tools: $(@($d.tools) -join ', ')","model: $($d.model)","omitClaudeMd: $(([string]$d.omitClaudeMd).ToLowerInvariant())",'---','',$d.prompt,'') -join "`n")
  $payload["agents/$($p.Name).md"] = $utf8.GetBytes($text)
}

function Get-ByteDigest([byte[]]$Bytes) {
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-','') }
  finally { $sha.Dispose() }
}
function Assert-PlainPath([string]$Path) {
  for ($item = $Path; $item -and $item -ne $HOME; $item = [IO.Path]::GetDirectoryName($item)) {
    $existing = Get-Item -LiteralPath $item -Force -ErrorAction SilentlyContinue
    if ($existing -and ($existing.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "Linked installation path refused: $item" }
  }
}
function Get-CurrentDigest([string]$Path) {
  Assert-PlainPath $Path
  if ([IO.Directory]::Exists($Path)) { throw "Expected a file at $Path" }
  if ([IO.File]::Exists($Path)) { return Get-ByteDigest ([IO.File]::ReadAllBytes($Path)) }
  return $null
}
function Write-InstalledFile([string]$Path, $Bytes) {
  Assert-PlainPath $Path
  if ($null -eq $Bytes) { [IO.File]::Delete($Path); return }
  [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
  $tmpFile = "$Path.$nonce.tmp"
  try {
    [IO.File]::WriteAllBytes($tmpFile,$Bytes)
    if ([IO.File]::Exists($Path)) { [IO.File]::Replace($tmpFile,$Path,[NullString]::Value) }
    else { [IO.File]::Move($tmpFile,$Path) }
  } finally { if ([IO.File]::Exists($tmpFile)) { [IO.File]::Delete($tmpFile) } }
}
$state = Join-Path $toolDir 'installation.json'
$stateHash = Get-CurrentDigest $state
$inventory = if ($stateHash) { [IO.File]::ReadAllText($state) | ConvertFrom-Json }
if ($stateHash -and (!$inventory -or $inventory.format -notin 1,2 -or !$inventory.files)) { throw 'Invalid installation inventory' }
# Retain historical destinations here even after a rename. Inventory data
# alone cannot authorize a write outside these exact package-owned names.
$historical = @(
  'workflows/vuln-hunt.js','vuln-hunt/vuln-hunt-attest.js','vuln-hunt/Get-VulnHuntAttestation.ps1',
  'vuln-hunt/Test-VulnHuntPrereqs.ps1','vuln-hunt/Compare-VulnHuntPostflight.ps1',
  'vuln-hunt/vuln-hunt-agents.json','vuln-hunt/vuln-hunt-launch.js','vuln-hunt/vuln-hunt-options.js',
  'agents/vuln-hunt-researcher.md','agents/vuln-hunt-mechanic.md','agents/vuln-hunt-reporter.md'
)
$allowed = @($payload.Keys) + $historical
$installed = @{}
foreach ($item in $inventory.files) {
  $name = [string]$item.path
  if ($allowed -cnotcontains $name -or $installed.ContainsKey($name) -or $item.hash -notmatch '^[a-f0-9]{64}$') {
    throw "Invalid or unsupported inventory entry: $name"
  }
  $installed[$name] = $item
}
$archive = Join-Path $toolDir 'backups'
function Read-Backup([string]$Id, [string]$Relative, [string]$Digest) {
  if ($Id -cnotmatch '^\d{8}-\d{6}-\d{3}-[a-f0-9]{8}$') { throw 'Invalid backup id' }
  $path = Join-Path (Join-Path $archive $Id) $Relative
  if ((Get-CurrentDigest $path) -ne $Digest -or !$Digest) { throw "Missing or changed backup: $Relative" }
  return ,([IO.File]::ReadAllBytes($path))
}
# A hard exit bypasses catch. Keep the rollback plan until the inventory is committed.
$pending = Join-Path $toolDir 'pending-installation.json'
if (Get-CurrentDigest $pending) {
  if (!$Rollback) { throw 'Interrupted installation. Stop other installers, then use -Rollback with the same package.' }
  $plan = [IO.File]::ReadAllText($pending) | ConvertFrom-Json
  if ($plan.format -ne 1 -or !$plan.changes -or $plan.id -cnotmatch '^\d{8}-\d{6}-\d{3}-[a-f0-9]{8}$') {
    throw 'Invalid recovery inventory'
  }
  $restoreList = @()
  $seen = @{}
  foreach ($entry in $plan.changes) {
    $rel = [string]$entry.relative
    if ($seen.ContainsKey($rel) -or ($rel -cne 'installation.json' -and $allowed -cnotcontains $rel)) {
      throw "Invalid recovery entry: $rel"
    }
    $seen[$rel] = $true
    $dst = if ($rel -ceq 'installation.json') { $state } else { Join-Path $claude $rel }
    $current = Get-CurrentDigest $dst
    if ([string]$current -ceq [string]$entry.before) { continue }
    if ([string]$current -cne [string]$entry.after) { throw "Recovery refused for edited file: $dst" }
    $bytes = $null
    if ($entry.before) { $bytes = Read-Backup $plan.id $rel $entry.before }
    $restoreList += [pscustomobject]@{ path=$dst; current=$current; bytes=$bytes }
    Write-Host "Undo interrupted change  $dst"
  }
  if ($DryRun) { return }
  foreach ($entry in $restoreList) {
    if ((Get-CurrentDigest $entry.path) -ne $entry.current) { throw "Changed during recovery: $($entry.path)" }
    Write-InstalledFile $entry.path $entry.bytes
  }
  [IO.File]::Delete($pending)
  Write-Host 'Recovered the interrupted installation. Backups retained.'
  return
}
if (($Status -or $Uninstall -or $Rollback) -and !$inventory) { throw 'No managed installation found' }
$manifest = Join-Path $PSScriptRoot '.claude-plugin/plugin.json'
$version = if (Test-Path -LiteralPath $manifest) { ([IO.File]::ReadAllText($manifest) | ConvertFrom-Json).version } else { 'local' }
if ($inventory -and !$Json) { Write-Host "Installed version $($inventory.version), package $version" }
$records = @()
$changes = @()
$issues = 0
$healthRows = @()
$retired = @()
$membershipChanged = $false
$paths = @($payload.Keys) + @($installed.Keys | Where-Object { !$payload.Contains($_) } | Sort-Object)
foreach ($rel in $paths) {
  $prior = $installed[$rel]
  $inPackage = $payload.Contains($rel)
  if (!$prior -and ($Uninstall -or $Rollback)) { continue }
  $dst = Join-Path $claude $rel
  $before = Get-CurrentDigest $dst
  $expected = if ($inPackage) { Get-ByteDigest $payload[$rel] }
  if (!$prior -or !$inPackage) { $membershipChanged = $true }
  if ($Status) {
    $health = if (!$inPackage) { 'retired' } elseif (!$prior) { 'new' } elseif (!$before) { 'missing' }
      elseif ($before -ne $prior.hash) { 'modified' } elseif ($before -ne $expected) { 'different package' } else { 'ok' }
    if ($health -ne 'ok') { $issues++ }
    $healthRows += [ordered]@{ path=$rel; status=$health }
    if (!$Json) { Write-Host "$health  $dst" }
    continue
  }
  $retiring = !$inPackage -and !$Rollback -and !$Uninstall
  if ($retiring) { Write-Host "Retire  $dst" }
  elseif (!$prior) { Write-Host "Add to inventory  $dst" }
  if ($DryRun -and $prior -and $before -and $before -ne $prior.hash) {
    Write-Host "Locally edited  $dst"
  }
  $bytes = $payload[$rel]
  $original = $prior.original
  $originalId = $prior.originalId
  if ($Rollback -or $Uninstall -or $retiring) {
    if ($before -ne $prior.hash) {
      if ($Rollback) { throw "Rollback refused for changed file: $dst" }
      Write-Warning "Preserved changed or missing file: $dst"
      continue
    }
    if (($Uninstall -or $retiring) -and $originalId -eq 'keep') { Write-Host "Keep pre-existing file  $dst"; continue }
    if ($Rollback) {
      if ($prior.previous -eq $before) { continue }
      $original = $prior.previous
      $originalId = $inventory.id
    }
    $bytes = $null
    if ($original) { $bytes = Read-Backup $originalId $rel $original }
    if ($retiring) { $retired += [ordered]@{ path=$rel; before=$before; after=[string]$original } }
  } elseif (!$prior -or $before -ne $prior.hash) {
    # Preserve pre-existing and locally edited bytes, including case-only changes.
    $original = $before
    $originalId = $nonce
    if ($before -and $before -eq $expected) { $originalId = 'keep' }
  }
  if ($originalId -eq 'keep' -and $expected -ne $before) { $originalId = $nonce }
  if ($inPackage) {
    $records += [ordered]@{ path=$rel; hash=$expected; previous=[string]$before; original=[string]$original; originalId=$originalId }
  }
  if ($null -ne $bytes -and $before -eq (Get-ByteDigest $bytes)) {
    if ($DryRun) { Write-Host "Unchanged  $dst" }
    continue
  }
  $changes += [pscustomobject]@{ path=$dst; relative=$rel; before=$before; bytes=$bytes }
}
if ($Status) {
  $health = if ($issues) { 'differences' } elseif ($inventory.version -ne $version) { 'version-mismatch' } else { 'current' }
  if ($Json) {
    [ordered]@{ status=$health; installedVersion=$inventory.version; packageVersion=$version; files=$healthRows } | ConvertTo-Json -Depth 4
  } else { Write-Host "Installation status: $health" }
  if ($issues) { exit 1 }
  if ($health -eq 'version-mismatch') { exit 2 }
  return
}
if ($Rollback) {
  $restoring = @{}
  foreach ($entry in $inventory.retired) {
    $rel = [string]$entry.path
    if ($allowed -cnotcontains $rel -or $installed.ContainsKey($rel) -or $restoring.ContainsKey($rel)) { throw "Invalid retired entry: $rel" }
    $restoring[$rel] = $true
    $dst = Join-Path $claude $rel
    $before = Get-CurrentDigest $dst
    if ([string]$before -ne [string]$entry.after) { throw "Rollback refused for changed retired file: $dst" }
    $bytes = Read-Backup $inventory.id $rel $entry.before
    $changes += [pscustomobject]@{ path=$dst; relative=$rel; before=$before; bytes=$bytes }
  }
}
if (!$changes.Count -and !$membershipChanged -and $inventory.format -eq 2 -and !$Uninstall -and !$Rollback -and $inventory.version -eq $version) {
  Write-Host 'Already current'
  return
}
$newState = $null
if ($Rollback -and $inventory.previousState) {
  $newState = Read-Backup $inventory.id 'installation.json' $inventory.previousState
} elseif (!$Rollback -and !$Uninstall) {
  $newState = $utf8.GetBytes(([ordered]@{ format=2; version=$version; id=$nonce; previousState=[string]$stateHash; files=$records; retired=$retired } | ConvertTo-Json -Depth 5))
}
$changes += [pscustomobject]@{ path=$state; relative='installation.json'; before=$stateHash; bytes=$newState }
foreach ($change in $changes) {
  $action = if ($null -eq $change.bytes) { 'Remove' } elseif ($change.before) { 'Back up and replace' } else { 'Create' }
  Write-Host "$action  $($change.path)"
}
if ($DryRun) { return }
$backupDir = Join-Path $archive $nonce
Assert-PlainPath $backupDir
[void][IO.Directory]::CreateDirectory($backupDir)
Write-Host "Recovery directory: $backupDir"
foreach ($change in $changes) {
  if ($change.before) {
    $copy = Join-Path $backupDir $change.relative
    [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($copy))
    [IO.File]::Copy($change.path,$copy)
    if ((Get-CurrentDigest $copy) -ne $change.before) { throw "Changed during backup: $copy" }
  }
}
$entries = foreach ($change in $changes) {
  $after = if ($null -ne $change.bytes) { Get-ByteDigest $change.bytes }
  [ordered]@{ relative=$change.relative; before=[string]$change.before; after=[string]$after }
}
$plan = [ordered]@{ format=1; id=$nonce; changes=@($entries) } | ConvertTo-Json -Depth 5
$planFile = Join-Path $backupDir 'recovery.json'
[IO.File]::WriteAllText($planFile, $plan, $utf8)
# Move without overwrite so a competing writer cannot replace an existing plan.
[IO.File]::Move($planFile, $pending)
$applied = @()
try {
  foreach ($change in $changes) {
    if ((Get-CurrentDigest $change.path) -ne $change.before) { throw "Changed during install: $($change.path)" }
    Write-InstalledFile $change.path $change.bytes
    $applied += $change
  }
  [IO.File]::Delete($pending)
} catch {
  $recovered = $true
  $failure = $_
  [array]::Reverse($applied)
  foreach ($change in $applied) {
    try {
      $written = if ($null -ne $change.bytes) { Get-ByteDigest $change.bytes }
      if ((Get-CurrentDigest $change.path) -ne $written) { throw 'File changed during recovery' }
      $restore = $null
      if ($change.before) { $restore = Read-Backup $nonce $change.relative $change.before }
      Write-InstalledFile $change.path $restore
    } catch {
      $recovered = $false
      Write-Warning "Manual recovery needed for $($change.path) from $backupDir. $_"
    }
  }
  if ($recovered) { [IO.File]::Delete($pending) }
  throw $failure
}
if ($Uninstall -or $Rollback) { Write-Host 'Finished. Backups and user edits have been retained.'; return }
foreach($rel in @('.claude\workflows\vuln-hunt.js','.claude\commands\vuln-hunt.md','.claude\skills\vuln-hunt')){$projectCollision=Join-Path (Get-Location).ProviderPath $rel;if(Test-Path -LiteralPath $projectCollision){Write-Warning "Project-local /vuln-hunt command collision detected: $projectCollision. Rename/remove it before using the personal workflow."}}
Write-Host "Installed vuln-hunt workflow: $workflowDst"
Write-Host "Installed attestation helper: $toolDir"
Write-Host 'Next: in Claude Code run /reload-skills (or start a fresh session), ensure Dynamic workflows are enabled in /config, choose /model, then run /vuln-hunt.'
Write-Host "For strict provenance, start Claude Code from the repository root with: node `"$(Join-Path $toolDir 'vuln-hunt-launch.js')`""
Write-Host 'and generate a fresh attestation for every run.'
