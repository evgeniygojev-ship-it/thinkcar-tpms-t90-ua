# Українізація сканера ThinkCar / CR_VII (прошивка V3.33)
# Версія набору: 2. Додає окремий пункт «Українська» у меню вибору мови.
# Використання:  install.bat            - встановити (або оновити версію 1 до 2)
#                uninstall.bat          - повернути оригінальні файли
param(
    [string]$Root = '',
    [switch]$Uninstall
)
$ErrorActionPreference = 'Stop'
$KitDir = Split-Path -Parent $MyInvocation.MyCommand.Path

# ---- дані патча -------------------------------------------------------------
$DL_ORIG = 'F41FD68141630949D83C24C2A3681EBBEC6BC8AFE51978A72FAD7A05957E5001'
$DL_V1   = '4FD5350D8BF7D11657348EA1E71B0A129BECAEFA8094270DBD63CE153DBC781A'
$DL_V2   = 'F6D6996A7CFC7F8418C87B988EF9825FC511E58E376ADA26434E9F3886FDB5D8'
$TR_ORIG = 'F0ADA58D444BF41822354C6A73812C77AE2AD80D75AA8DA0EF2C3D9C54F2EAD4'
$TR_V1   = '118515DAEDA10F4928596A227F1BD375BD82EB2F64D4583ED607454934A16401'
$TR_V2   = 'FB7CFA274EE839DF25001700BFBA3D2004C6D83800CF595AB4DE7619ED958209'
$UK_BLOCK = '88560E61812D44C0502C3F739AFD405893A9F0749E8107D1FF4F41BA3800C0FA'
$TR_REC  = '01000454000bc70005b20000000005b3000000'   # запис мови в ZK_TR.bin (зміщення 0x14)
$TR_BASE = 283648                                     # де починається український блок
# зміни версії 1 (потрібні, щоб оновити v1 -> v2)
$DL_PATCHES_V1 = @(
    @{ Off = 475440; Old = 'f6b20f2e05d0f6b2102e02d0f6b2122e11d13d00f6b20f2e01d14d2005e0f6b2102e01d13a2000e07320';
                     New = 'f6b24d200f2e08d03a20102e05d07320122e02d01420112e0dd13d0005e000bf00bf00bf00bf00bf00bf' },
    @{ Off = 63282;  Old = '00f04481'; New = '00f01181' }
)
# зміни версії 2: мова №17 читає тексти з ZK_TR.bin, кириличний шрифт,
# та ті самі правила, що й для російської (°C -> Deg.C, розкладка довгих рядків)
$DL_PATCHES = @(
    @{ Off = 46724; Old = 'a34800780728'; New = '4ff0eafb00bf' },
    @{ Off = 63284; Old = '44'; New = '11' },
    @{ Off = 66818; Old = 'dff8bc1c09780729'; New = '4af0b3fc00bf00bf' },
    @{ Off = 372316; Old = 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff'; New = '02480078072818bf1128704727d8012002490978072918bf1129704727d80120' },
    @{ Off = 474362; Old = 'dff8fc0100780728'; New = '00f025fa00bf00bf' },
    @{ Off = 474556; Old = '4e4800780728'; New = '00f0c4f900bf' },
    @{ Off = 474738; Old = '214800780728'; New = '00f069f900bf' },
    @{ Off = 475442; Old = '0f2e05d0f6b2102e02d0f6b2122e11d13d00f6b20f2e01d14d2005e0f6b2102e01d13a2000e07320'; New = '30000f38032815d802a1085c3d000be000bf4d3a147302480078072818bf1128704727d8012000bf' },
    @{ Off = 566992; Old = 'dff81c0c00780728'; New = 'e9f73afd00bf00bf' },
    @{ Off = 567912; Old = 'dff8840800780728'; New = 'e9f76efb00bf00bf' },
    @{ Off = 568918; Old = 'dff8980400780728'; New = 'e9f777f900bf00bf' },
    @{ Off = 569124; Old = 'dff8c80300780728'; New = 'e9f710f900bf00bf' },
    @{ Off = 569400; Old = 'ad4800780728'; New = 'e9f786f800bf' },
    @{ Off = 570682; Old = 'dff80c0b00780728'; New = 'e8f705fe00bf00bf' },
    @{ Off = 589982; Old = 'c64800780728'; New = 'e4f753f800bf' },
    @{ Off = 606436; Old = '834800780728'; New = 'e0f730f800bf' },
    @{ Off = 606858; Old = '1a4800780728'; New = 'dff75dff00bf' },
    @{ Off = 607135; Old = 'f8c40b00780728'; New = 'f7d3fe00bf00bf' },
    @{ Off = 607445; Old = 'f88c0a00780728'; New = 'f738fe00bf00bf' },
    @{ Off = 607611; Old = 'f8e80900780728'; New = 'f7e5fd00bf00bf' },
    @{ Off = 607973; Old = 'f87c0800780728'; New = 'f730fd00bf00bf' },
    @{ Off = 625920; Old = 'dff8040800780728'; New = 'dbf722fa00bf00bf' },
    @{ Off = 690816; Old = 'dff8e40600780728'; New = 'cbf762fb00bf00bf' },
    @{ Off = 691682; Old = 'dff8840300780728'; New = 'cbf7b1f900bf00bf' }
)
# -----------------------------------------------------------------------------

function Say($t, $c = 'Gray') { Write-Host $t -ForegroundColor $c }
function Fail($t) { Say "ПОМИЛКА: $t" Red; Say 'Нічого не змінено (або зміни скасовано).' Red; exit 1 }
function Hex2Bytes([string]$h) { $b = New-Object byte[] ($h.Length / 2); for ($i = 0; $i -lt $b.Length; $i++) { $b[$i] = [Convert]::ToByte($h.Substring(2 * $i, 2), 16) }; return ,$b }
function Sha([string]$p) { (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash }
function ShaB([byte[]]$b) { $h = [Security.Cryptography.SHA256]::Create(); return ([BitConverter]::ToString($h.ComputeHash($b))).Replace('-', '') }
function Apply([byte[]]$b, $list, [string]$from, [string]$to) {
    foreach ($p in $list) {
        $old = Hex2Bytes $p.$from; $new = Hex2Bytes $p.$to
        for ($i = 0; $i -lt $old.Length; $i++) { if ($b[$p.Off + $i] -ne $old[$i]) { Fail 'Неочікуваний вміст DOWNLOAD.bin.' } }
        [Array]::Copy($new, 0, $b, $p.Off, $new.Length)
    }
}
function SaveChecked([string]$path, [byte[]]$b, [string]$hash, [string]$name) {
    $tmp = "$path.ua_tmp"; [IO.File]::WriteAllBytes($tmp, $b)
    if ((Sha $tmp) -ne $hash) { Remove-Item -LiteralPath $tmp; Fail "Перевірка $name після зміни не пройшла." }
    Move-Item -LiteralPath $tmp -Destination $path -Force
}
function Backup([string]$rel, [byte[]]$b) {
    $bk = Join-Path $BAK $rel
    if (-not (Test-Path -LiteralPath $bk)) { New-Item -ItemType Directory -Force -Path (Split-Path -Parent $bk) | Out-Null; [IO.File]::WriteAllBytes($bk, $b) }
}

# ---- знайти папку CR_VII ----------------------------------------------------
if (-not $Root) {
    $cand = @((Split-Path -Parent $KitDir), $KitDir)
    foreach ($d in [IO.DriveInfo]::GetDrives()) { if ($d.IsReady) { $cand += (Join-Path $d.RootDirectory.FullName 'CR_VII') } }
    foreach ($c in $cand) { if (Test-Path -LiteralPath (Join-Path $c 'FIRMWARE\DOWNLOAD.bin')) { $Root = $c; break } }
}
if (-not $Root -or -not (Test-Path -LiteralPath (Join-Path $Root 'FIRMWARE\DOWNLOAD.bin'))) {
    Fail 'Не знайдено папку CR_VII з FIRMWARE\DOWNLOAD.bin. Вставте TF-картку сканера або вкажіть шлях: install.bat E:\CR_VII'
}
$Root = (Resolve-Path -LiteralPath $Root).Path
Say "Папка сканера: $Root" Cyan
$DL  = Join-Path $Root 'FIRMWARE\DOWNLOAD.bin'
$TR  = Join-Path $Root 'FIRMWARE\ZK_TR.bin'
$BAK = Join-Path $Root 'UA_BACKUP'
$CRX = @(Get-ChildItem -LiteralPath (Join-Path $Root 'VEHICLES') -Recurse -Filter '*_CRXSYS.bin' -ErrorAction SilentlyContinue | Where-Object { $_.FullName -match '\\CRTAEN\\' })

# ---- видалення ---------------------------------------------------------------
if ($Uninstall) {
    if (-not (Test-Path -LiteralPath $BAK)) { Fail "Немає резервної копії ($BAK)." }
    Get-ChildItem -LiteralPath $BAK -Recurse -File | ForEach-Object {
        $rel = $_.FullName.Substring($BAK.Length + 1)
        Copy-Item -LiteralPath $_.FullName -Destination (Join-Path $Root $rel) -Force
        Say "Відновлено: $rel" Green
    }
    Say 'Готово. Оригінальні файли повернуто. Тепер оновіть/перезапустіть сканер так само, як після встановлення.' Green
    exit 0
}

# ---- перевірки -----------------------------------------------------------------
if (-not (Test-Path -LiteralPath $TR)) { Fail 'Немає FIRMWARE\ZK_TR.bin.' }
if ($CRX.Count -eq 0) { Fail 'Не знайдено файл ліцензії VEHICLES\CRTAEN\...\*_CRXSYS.bin.' }
$ukPath = Join-Path $KitDir 'uk_lang.bin'
if (-not (Test-Path -LiteralPath $ukPath) -or (Sha $ukPath) -ne $UK_BLOCK) { Fail 'Файл uk_lang.bin відсутній або пошкоджений.' }

$dlHash = Sha $DL; $trHash = Sha $TR
if ($DL_ORIG, $DL_V1, $DL_V2 -notcontains $dlHash) { Fail 'DOWNLOAD.bin іншої версії. Цей набір лише для прошивки V3.33.' }
if ($TR_ORIG, $TR_V1, $TR_V2 -notcontains $trHash) { Fail 'ZK_TR.bin іншої версії. Цей набір лише для прошивки V3.33.' }

# ---- 1. DOWNLOAD.bin -------------------------------------------------------------
if ($dlHash -eq $DL_V2) { Say 'DOWNLOAD.bin вже версії 2 - пропускаю.' Yellow }
else {
    $b = [IO.File]::ReadAllBytes($DL)
    if ($dlHash -eq $DL_V1) { Apply $b $DL_PATCHES_V1 'New' 'Old'; if ((ShaB $b) -ne $DL_ORIG) { Fail 'Не вдалося відкотити версію 1 DOWNLOAD.bin.' } }
    Backup 'FIRMWARE\DOWNLOAD.bin' $b
    Apply $b $DL_PATCHES 'Old' 'New'
    SaveChecked $DL $b $DL_V2 'DOWNLOAD.bin'
    Say 'DOWNLOAD.bin: додано підтримку мови №17 (тексти, кирилиця, °C, розкладка як у російській).' Green
}

# ---- 2. ZK_TR.bin ----------------------------------------------------------------
if ($trHash -eq $TR_V2) { Say 'ZK_TR.bin вже версії 2 - пропускаю.' Yellow }
else {
    $t = [IO.File]::ReadAllBytes($TR); $uk = [IO.File]::ReadAllBytes($ukPath)
    if ($trHash -eq $TR_V1) {
        $o1 = New-Object byte[] $TR_BASE; [Array]::Copy($t, 0, $o1, 0, $TR_BASE)
        $o1[0] = [byte]($o1[0] - 1); for ($i = 0; $i -lt 19; $i++) { $o1[0x14 + $i] = 0xFF }
        if ((ShaB $o1) -ne $TR_ORIG) { Fail 'Не вдалося відкотити версію 1 ZK_TR.bin.' }
        $t = $o1
    }
    if ($t.Length -ne $TR_BASE) { Fail 'Неочікуваний розмір ZK_TR.bin.' }
    Backup 'FIRMWARE\ZK_TR.bin' $t
    $o = New-Object byte[] ($TR_BASE + $uk.Length)
    [Array]::Copy($t, 0, $o, 0, $t.Length); [Array]::Copy($uk, 0, $o, $TR_BASE, $uk.Length)
    $rec = Hex2Bytes $TR_REC
    [Array]::Copy($rec, 0, $o, 0x14, $rec.Length)
    $o[0] = [byte]($t[0] + 1)
    SaveChecked $TR $o $TR_V2 'ZK_TR.bin'
    Say 'ZK_TR.bin: додано українські тексти інтерфейсу.' Green
}

# ---- 3. ліцензія: дозволити мову №17 ----------------------------------------------
$REC = 50; $KEY = 0x61
function KeyB([int]$i) { return [byte]((($KEY * ($REC * 8) + $i * $i) -bxor $KEY) -band 0xFF) }
function P2R([int]$j) { if ($j -lt 16) { return $j }; $s = [Math]::Floor($j / 16); return [int](18 * $s + ($j % 16)) }
foreach ($f in $CRX) {
    $d = [IO.File]::ReadAllBytes($f.FullName)
    $dec = New-Object byte[] 128
    for ($i = 0; $i -lt 128; $i++) { $dec[$i] = [byte]($d[$REC * 128 + $i] -bxor (KeyB $i)) }
    $n = $dec[0]; $line = ''
    for ($j = 2; $j -lt 2 + $n; $j++) { $line += [char]$dec[(P2R $j)] }
    if (-not $line.StartsWith('DEVICE_LANGUAGE_SUPPORT=')) { Fail "Невідомий формат ліцензії $($f.Name)." }
    $items = $line.Split('=')[1].Trim(';').Split(';')
    $langs = @($items | Select-Object -Skip 1)
    if ($langs -contains '17') { Say "$($f.Name): мова №17 вже дозволена - пропускаю." Yellow; continue }
    $rel = $f.FullName.Substring($Root.Length + 1)
    Backup $rel $d
    $langs += '17'
    $new = 'DEVICE_LANGUAGE_SUPPORT=' + ('{0:D2}' -f $langs.Count) + ';' + (($langs | ForEach-Object { "$_;" }) -join '')
    $nb = @([byte]$new.Length, [byte]0) + [Text.Encoding]::ASCII.GetBytes($new) + @([byte]0)
    if ($nb.Count -gt 96) { Fail 'Рядок мов задовгий.' }
    for ($j = 0; $j -lt $nb.Count; $j++) { $dec[(P2R $j)] = $nb[$j] }
    for ($i = 0; $i -lt 128; $i++) { $d[$REC * 128 + $i] = [byte]($dec[$i] -bxor (KeyB $i)) }
    [IO.File]::WriteAllBytes($f.FullName, $d)
    Say "$($f.Name): дозволено мову №17 (українська)." Green
}

Say ''
Say "Готово! Резервні копії оригіналів: $BAK" Cyan
Say 'Далі: безпечно вийміть картку, вставте її в сканер, потім Налаштування -> Мова -> Українська.
Після кожного Device Upgrade у Product Update Tool запускайте install.bat ще раз.' Green
