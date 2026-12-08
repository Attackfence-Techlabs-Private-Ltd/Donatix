# PowerShell script to capture DNS records using tshark.exe and insert data into SQLite3 DB
$durationPerBatch = 300  # Set the duration (in seconds) for each capture batch
$pythonScriptPath = Join-Path $PSScriptRoot "..\src\noname.py"
$tshark = "C:\Program Files\Wireshark\tshark.exe"
$utf8 = New-Object Text.UTF8Encoding $false
# tshark writes UTF-8; without this, non-ASCII characters in names reach the database as "?"
$env:PYTHONIOENCODING = "utf-8"
# Capture on the interface that carries the default route
$interface = (Get-NetRoute -DestinationPrefix "0.0.0.0/0" | Sort-Object RouteMetric | Select-Object -First 1).InterfaceAlias
# ip.* is blank on IPv6 packets, so ipv6.dst and ipv6.src come last; noname.py takes them off again
$fields = "frame.interface_name frame.time_epoch ip.dst udp.dstport ip.src udp.srcport dns.flags.rcode dns.qry.name " +
          "dns.qry.name.len dns.count.labels dns.qry.type dns.resp.name dns.resp.type dns.resp.ttl dns.resp.len " +
          "dns.rr.udp_payload_size dns.a dns.aaaa dns.txt dns.ptr.domain_name ipv6.dst ipv6.src"
$arguments = "-i `"$interface`" -l -a duration:$durationPerBatch -n -T fields " +
             "-f `"(udp src port 53) or (udp src port 5353) or (udp dst port 53) or (udp dst port 5353)`" " +
             (($fields -split " " | ForEach-Object { "-e $_" }) -join " ") +
             " -E header=y -E separator=, -E occurrence=f -E aggregator=|"

function Start-Piped($file, $arguments, $readOutput) {
    $info = New-Object Diagnostics.ProcessStartInfo $file, $arguments
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    if ($readOutput) {
        $info.RedirectStandardOutput = $true
        $info.StandardOutputEncoding = $utf8
        $info.RedirectStandardError = $true
    } else {
        $info.RedirectStandardInput = $true
    }
    [Diagnostics.Process]::Start($info)
}

while ($true) {
    # PowerShell's own pipe (tshark | python) hands lines over only when tshark exits, so a lookup
    # showed up a whole batch later. Each line is passed on and flushed as soon as tshark prints it.
    $python = Start-Piped "python" "`"$pythonScriptPath`"" $false
    $capture = Start-Piped $tshark $arguments $true
    $capture.BeginErrorReadLine()  # drain "Capturing on ..." so a full stderr pipe never stalls tshark
    $writer = New-Object IO.StreamWriter $python.StandardInput.BaseStream, $utf8
    $writer.AutoFlush = $true
    while ($null -ne ($line = $capture.StandardOutput.ReadLine())) {
        $writer.WriteLine($line)
    }
    $writer.Close()  # end of input: noname.py finishes its last rows and exits
    $python.WaitForExit()
    # Nothing is written to the console: a click in the window freezes it and blocks whoever writes to it

    # Sleep for a short duration before capturing the next batch
    Start-Sleep -Seconds 1
}
