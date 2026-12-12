
$udp = [System.Net.Sockets.UdpClient]::new()

$data = [System.Text.Encoding]::UTF8.GetBytes("UDP listener test")

[void]$udp.Send(
    $data,
    $data.Length,
    "127.0.0.1",
    5300
)

$udp.Close()

Write-Host "UDP test packet sent successfully!"
