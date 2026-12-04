<?php
$host = escapeshellarg($_GET['host']);
$output = shell_exec("ping -c 1 " . $host);
header('Content-Type: text/plain');
print $output;
