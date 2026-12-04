<?php
$name = basename($_GET['name']);
$data = file_get_contents('/srv/uploads/' . $name);
header('Content-Type: application/octet-stream');
print $data;
