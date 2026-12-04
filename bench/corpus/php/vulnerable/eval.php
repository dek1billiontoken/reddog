<?php
$expr = $_POST['expr'];
$result = eval('return ' . $expr . ';');
echo json_encode(['result' => $result]);
