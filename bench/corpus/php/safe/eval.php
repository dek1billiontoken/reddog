<?php
$a = intval($_POST['a']);
$b = intval($_POST['b']);
echo json_encode(['result' => $a + $b]);
