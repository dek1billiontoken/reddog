<?php
$pdo = new PDO($dsn);
$id = $_GET['id'];
$rows = $pdo->query("SELECT * FROM users WHERE id = '" . $id . "'")->fetchAll();
echo json_encode($rows);
