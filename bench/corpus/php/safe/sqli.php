<?php
$pdo = new PDO($dsn);
$id = $_GET['id'];
$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");
$stmt->execute([$id]);
echo json_encode($stmt->fetchAll());
