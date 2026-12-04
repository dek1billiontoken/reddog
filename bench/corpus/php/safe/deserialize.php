<?php
$state = $_COOKIE['state'];
$session = json_decode($state, true, 4, JSON_THROW_ON_ERROR);
echo htmlspecialchars((string)($session['user'] ?? ''), ENT_QUOTES, 'UTF-8');
