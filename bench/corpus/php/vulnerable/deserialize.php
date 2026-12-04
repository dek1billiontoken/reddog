<?php
$state = $_COOKIE['state'];
$session = unserialize(base64_decode($state));
echo htmlspecialchars($session['user'], ENT_QUOTES, 'UTF-8');
