<?php
$pages = ['home' => '/', 'account' => '/account'];
$next = $pages[$_GET['next']] ?? '/';
header('Location: ' . $next);
exit;
