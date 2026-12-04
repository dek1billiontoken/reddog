<?php
$feeds = ['news' => 'https://feeds.example.com/news.xml'];
$target = $feeds[$_GET['feed']] ?? null;
if ($target === null) {
    http_response_code(404);
    exit;
}
$body = file_get_contents($target);
header('Content-Type: text/plain');
print $body;
