<?php
$q = htmlspecialchars($_GET['q'], ENT_QUOTES, 'UTF-8');
echo "<h1>Results for " . $q . "</h1>";
