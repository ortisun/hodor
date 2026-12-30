<?php
require __DIR__ . '/../vendor/autoload.php';
$auth = new \SimpleSAML\Auth\Simple('books');
$auth->requireAuth();
header('Content-Type: application/json');
echo json_encode($auth->getAttributes()['team'] ?? []);
